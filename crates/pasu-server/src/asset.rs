//! Devices, accounts and agents, put together from what sources say of them.
//! Nothing here reads or writes: [`Inventory::new`] takes everything it needs.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::correlate::Watch;
use crate::detect::{check, Fact, Oddity, Uses};
use crate::event::{Millis, Severity};
use crate::search::Search;

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Host,
    User,
    Agent,
}

impl Kind {
    pub(crate) fn read(text: &str) -> Option<Self> {
        match text {
            "host" => Some(Self::Host),
            "user" => Some(Self::User),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::User => "user",
            Self::Agent => "agent",
        }
    }
}

/// What one source says of an asset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The id that the source has for it.
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub macs: Vec<String>,
    pub ips: Vec<String>,
    pub team: Option<String>,
    /// Names or addresses of the assets that it needs to work.
    pub uses: Vec<String>,
}

/// A record as it is stored.
#[derive(Clone, Debug, Serialize)]
pub struct Stored {
    /// Empty for a device that is only known from events.
    pub connector: String,
    #[serde(skip)]
    pub asset: i64,
    #[serde(skip)]
    pub first_at: Millis,
    pub last_at: Millis,
    #[serde(flatten)]
    pub record: Record,
}

/// The form in which names are compared. A device is often named with its
/// domain by one source and without it by another.
#[must_use]
pub fn key(kind: Kind, name: &str) -> String {
    let name = name.trim().to_lowercase();
    if kind != Kind::Host || name.parse::<IpAddr>().is_ok() {
        return name;
    }
    match name.split_once('.') {
        Some((host, _)) if !host.is_empty() => host.to_owned(),
        _ => name,
    }
}

/// `aa:bb:cc:dd:ee:ff`, or `None` for a text that identifies no device.
#[must_use]
pub fn mac(text: &str) -> Option<String> {
    let is_sign = |c: &char| !matches!(c, ':' | '-' | '.');
    let digits: Vec<char> = text.trim().to_lowercase().chars().filter(is_sign).collect();
    let same = digits.iter().all(|c| *c == '0') || digits.iter().all(|c| *c == 'f');
    if digits.len() != 12 || same || !digits.iter().all(char::is_ascii_hexdigit) {
        return None;
    }
    let pairs: Vec<String> = digits.chunks(2).map(|pair| pair.iter().collect()).collect();
    Some(pairs.join(":"))
}

/// Divides records into assets: the result has the same number for records of
/// one asset, which is the place of one of them.
///
/// A common MAC address makes one asset, and otherwise a common name. A name
/// is not enough if both sides have MAC addresses or if one source has both
/// under ids of their own: they stay apart. An address is never enough, as it
/// is given to another device later.
#[must_use]
pub fn group(records: &[(&str, &Record)]) -> Vec<usize> {
    let mut of: Vec<usize> = (0..records.len()).collect();
    let mut by_mac: HashMap<(Kind, &str), usize> = HashMap::new();
    for (at, (_, record)) in records.iter().enumerate() {
        for mac in &record.macs {
            let first = *by_mac.entry((record.kind, mac)).or_insert(at);
            join(&mut of, first, at);
        }
    }
    for at in 0..of.len() {
        of[at] = root(&mut of, at);
    }

    let mut members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut by_name: BTreeMap<(Kind, String), BTreeSet<usize>> = BTreeMap::new();
    for (at, (_, record)) in records.iter().enumerate() {
        members.entry(of[at]).or_default().push(at);
        let name = (record.kind, key(record.kind, &record.name));
        by_name.entry(name).or_default().insert(of[at]);
    }
    let has_mac = |members: &[usize]| members.iter().any(|at| !records[*at].1.macs.is_empty());
    for groups in by_name.into_values().filter(|groups| groups.len() > 1) {
        // Another name can have joined some of them.
        let mut groups: Vec<_> = groups.into_iter().filter(|at| of[*at] == *at).collect();
        groups.sort_by_key(|at| (!has_mac(&members[at]), *at));
        let mut kept: Vec<usize> = Vec::new();
        for one in groups {
            let fits = |other: &&usize| {
                let (a, b) = (&members[*other], &members[&one]);
                let from = |at: &usize| records[*at].0;
                let common = a.iter().any(|a| b.iter().any(|b| from(a) == from(b)));
                !common && !(has_mac(a) && has_mac(b))
            };
            let Some(&other) = kept.iter().find(fits) else {
                kept.push(one);
                continue;
            };
            let moved = members.remove(&one).unwrap_or_default();
            for at in &moved {
                of[*at] = other;
            }
            members.entry(other).or_default().extend(moved);
        }
    }
    of
}

fn root(of: &mut [usize], mut at: usize) -> usize {
    while of[at] != at {
        of[at] = of[of[at]];
        at = of[at];
    }
    at
}

fn join(of: &mut [usize], a: usize, b: usize) {
    let (a, b) = (root(of, a), root(of, b));
    of[a.max(b)] = a.min(b);
}

/// Why a person should look at an asset.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Doubt {
    /// The connector should know all assets of this kind and does not have it.
    Missing(String),
    /// Its sources call it differently.
    NamesDiffer,
    /// Another asset has the same name and cannot be told to be the same.
    SameName,
}

/// A connector that describes assets.
#[derive(Clone, Debug, Serialize)]
pub struct AssetSource {
    pub connector: String,
    /// The kinds of which it should know every asset.
    pub covers: Vec<Kind>,
    pub last_received_at: Option<Millis>,
    pub silent: bool,
    /// The assets that it describes.
    pub assets: usize,
}

/// An open incident and a thing its events are about.
#[derive(Clone, Debug)]
pub struct Involved {
    pub incident: i64,
    pub severity: Severity,
    /// A field of the subject of an event.
    pub field: String,
    pub value: String,
}

/// A rule that waits with events about an asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Watched {
    pub rule: String,
    /// The number of events of each kind that count.
    pub kinds: BTreeMap<String, usize>,
    /// When the last of them stops to count.
    pub until: Millis,
}

/// Two things that were in one event, such as `user:deploy` and `host:web-01`.
#[derive(Clone, Debug)]
pub struct Contact {
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Asset {
    pub number: i64,
    pub kind: Kind,
    pub name: String,
    pub team: Option<String>,
    /// The connectors that describe it.
    pub sources: Vec<String>,
    pub doubts: Vec<Doubt>,
    /// When a source or an event named it last.
    pub seen_at: Millis,
    /// Open incidents that it is a part of.
    pub incidents: Vec<i64>,
    /// The highest of these incidents.
    pub severity: Option<Severity>,
    /// How many assets fail with it, for those that most others use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected: Option<usize>,
}

/// `from` uses `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Link {
    pub from: i64,
    pub to: i64,
    /// Only concluded from events. Nothing is said to fail because of it.
    pub observed: bool,
}

/// The names and addresses of one asset in the subjects of events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Called {
    /// The field that has the names.
    pub field: &'static str,
    /// As [`key`] has them.
    pub names: BTreeSet<String>,
    /// Those that no other asset has.
    pub ips: BTreeSet<String>,
}

/// All assets at one time.
#[derive(Debug, Default)]
pub struct Inventory {
    pub sources: Vec<AssetSource>,
    pub assets: Vec<Asset>,
    pub links: Vec<Link>,
    /// Why the assets were not checked.
    pub incomplete: Option<String>,
    records: BTreeMap<i64, Vec<Stored>>,
    places: Places,
}

impl Inventory {
    #[must_use]
    pub fn new(
        records: Vec<Stored>,
        mut sources: Vec<AssetSource>,
        contacts: &[Contact],
        involved: &[Involved],
    ) -> Self {
        let mut of: BTreeMap<i64, Vec<Stored>> = BTreeMap::new();
        for one in records {
            of.entry(one.asset).or_default().push(one);
        }
        let covering = |one: &Stored| {
            let mut sources = sources.iter();
            sources.any(|s| s.connector == one.connector && s.covers.contains(&one.record.kind))
        };
        for records in of.values_mut() {
            // The one that knows them all names them best, an event worst.
            records.sort_by_key(|one| (one.connector.is_empty(), !covering(one), one.first_at));
        }
        for source in &mut sources {
            let has = |records: &&Vec<Stored>| has(records, &source.connector);
            source.assets = of.values().filter(has).count();
        }

        let places = Places::new(&of);
        let (mut doubts, incomplete) = match doubts(&of, &sources) {
            Ok(doubts) => (doubts, None),
            Err(reason) => (BTreeMap::new(), Some(reason)),
        };
        let mut assets: BTreeMap<i64, Asset> = of
            .iter()
            .map(|(number, records)| {
                let mut one = asset(*number, records);
                one.doubts = doubts.remove(number).into_iter().flatten().collect();
                (*number, one)
            })
            .collect();
        for one in involved {
            let Some(asset) = places
                .involved(&one.field, &one.value)
                .and_then(|at| assets.get_mut(&at))
            else {
                continue;
            };
            if !asset.incidents.contains(&one.incident) {
                asset.incidents.push(one.incident);
            }
            asset.severity = asset.severity.max(Some(one.severity));
        }
        let links = links(&of, contacts, &places);
        Self {
            sources,
            assets: assets.into_values().collect(),
            links,
            incomplete,
            records: of,
            places,
        }
    }

    /// The rules that wait with events about the asset `number`, those with the
    /// most kinds first.
    #[must_use]
    pub fn watched(&self, number: i64, watches: &[Watch]) -> Vec<Watched> {
        let mut rules: BTreeMap<&str, Watched> = BTreeMap::new();
        let own = watches.iter().filter(|one| {
            let mut about = one.about.iter();
            about.any(|(field, value)| self.places.involved(field, value) == Some(number))
        });
        for one in own {
            let rule = rules.entry(&one.rule).or_insert_with(|| Watched {
                rule: one.rule.clone(),
                kinds: BTreeMap::new(),
                until: one.until,
            });
            *rule.kinds.entry(one.kind.clone()).or_default() += one.events;
            rule.until = rule.until.max(one.until);
        }
        let mut rules: Vec<_> = rules.into_values().collect();
        rules.sort_by_key(|one| Reverse(one.kinds.len()));
        rules
    }

    /// What the events call the asset `number`. An asset that is not there has
    /// nothing, and no event is about it.
    #[must_use]
    pub fn called(&self, number: i64) -> Called {
        let records = self.records.get(&number).map_or(&[][..], Vec::as_slice);
        let mut called = Called {
            field: records.first().map_or("", |one| one.record.kind.word()),
            ..Called::default()
        };
        for one in records {
            let kind = one.record.kind;
            if self.places.name(kind, &one.record.name) == Some(number) {
                called.names.insert(key(kind, &one.record.name));
            }
            let own = |ip: &&String| self.places.ip(ip) == Some(number);
            called
                .ips
                .extend(one.record.ips.iter().filter(own).cloned());
        }
        called
    }

    /// The assets that fail with `number`.
    #[must_use]
    pub fn affected(&self, number: i64) -> Vec<i64> {
        self.uses().affected(number)
    }

    /// Counts what fails with each of the `limit` assets that most others use.
    pub fn count_affected(&mut self, limit: usize) {
        let mut users: HashMap<i64, usize> = HashMap::new();
        for link in self.links.iter().filter(|link| !link.observed) {
            *users.entry(link.to).or_default() += 1;
        }
        let mut most: Vec<_> = users.into_iter().collect();
        most.sort_unstable_by_key(|(number, users)| (Reverse(*users), *number));
        most.truncate(limit);
        let most: BTreeSet<i64> = most.into_iter().map(|(number, _)| number).collect();
        let uses = self.uses();
        for one in &mut self.assets {
            if most.contains(&one.number) {
                one.affected = Some(uses.affected(one.number).len());
            }
        }
    }

    fn uses(&self) -> Uses {
        let stated = self.links.iter().filter(|link| !link.observed);
        Uses::new(stated.map(|link| (link.from, link.to)))
    }

    /// Only what every word is found in, in a value of any source or in the
    /// name of a source.
    pub fn keep(&mut self, search: &Search) {
        let records = &self.records;
        self.assets.retain(|asset| {
            search.0.iter().all(|word| {
                let text = word.text.to_lowercase();
                records[&asset.number].iter().any(|one| {
                    let record = &one.record;
                    let many = record.macs.iter().chain(&record.ips);
                    let mut texts = many.chain([&record.name]).chain(&record.team);
                    texts.any(|value| value.to_lowercase().contains(&text))
                        || word.connectors.contains(&one.connector)
                })
            })
        });
        self.keep_links();
    }

    /// The `limit` that matter most, and how many there were.
    pub fn first(&mut self, limit: usize) -> usize {
        let total = self.assets.len();
        if total > limit {
            let mut degree: HashMap<i64, usize> = HashMap::new();
            for link in &self.links {
                *degree.entry(link.from).or_default() += 1;
                *degree.entry(link.to).or_default() += 1;
            }
            let weight = |one: &Asset| {
                let links = degree.get(&one.number).copied().unwrap_or(0);
                (one.severity, !one.doubts.is_empty(), links)
            };
            self.assets
                .sort_by(|a, b| weight(b).cmp(&weight(a)).then(a.number.cmp(&b.number)));
            self.assets.truncate(limit);
            self.assets.sort_by_key(|one| one.number);
            self.keep_links();
        }
        total
    }

    fn keep_links(&mut self) {
        let kept: BTreeSet<i64> = self.assets.iter().map(|one| one.number).collect();
        self.links
            .retain(|link| kept.contains(&link.from) && kept.contains(&link.to));
    }

    #[must_use]
    pub fn asset(&self, number: i64) -> Option<(&Asset, &[Stored])> {
        let asset = self.assets.iter().find(|one| one.number == number)?;
        Some((asset, &self.records[&number]))
    }
}

fn has(records: &[Stored], connector: &str) -> bool {
    records.iter().any(|one| one.connector == connector)
}

fn asset(number: i64, records: &[Stored]) -> Asset {
    let sources: BTreeSet<&String> = records.iter().map(|one| &one.connector).collect();
    Asset {
        number,
        kind: records[0].record.kind,
        name: records[0].record.name.clone(),
        team: records.iter().find_map(|one| one.record.team.clone()),
        sources: sources
            .into_iter()
            .filter(|name| !name.is_empty())
            .cloned()
            .collect(),
        doubts: Vec::new(),
        seen_at: records.iter().map(|one| one.last_at).max().unwrap_or(0),
        incidents: Vec::new(),
        severity: None,
        affected: None,
    }
}

/// What the rules of `detect/checks.yaml` are applied to.
fn facts<'a>(
    assets: &'a BTreeMap<i64, Vec<Stored>>,
    names: &'a [(i64, String)],
    sources: &'a [AssetSource],
) -> Vec<Fact<'a>> {
    let mut facts: Vec<_> = names
        .iter()
        .map(|(at, name)| Fact::Named(*at, name))
        .collect();
    let mut lists: HashMap<&str, Millis> = HashMap::new();
    for one in assets.values().flatten() {
        let at = lists.entry(&one.connector).or_insert(one.last_at);
        *at = one.last_at.max(*at);
    }
    for (number, records) in assets {
        let known_since = records.iter().map(|one| one.first_at).min().unwrap_or(0);
        let kind = records[0].record.kind;
        for source in sources.iter().filter(|one| one.covers.contains(&kind)) {
            // One that was not heard since then cannot know the asset yet.
            let list = lists.get(source.connector.as_str());
            if !source.silent && list.is_some_and(|at| *at > known_since) {
                facts.push(Fact::Expected(*number, &source.connector));
            }
        }
        let from = records.iter().map(|one| one.connector.as_str());
        let from: BTreeSet<_> = from.collect();
        facts.extend(from.into_iter().map(|from| Fact::Listed(*number, from)));
    }
    facts
}

/// The doubts about each asset.
fn doubts(
    assets: &BTreeMap<i64, Vec<Stored>>,
    sources: &[AssetSource],
) -> Result<BTreeMap<i64, BTreeSet<Doubt>>, String> {
    let name = |(number, records): (&i64, &Vec<Stored>)| {
        let names = records.iter().map(|one| {
            let kind = one.record.kind;
            format!("{}:{}", kind.word(), key(kind, &one.record.name))
        });
        let names: BTreeSet<_> = names.collect();
        let number = *number;
        names.into_iter().map(move |name| (number, name))
    };
    let names: Vec<(i64, String)> = assets.iter().flat_map(name).collect();
    let facts = facts(assets, &names, sources);
    let mut doubts: BTreeMap<i64, BTreeSet<Doubt>> = BTreeMap::new();
    for one in check(&facts)? {
        let (doubt, places) = match one {
            Oddity::Missing(place) => {
                let Fact::Expected(_, source) = facts[place] else {
                    continue;
                };
                (Doubt::Missing(source.to_owned()), vec![place])
            }
            Oddity::NamesDiffer(places) => (Doubt::NamesDiffer, places),
            Oddity::SameName(places) => (Doubt::SameName, places),
        };
        for place in places {
            let (Fact::Expected(asset, _) | Fact::Listed(asset, _) | Fact::Named(asset, _)) =
                facts[place];
            doubts.entry(asset).or_default().insert(doubt.clone());
        }
    }
    Ok(doubts)
}

/// Which asset a name or an address is of. The first one counts for a name. An
/// address that several have is of none.
#[derive(Debug, Default)]
struct Places {
    names: HashMap<(Kind, String), i64>,
    ips: HashMap<String, Option<i64>>,
}

impl Places {
    fn new(assets: &BTreeMap<i64, Vec<Stored>>) -> Self {
        let mut places = Self {
            names: HashMap::new(),
            ips: HashMap::new(),
        };
        for (number, records) in assets {
            for one in records {
                let kind = one.record.kind;
                let name = (kind, key(kind, &one.record.name));
                places.names.entry(name).or_insert(*number);
                for ip in &one.record.ips {
                    let place = places.ips.entry(ip.clone()).or_insert(Some(*number));
                    if *place != Some(*number) {
                        *place = None;
                    }
                }
            }
        }
        places
    }

    fn name(&self, kind: Kind, name: &str) -> Option<i64> {
        self.names.get(&(kind, key(kind, name))).copied()
    }

    fn ip(&self, ip: &str) -> Option<i64> {
        self.ips.get(ip).copied().flatten()
    }

    /// Of a field of the subject of an event.
    fn involved(&self, field: &str, value: &str) -> Option<i64> {
        match Kind::read(field) {
            Some(kind) => self.name(kind, value),
            None => self.ip(value),
        }
    }

    /// Of a text in `uses`, which has no kind.
    fn used(&self, text: &str) -> Option<i64> {
        let mut kinds = [Kind::Host, Kind::Agent, Kind::User].into_iter();
        kinds
            .find_map(|kind| self.name(kind, text))
            .or_else(|| self.ip(text))
    }

    fn contact(&self, text: &str) -> Option<i64> {
        let (kind, name) = text.split_once(':')?;
        match Kind::read(kind) {
            Some(kind) => self.name(kind, name),
            None => self.ip(name),
        }
    }
}

fn links(assets: &BTreeMap<i64, Vec<Stored>>, contacts: &[Contact], places: &Places) -> Vec<Link> {
    // `false` comes first and stays: what a source says counts more.
    let mut links: BTreeMap<(i64, i64), bool> = BTreeMap::new();
    for (number, records) in assets {
        let uses = records.iter().flat_map(|one| &one.record.uses);
        for other in uses.filter_map(|text| places.used(text)) {
            links.insert((*number, other), false);
        }
    }
    for one in contacts {
        if let (Some(from), Some(to)) = (places.contact(&one.from), places.contact(&one.to)) {
            links.entry((from, to)).or_insert(true);
        }
    }
    links
        .into_iter()
        .filter(|((from, to), _)| from != to)
        .map(|((from, to), observed)| Link { from, to, observed })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: Kind, name: &str, macs: &[&str]) -> Record {
        Record {
            id: name.into(),
            kind,
            name: name.into(),
            macs: macs.iter().map(|one| (*one).to_owned()).collect(),
            ..Record::default()
        }
    }

    fn host(name: &str, macs: &[&str]) -> Record {
        record(Kind::Host, name, macs)
    }

    fn grouped(records: &[(&str, Record)]) -> Vec<usize> {
        let records: Vec<_> = records.iter().map(|(from, one)| (*from, one)).collect();
        group(&records)
    }

    #[test]
    fn a_mac_address_or_a_name_makes_one_asset() {
        let records = [
            ("list", host("web-7", &["m1"])),
            ("agent", host("web-07", &["m1", "m2"])),
            ("", host("web-07", &[])),
            ("wall", host("WEB-7.example.com", &[])),
            ("list", record(Kind::User, "web-07", &[])),
        ];
        assert_eq!(grouped(&records), [0, 0, 0, 0, 4]);
    }

    #[test]
    fn what_can_be_two_devices_stays_apart() {
        let two_macs = [
            ("list", host("a", &["m1"])),
            ("agent", host("a", &["m2"])),
            ("", host("a", &[])),
        ];
        assert_eq!(grouped(&two_macs), [0, 1, 0]);
        let two_ids = [("list", host("a", &[])), ("list", host("a", &[]))];
        assert_eq!(grouped(&two_ids), [0, 1]);
        let one_device = [("list", host("a", &["m1"])), ("list", host("b", &["m1"]))];
        assert_eq!(grouped(&one_device), [0, 0]);
    }

    #[test]
    fn names_and_mac_addresses_have_one_form() {
        assert_eq!(key(Kind::Host, " Web-07.example.com "), "web-07");
        assert_eq!(key(Kind::Host, "192.0.2.7"), "192.0.2.7");
        assert_eq!(key(Kind::User, "a.b@example.com"), "a.b@example.com");
        let one = Some("02:00:5e:00:00:07".to_owned());
        assert_eq!(mac("02-00-5E-00-00-07"), one);
        assert_eq!(mac("0200.5e00.0007"), one);
        for bad in [
            "",
            "00:00:00:00:00:00",
            "FF-FF-FF-FF-FF-FF",
            "02:00",
            "unknown-mac!",
        ] {
            assert_eq!(mac(bad), None, "{bad}");
        }
    }
}
