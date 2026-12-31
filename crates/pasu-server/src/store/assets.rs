//! What sources say of assets, and what events show of them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::incidents::value;
use super::{count, integer, Error, Store};
use crate::asset::{group, key, Contact, Involved, Kind, Record, Stored};
use crate::event::{Event, Millis};

/// Devices that are known from events only. More are not noted: a sender can
/// make up names.
const MAX_SEEN: i64 = 10_000;

/// `connector` is empty for a device that an event named. `raw` is the last
/// record of the source, the only one that is kept.
pub(super) const TABLES: &str = "
    CREATE TABLE asset(number INTEGER PRIMARY KEY AUTOINCREMENT);
    CREATE TABLE asset_record(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        connector TEXT NOT NULL,
        id TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        asset INTEGER REFERENCES asset(number),
        raw INTEGER REFERENCES raw(seq),
        first_at INTEGER NOT NULL,
        last_at INTEGER NOT NULL,
        body TEXT NOT NULL,
        UNIQUE(connector,id));
    CREATE INDEX asset_record_by_asset ON asset_record(asset);
    CREATE INDEX asset_record_by_raw ON asset_record(raw);
    CREATE INDEX asset_record_by_name ON asset_record(kind,name);
    CREATE TABLE asset_ip(
        ip TEXT NOT NULL,
        record INTEGER NOT NULL REFERENCES asset_record(seq),
        PRIMARY KEY(ip,record)) WITHOUT ROWID;
    CREATE INDEX asset_ip_by_record ON asset_ip(record);
    CREATE TABLE asset_contact(
        source TEXT NOT NULL,
        target TEXT NOT NULL,
        last_at INTEGER NOT NULL,
        PRIMARY KEY(source,target)) WITHOUT ROWID;
";

/// What the events of a batch show, each thing once.
#[derive(Default)]
pub(super) struct Seen<'a> {
    hosts: BTreeMap<String, (&'a str, Millis)>,
    contacts: BTreeMap<(String, String), Millis>,
}

impl<'a> Seen<'a> {
    pub(super) fn add(&mut self, event: &'a Event) {
        let subject = &event.subject;
        let at = event.received_at;
        let host = subject.host.as_ref().map(|name| {
            let id = key(Kind::Host, name);
            let seen = self.hosts.entry(id.clone()).or_insert((name, at));
            seen.1 = seen.1.max(at);
            format!("host:{id}")
        });
        let ip = |ip: &Option<String>| ip.as_ref().map(|ip| format!("ip:{ip}"));
        let user = subject.user.as_ref();
        let user = user.map(|name| format!("user:{}", key(Kind::User, name)));
        let from = host.clone().or_else(|| ip(&subject.src_ip));
        for pair in [(user, host), (from, ip(&subject.dst_ip))] {
            if let (Some(from), Some(to)) = pair {
                let last = self.contacts.entry((from, to)).or_insert(at);
                *last = at.max(*last);
            }
        }
    }
}

impl Store {
    /// Stores what a source says now. Returns whether anything of it is new.
    /// The caller has a transaction, here and in the functions below.
    pub(super) fn put_asset(&self, raw: i64, record: &Record) -> Result<bool, Error> {
        let body = serde_json::to_string(record)?;
        let mut before = self.db.prepare(
            "SELECT seq,raw,body=?1 FROM asset_record
             WHERE id=?2 AND connector=(SELECT connector FROM raw WHERE seq=?3)",
        )?;
        before.bind((1, body.as_str()))?;
        before.bind((2, record.id.as_str()))?;
        before.bind((3, raw))?;
        let before = match before.next()? {
            sqlite::State::Row => Some((
                before.read::<i64, _>(0)?,
                before.read::<Option<i64>, _>(1)?,
                before.read::<i64, _>(2)? != 0,
            )),
            sqlite::State::Done => None,
        };
        let mut upsert = self.db.prepare(
            "INSERT INTO asset_record(connector,id,kind,name,raw,first_at,last_at,body)
             SELECT connector,?1,?2,?3,seq,received_at,received_at,?4 FROM raw WHERE seq=?5
             ON CONFLICT(connector,id) DO UPDATE SET kind=excluded.kind,name=excluded.name,
                 raw=excluded.raw,last_at=excluded.last_at,body=excluded.body
             RETURNING seq",
        )?;
        upsert.bind((1, record.id.as_str()))?;
        upsert.bind((2, record.kind.word()))?;
        upsert.bind((3, key(record.kind, &record.name).as_str()))?;
        upsert.bind((4, body.as_str()))?;
        upsert.bind((5, raw))?;
        upsert.next()?;
        let seq: i64 = upsert.read(0)?;
        while upsert.next()? != sqlite::State::Done {}
        drop(upsert);
        let one = |sql: &str, number: i64| -> Result<(), Error> {
            let mut delete = self.db.prepare(sql)?;
            delete.bind((1, number))?;
            delete.next()?;
            Ok(())
        };
        if let Some((_, Some(old), _)) = before {
            one("DELETE FROM raw WHERE seq=?", old)?;
        }
        if matches!(before, Some((_, _, true))) {
            return Ok(false);
        }
        one("DELETE FROM asset_ip WHERE record=?", seq)?;
        let mut insert = self
            .db
            .prepare("INSERT OR IGNORE INTO asset_ip VALUES(?,?)")?;
        for ip in &record.ips {
            insert.reset()?;
            insert.bind((1, ip.as_str()))?;
            insert.bind((2, seq))?;
            insert.next()?;
        }
        Ok(true)
    }

    /// Notes the devices of events, and what they had to do with each other as
    /// far as both sides are known. Returns whether a device is new.
    pub(super) fn put_seen(&self, seen: &Seen<'_>) -> Result<bool, Error> {
        let mut update = self.db.prepare(
            "UPDATE asset_record SET last_at=max(last_at,?) WHERE connector='' AND id=?",
        )?;
        let mut insert = self.db.prepare(
            "INSERT INTO asset_record(connector,id,kind,name,first_at,last_at,body)
             VALUES('',?1,'host',?1,?2,?2,?3)",
        )?;
        let mut room = None;
        let mut is_new = false;
        for (id, (name, at)) in &seen.hosts {
            update.reset()?;
            update.bind((1, *at))?;
            update.bind((2, id.as_str()))?;
            update.next()?;
            if self.db.change_count() > 0 {
                continue;
            }
            let left = match room {
                Some(left) => left,
                None => {
                    let sql = "SELECT count(*) FROM asset_record WHERE connector=''";
                    MAX_SEEN - integer(&self.db, sql)?
                }
            };
            room = Some(left - 1);
            if left <= 0 {
                break;
            }
            let record = Record {
                id: id.clone(),
                name: (*name).to_owned(),
                ..Record::default()
            };
            insert.reset()?;
            insert.bind((1, id.as_str()))?;
            insert.bind((2, *at))?;
            insert.bind((3, serde_json::to_string(&record)?.as_str()))?;
            insert.next()?;
            is_new = true;
        }
        drop((update, insert));

        let mut name = self.db.prepare(
            "SELECT 1 FROM asset_record WHERE kind=substr(?1,1,instr(?1,':')-1)
             AND name=substr(?1,instr(?1,':')+1) LIMIT 1",
        )?;
        let mut ip = self
            .db
            .prepare("SELECT 1 FROM asset_ip WHERE 'ip:'||ip=?1 AND ip=substr(?1,4) LIMIT 1")?;
        let mut known: HashMap<&str, bool> = HashMap::new();
        for text in seen.contacts.keys().flat_map(|(from, to)| [from, to]) {
            if known.contains_key(text.as_str()) {
                continue;
            }
            let rows = if text.starts_with("ip:") {
                &mut ip
            } else {
                &mut name
            };
            rows.reset()?;
            rows.bind((1, text.as_str()))?;
            known.insert(text, rows.next()? == sqlite::State::Row);
        }
        drop((name, ip));
        let mut contact = self.db.prepare(
            "INSERT INTO asset_contact VALUES(?,?,?)
             ON CONFLICT DO UPDATE SET last_at=max(last_at,excluded.last_at)",
        )?;
        for ((from, to), at) in &seen.contacts {
            if known[from.as_str()] && known[to.as_str()] {
                contact.reset()?;
                contact.bind((1, from.as_str()))?;
                contact.bind((2, to.as_str()))?;
                contact.bind((3, *at))?;
                contact.next()?;
            }
        }
        Ok(is_new)
    }

    /// Divides all records into assets again. An asset keeps its number as
    /// long as one of its records does.
    pub(super) fn regroup(&self) -> Result<(), Error> {
        let mut rows = self
            .db
            .prepare("SELECT seq,asset,connector,body FROM asset_record ORDER BY seq")?;
        let mut all: Vec<(i64, Option<i64>, String, Record)> = Vec::new();
        while rows.next()? == sqlite::State::Row {
            let record = serde_json::from_str(&rows.read::<String, _>(3)?)?;
            all.push((rows.read(0)?, rows.read(1)?, rows.read(2)?, record));
        }
        drop(rows);
        let records: Vec<_> = all.iter().map(|one| (one.2.as_str(), &one.3)).collect();
        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (at, group) in group(&records).into_iter().enumerate() {
            groups.entry(group).or_default().push(at);
        }
        let mut taken: BTreeSet<i64> = BTreeSet::new();
        let mut update = self
            .db
            .prepare("UPDATE asset_record SET asset=? WHERE seq=?")?;
        for members in groups.into_values() {
            let numbers = members.iter().filter_map(|at| all[*at].1);
            let number = match numbers.filter(|one| !taken.contains(one)).min() {
                Some(number) => number,
                None => {
                    self.db.execute("INSERT INTO asset DEFAULT VALUES")?;
                    integer(&self.db, "SELECT last_insert_rowid()")?
                }
            };
            taken.insert(number);
            for at in members {
                if all[at].1 != Some(number) {
                    update.reset()?;
                    update.bind((1, number))?;
                    update.bind((2, all[at].0))?;
                    update.next()?;
                }
            }
        }
        drop(update);
        self.db
            .execute("DELETE FROM asset WHERE number NOT IN (SELECT asset FROM asset_record)")?;
        Ok(())
    }

    /// The records of all assets. A device that is only known from events is
    /// left out if none named it since then.
    pub fn asset_records(&self, since: Millis) -> Result<Vec<Stored>, Error> {
        let mut rows = self.db.prepare(
            "SELECT connector,asset,first_at,last_at,body FROM asset_record AS one
             WHERE last_at>=? OR EXISTS(SELECT 1 FROM asset_record AS other
                 WHERE other.asset=one.asset AND connector<>'') ORDER BY seq",
        )?;
        rows.bind((1, since))?;
        let mut records = Vec::new();
        while rows.next()? == sqlite::State::Row {
            records.push(Stored {
                connector: rows.read(0)?,
                asset: rows.read(1)?,
                first_at: rows.read(2)?,
                last_at: rows.read(3)?,
                record: serde_json::from_str(&rows.read::<String, _>(4)?)?,
            });
        }
        Ok(records)
    }

    pub fn contacts(&self, since: Millis, limit: usize) -> Result<Vec<Contact>, Error> {
        let mut rows = self.db.prepare(
            "SELECT source,target FROM asset_contact WHERE last_at>=? ORDER BY last_at DESC LIMIT ?",
        )?;
        rows.bind((1, since))?;
        rows.bind((2, count(limit)))?;
        let mut contacts = Vec::new();
        while rows.next()? == sqlite::State::Row {
            contacts.push(Contact {
                from: rows.read(0)?,
                to: rows.read(1)?,
            });
        }
        Ok(contacts)
    }

    /// What the events of the open incidents are about.
    pub fn involved(&self, limit: usize) -> Result<Vec<Involved>, Error> {
        let mut rows = self.db.prepare(
            "SELECT number,severity,field,value FROM incident
             JOIN incident_part ON incident=number
             WHERE state IN ('waiting','running')
             AND field IN ('host','user','src_ip','dst_ip') ORDER BY number DESC LIMIT ?",
        )?;
        rows.bind((1, count(limit)))?;
        let mut involved = Vec::new();
        while rows.next()? == sqlite::State::Row {
            involved.push(Involved {
                incident: rows.read(0)?,
                severity: value(&rows.read::<String, _>(1)?)?,
                field: rows.read(2)?,
                value: rows.read(3)?,
            });
        }
        Ok(involved)
    }

    /// When a connector was heard last.
    pub fn receptions(&self) -> Result<BTreeMap<String, Millis>, Error> {
        let mut rows = self.db.prepare("SELECT connector,last_at FROM reception")?;
        let mut last = BTreeMap::new();
        while rows.next()? == sqlite::State::Row {
            last.insert(rows.read(0)?, rows.read(1)?);
        }
        Ok(last)
    }
}
