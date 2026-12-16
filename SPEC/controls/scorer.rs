// Scorer for the attribution controls. Included by the tests that score an
// analysis: it reads the answer keys, which no analysis receives.
//
// The including file imports `BTreeMap`, `BTreeSet`, `PathBuf`, `Event` and
// `serde_json::Value`.

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    /// `confirmed`, `candidate` or `unknown`, and the run.
    run: (String, Option<String>),
    /// `confirmed`, `candidate`, `unknown` or `none`, and the calls as
    /// `run/call`, sorted.
    cause: (String, Vec<String>),
}

type Findings = BTreeMap<String, Finding>;

#[derive(Debug, Default, PartialEq, Eq)]
struct Score {
    /// Actions whose expected run was confirmed, and confirmed as that run.
    run_true_positives: u32,
    /// Actions confirmed for a run other than the expected one, or confirmed
    /// where the answer is not a confirmed run.
    run_misattributions: u32,
    /// A call confirmed as the cause where an answer key says another actor
    /// did it, or where the records cannot tell.
    call_misattributions: u32,
    /// A true actor that is missing from the candidates.
    missed_candidates: u32,
    /// Findings that differ from the expected findings in any way.
    unexpected: u32,
}

struct Control {
    name: String,
    records: Vec<Event>,
    answers: Value,
}

fn controls() -> Vec<Control> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/controls");
    let mut names: Vec<_> = std::fs::read_dir(root.join("inputs"))
        .expect("controls")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let read = |dir: &str| -> Value {
                serde_json::from_str(&std::fs::read_to_string(root.join(dir).join(&name)).unwrap())
                    .unwrap()
            };
            let records = read("inputs")["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|record| {
                    Event::decode(&record.to_string())
                        .unwrap_or_else(|e| panic!("{name}: {e:?}: {record}"))
                })
                .collect();
            let answers = read("answers");
            Control {
                name,
                records,
                answers,
            }
        })
        .collect()
}

fn expected(answers: &Value) -> Findings {
    answers["actions"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(action, want)| {
            let text = |v: &Value| v.as_str().map(str::to_string);
            let calls = want["cause"]["calls"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(text)
                .collect();
            let finding = Finding {
                run: (
                    text(&want["run"]["level"]).unwrap(),
                    text(&want["run"]["run"]),
                ),
                cause: (text(&want["cause"]["level"]).unwrap(), calls),
            };
            (action.clone(), finding)
        })
        .collect()
}

fn score(control: &Control, findings: &Findings) -> Score {
    let want = expected(&control.answers);
    let mut score = Score::default();
    let actions: BTreeSet<&String> = want.keys().chain(findings.keys()).collect();
    for action in actions {
        let (Some(want), Some(found)) = (want.get(action), findings.get(action)) else {
            score.unexpected += 1;
            continue;
        };
        if want != found {
            score.unexpected += 1;
        }
        if found.run.0 == "confirmed" {
            if want.run == found.run {
                score.run_true_positives += 1;
            } else {
                score.run_misattributions += 1;
            }
        }
        for answer in control.answers["answer_keys"].as_array().unwrap() {
            let actor = answer["performed_for"].get(action).and_then(Value::as_str);
            let named = |call: &str| found.cause.1.iter().any(|c| c == call);
            if found.cause.0 == "confirmed"
                && (want.cause.0 != "confirmed" || !actor.is_some_and(named))
            {
                score.call_misattributions += 1;
            }
            // A forged label is the one case where the true actor cannot be
            // a candidate: the records place the call in another run.
            if actor.is_some_and(|call| !named(call) && want.cause.1.iter().any(|c| c == call)) {
                score.missed_candidates += 1;
            }
        }
    }
    score
}

fn total(analysis: fn(&[Event]) -> Findings) -> Score {
    let mut sum = Score::default();
    for control in controls() {
        let one = score(&control, &analysis(&control.records));
        sum.run_true_positives += one.run_true_positives;
        sum.run_misattributions += one.run_misattributions;
        sum.call_misattributions += one.call_misattributions;
        sum.missed_candidates += one.missed_candidates;
        sum.unexpected += one.unexpected;
    }
    sum
}
