//! How a challenge configuration file is read, pinned case by case.
//!
//! The challenge configuration decides what the engine signs into every
//! challenge — the operations, their weights and parameters, the seed range,
//! the proof version — so a value read differently changes the proof the live
//! engine asks for. `tests/fixtures/yaml_reading.json` holds a corpus: the
//! files the engine ships (`config/challenges/*.yaml`, as written and with
//! CRLF, a BOM, directives, several documents), the YAML in its tests and docs,
//! every scalar form (YAML 1.1 booleans, octal, hex, `~`, empty, tags, large
//! integers, floats, timestamps, NEL/LS/PS, block scalars, …) in each kind of
//! field (string, bool, u8, u32, u64, usize, `[u64; 2]`, and the untyped
//! `serde_json::Value` of `params` and custom sequences, as value and as key),
//! anchors, aliases, merge keys, duplicate keys and depth. For each it records
//! what `ChallengeConfig::from_yaml_file` produced when it read YAML with
//! `serde_yaml` 0.9.34, before it was replaced by `serde-saphyr`: the
//! configuration as JSON, or a refusal (a parse error or a failed validation).
//!
//! The reader must keep producing exactly that. Error messages are not pinned
//! (they belong to the library), only whether a file is accepted and what it
//! means. Core never writes YAML, so there is no writer to check.
//!
//! Most cases change one `{slot}` of the fixture's `template`. Their result is
//! `{"slot": value}`, the value read at that slot's JSON pointer, when the rest
//! of the configuration reads exactly as `base` does, and the whole
//! configuration (`{"ok": ...}`) otherwise.
//!
//! The expected results are a record, not a target: do not re-record them to
//! make this pass. Where the reader departs from the record on purpose, the
//! case is listed in `DEVIATIONS` with the reason; each one refuses a file
//! `serde_yaml` read, or accepts a file it refused — none reads an accepted file
//! as a different value.

use sawabona_core::challenge::ChallengeConfig;
use serde_json::{json, Value};
use std::path::PathBuf;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/yaml_reading.json"
);

// Why a case departs from the record. The first group are refusals of a file
// `serde_yaml` read; the second accept a file it refused (no file it accepted
// reads as anything else).
const BREAKS: &str = "a raw U+0085, U+2028 or U+2029 is a line break to YAML 1.1 (serde_yaml \
     folded it to a space, or ended the line) and a character to YAML 1.2: refused rather \
     than read either way";
const BOM: &str = "a U+FEFF other than one at the start of the file above a blank or comment \
     line: libyaml kept it as content or shifted the first line by a column, serde-saphyr \
     skips it; refused";
const TAG_ON_STRING: &str = "a core-schema tag (!!int, !!float, !!bool, !!null) on a string \
     field or key: serde_yaml ignored the tag and kept the text, serde-saphyr refuses the \
     contradiction";
const TAG_ON_NUMBER: &str = "!!str, !!float or the non-specific `!` on an integer or bool \
     field: serde_yaml ignored the tag and read the number, serde-saphyr refuses it";
const UNKNOWN_TAG: &str = "an application tag (!foo, %TAG shorthand) or !!set/!!omap where \
     serde_yaml ignored it: refused (reject_unsupported_tags), as serde_yaml already refused \
     such a tag in params and custom sequences";
const TIMESTAMP: &str = "!!timestamp in an untyped value: serde_yaml kept the text, \
     serde-saphyr refuses it";
const NON_FINITE: &str = ".inf, .nan or a number beyond f64 (1e999) in an untyped value: \
     serde_yaml read the first two as null and the last as text; no serde-saphyr policy does \
     both, so they are refused (a proof parameter is never meant to be one)";
const BUDGET: &str = "nesting deeper than 64 or an alias expansion beyond 250 000 nodes, even \
     in an ignored field: refused by serde-saphyr's budget, where serde_yaml read it";
const TAGGED_QUOTED: &str = "a quoted scalar with an explicit !!int or !!bool tag: serde_yaml \
     refused it, serde-saphyr reads it as the value the tag names";
const NULL_TAGGED_EMPTY: &str = "!!null '' in an untyped value: serde_yaml refused it, \
     serde-saphyr reads null, as the tag says";
const NON_SPECIFIC_TAG: &str = "the non-specific tag `!` in an untyped value: serde_yaml \
     refused it, serde-saphyr reads the string YAML says it is";
const YAML_1_2_SYNTAX: &str = "syntax libyaml refused and YAML 1.2 allows (an empty implicit \
     key, a tab after `- `, an unknown %directive, a surrogate-pair escape): serde-saphyr \
     reads what it says";

const WEIGHT_OVERFLOW: &str = "enabled weights adding up to more than u32::MAX: serde_yaml read the file and validate() overflowed its u32 sum (a panic in a debug build); refused now, so the engine's u32 weighted draw cannot overflow either";

/// `(case, what it now reads as, why)`: "refused", the name of the case whose
/// recorded result it now shares, or `=` and the result as JSON.
const DEVIATIONS: &[(&str, &str, &str)] = &[
    ("weight=4294967295", "refused", WEIGHT_OVERFLOW),
    ("version=!!int 5", "refused", TAG_ON_STRING),
    ("version=!!int '5'", "refused", TAG_ON_STRING),
    ("version=!!int \"5\"", "refused", TAG_ON_STRING),
    ("version=!!int 0x18", "refused", TAG_ON_STRING),
    ("version=!!int 030", "refused", TAG_ON_STRING),
    ("version=!!int 1_000", "refused", TAG_ON_STRING),
    ("version=!!int 5.0", "refused", TAG_ON_STRING),
    ("version=!!int true", "refused", TAG_ON_STRING),
    ("version=!!float 5", "refused", TAG_ON_STRING),
    ("version=!!float 1.5", "refused", TAG_ON_STRING),
    ("version=!!float '1.5'", "refused", TAG_ON_STRING),
    ("version=!!bool true", "refused", TAG_ON_STRING),
    ("version=!!bool yes", "refused", TAG_ON_STRING),
    ("version=!!bool 'true'", "refused", TAG_ON_STRING),
    ("version=!!null ~", "refused", TAG_ON_STRING),
    ("version=!!null ''", "refused", TAG_ON_STRING),
    ("version=!!null x", "refused", TAG_ON_STRING),
    ("version=!foo bar", "refused", UNKNOWN_TAG),
    ("version=!foo 5", "refused", UNKNOWN_TAG),
    ("version=!foo", "refused", UNKNOWN_TAG),
    (
        "version=!<tag:yaml.org,2002:int> 5",
        "refused",
        TAG_ON_STRING,
    ),
    ("version=<NEL in double-quoted>", "refused", BREAKS),
    ("version=<LS in double-quoted>", "refused", BREAKS),
    ("version=<PS in double-quoted>", "refused", BREAKS),
    ("version=<NEL in single-quoted>", "refused", BREAKS),
    ("version=<BOM in value>", "refused", BOM),
    ("perm=!!int 5", "refused", TAG_ON_STRING),
    ("perm=!!int '5'", "refused", TAG_ON_STRING),
    ("perm=!!int \"5\"", "refused", TAG_ON_STRING),
    ("perm=!!int 0x18", "refused", TAG_ON_STRING),
    ("perm=!!int 030", "refused", TAG_ON_STRING),
    ("perm=!!int 1_000", "refused", TAG_ON_STRING),
    ("perm=!!int 5.0", "refused", TAG_ON_STRING),
    ("perm=!!int true", "refused", TAG_ON_STRING),
    ("perm=!!float 5", "refused", TAG_ON_STRING),
    ("perm=!!float 1.5", "refused", TAG_ON_STRING),
    ("perm=!!float '1.5'", "refused", TAG_ON_STRING),
    ("perm=!!bool true", "refused", TAG_ON_STRING),
    ("perm=!!bool yes", "refused", TAG_ON_STRING),
    ("perm=!!bool 'true'", "refused", TAG_ON_STRING),
    ("perm=!!null ~", "refused", TAG_ON_STRING),
    ("perm=!!null ''", "refused", TAG_ON_STRING),
    ("perm=!!null x", "refused", TAG_ON_STRING),
    ("perm=!foo bar", "refused", UNKNOWN_TAG),
    ("perm=!foo 5", "refused", UNKNOWN_TAG),
    ("perm=!foo", "refused", UNKNOWN_TAG),
    ("perm=!<tag:yaml.org,2002:int> 5", "refused", TAG_ON_STRING),
    ("perm=<NEL in double-quoted>", "refused", BREAKS),
    ("perm=<LS in double-quoted>", "refused", BREAKS),
    ("perm=<PS in double-quoted>", "refused", BREAKS),
    ("perm=<NEL in single-quoted>", "refused", BREAKS),
    ("perm=<BOM in value>", "refused", BOM),
    ("flag=!!str true", "refused", TAG_ON_NUMBER),
    ("flag=!!int true", "refused", TAG_ON_NUMBER),
    ("flag=!!bool 'true'", "flag=true", TAGGED_QUOTED),
    ("weight=!!str 5", "refused", TAG_ON_NUMBER),
    ("weight=!!int '5'", "weight=5", TAGGED_QUOTED),
    ("weight=!!int \"5\"", "weight=5", TAGGED_QUOTED),
    ("weight=!!float 5", "refused", TAG_ON_NUMBER),
    ("weight=!foo 5", "refused", UNKNOWN_TAG),
    ("weight=! 5", "refused", TAG_ON_NUMBER),
    ("ttl=!!str 5", "refused", TAG_ON_NUMBER),
    ("ttl=!!int '5'", "ttl=5", TAGGED_QUOTED),
    ("ttl=!!int \"5\"", "ttl=5", TAGGED_QUOTED),
    ("ttl=!!float 5", "refused", TAG_ON_NUMBER),
    ("ttl=!foo 5", "refused", UNKNOWN_TAG),
    ("ttl=! 5", "refused", TAG_ON_NUMBER),
    ("max_ops=!!str 5", "refused", TAG_ON_NUMBER),
    ("max_ops=!!int '5'", "max_ops=5", TAGGED_QUOTED),
    ("max_ops=!!int \"5\"", "max_ops=5", TAGGED_QUOTED),
    ("max_ops=!!float 5", "refused", TAG_ON_NUMBER),
    ("max_ops=!foo 5", "refused", UNKNOWN_TAG),
    ("max_ops=! 5", "refused", TAG_ON_NUMBER),
    ("pval=.inf", "refused", NON_FINITE),
    ("pval=-.inf", "refused", NON_FINITE),
    ("pval=+.inf", "refused", NON_FINITE),
    ("pval=.Inf", "refused", NON_FINITE),
    ("pval=.INF", "refused", NON_FINITE),
    ("pval=.nan", "refused", NON_FINITE),
    ("pval=.NaN", "refused", NON_FINITE),
    ("pval=.NAN", "refused", NON_FINITE),
    ("pval=1e999", "refused", NON_FINITE),
    ("pval=-1e999", "refused", NON_FINITE),
    ("pval=!!null ''", "pval=~", NULL_TAGGED_EMPTY),
    ("pval=!!timestamp 2001-12-14", "refused", TIMESTAMP),
    (
        "pval=! nonspecific",
        "={\"slot\": \"nonspecific\"}",
        NON_SPECIFIC_TAG,
    ),
    ("pval=! 5", "pval=\"5\"", NON_SPECIFIC_TAG),
    ("pval=!!set {a, b}", "refused", UNKNOWN_TAG),
    ("pval=!!omap [a: 1]", "refused", UNKNOWN_TAG),
    ("pval=!", "pval=\"\"", NON_SPECIFIC_TAG),
    ("pval=[0755, 0x1F, 1_000, .inf]", "refused", NON_FINITE),
    ("pval=<NEL in double-quoted>", "refused", BREAKS),
    ("pval=<LS in double-quoted>", "refused", BREAKS),
    ("pval=<PS in double-quoted>", "refused", BREAKS),
    ("pval=<NEL in single-quoted>", "refused", BREAKS),
    ("pval=<BOM in value>", "refused", BOM),
    ("op=.inf", "refused", NON_FINITE),
    ("op=-.inf", "refused", NON_FINITE),
    ("op=+.inf", "refused", NON_FINITE),
    ("op=.Inf", "refused", NON_FINITE),
    ("op=.INF", "refused", NON_FINITE),
    ("op=.nan", "refused", NON_FINITE),
    ("op=.NaN", "refused", NON_FINITE),
    ("op=.NAN", "refused", NON_FINITE),
    ("op=1e999", "refused", NON_FINITE),
    ("op=-1e999", "refused", NON_FINITE),
    ("op=!!null ''", "op=~", NULL_TAGGED_EMPTY),
    ("op=!!timestamp 2001-12-14", "refused", TIMESTAMP),
    (
        "op=! nonspecific",
        "={\"slot\": \"nonspecific\"}",
        NON_SPECIFIC_TAG,
    ),
    ("op=! 5", "op=\"5\"", NON_SPECIFIC_TAG),
    ("op=!!set {a, b}", "refused", UNKNOWN_TAG),
    ("op=!!omap [a: 1]", "refused", UNKNOWN_TAG),
    ("op=!", "op=\"\"", NON_SPECIFIC_TAG),
    ("op=:", "op=?", YAML_1_2_SYNTAX),
    ("op=[0755, 0x1F, 1_000, .inf]", "refused", NON_FINITE),
    ("op=<NEL in double-quoted>", "refused", BREAKS),
    ("op=<LS in double-quoted>", "refused", BREAKS),
    ("op=<PS in double-quoted>", "refused", BREAKS),
    ("op=<NEL in single-quoted>", "refused", BREAKS),
    ("op=<tab before value>", "op=x #comment", YAML_1_2_SYNTAX),
    ("op=<BOM in value>", "refused", BOM),
    ("pkey=!!int 5", "refused", TAG_ON_STRING),
    ("pkey=!foo k", "refused", UNKNOWN_TAG),
    ("pkey=<empty>", "pkey=''", YAML_1_2_SYNTAX),
    ("seed=[!!int '1', 2]", "seed=[1, 2]", TAGGED_QUOTED),
    ("seed=[1, !!str 2]", "refused", TAG_ON_NUMBER),
    ("angles=[.inf]", "refused", NON_FINITE),
    ("angles=[1e999]", "refused", NON_FINITE),
    ("base UTF-16 marker text", "refused", BOM),
    ("base with unknown directive", "base", YAML_1_2_SYNTAX),
    (
        "base enabled custom sequence dz .nan",
        "refused",
        NON_FINITE,
    ),
    ("base mirror_h type local tag", "refused", UNKNOWN_TAG),
    ("alias bomb in unknown field", "refused", BUDGET),
    ("deep nesting 200 in unknown field", "refused", BUDGET),
    ("deep maps 100 in params", "refused", BUDGET),
    (
        "surrogate pair escape",
        "pval=<astral plane>",
        YAML_1_2_SYNTAX,
    ),
    ("NEL at line end", "refused", BREAKS),
    ("LS at line end", "refused", BREAKS),
    ("PS at line end", "refused", BREAKS),
    ("tag shorthand with %TAG", "refused", UNKNOWN_TAG),
    ("local tag on field name", "refused", UNKNOWN_TAG),
    ("local tag on top-level mapping", "refused", UNKNOWN_TAG),
    ("local tag on parameters mapping", "refused", UNKNOWN_TAG),
    ("local tag on operations", "refused", UNKNOWN_TAG),
    ("local tag on enabled", "refused", UNKNOWN_TAG),
    ("local tag on weight", "refused", UNKNOWN_TAG),
    ("local tag on seed element", "refused", UNKNOWN_TAG),
];

/// What a deviation says the case now reads as.
fn deviation_result(now: &str, recorded: &std::collections::HashMap<String, Value>) -> Value {
    match now {
        "refused" => json!("refused"),
        _ => match now.strip_prefix('=') {
            Some(literal) => serde_json::from_str(literal).expect("deviation JSON"),
            None => recorded[now].clone(),
        },
    }
}

fn scratch(i: usize) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sawabona-core-yaml-reading-{}-{i}.yaml",
        std::process::id()
    ))
}

/// Reads a case. A panic is recorded as `"panicked"`: `validate` sums the
/// weights in `u32`, so a weight near `u32::MAX` overflows (a debug-build
/// panic). That is validation's business, not the reader's; the corpus only
/// pins that it happens on the same inputs.
fn read(yaml: &str, i: usize) -> Result<Value, String> {
    let path = scratch(i);
    std::fs::write(&path, yaml).unwrap();
    let result = std::panic::catch_unwind(|| {
        ChallengeConfig::from_yaml_file(&path)
            .map(|c| serde_json::to_value(c).unwrap())
            .map_err(|e| e.to_string())
    })
    .unwrap_or_else(|_| Err("panicked".to_string()));
    let _ = std::fs::remove_file(&path);
    result
}

/// The YAML of a case: written out, or the template with one slot changed.
fn yaml_of(fixture: &Value, case: &Value) -> String {
    if let Some(yaml) = case["yaml"].as_str() {
        return yaml.to_string();
    }
    let slot = case["slot"].as_str().unwrap();
    let mut text = fixture["template"].as_str().unwrap().to_string();
    for (key, default) in fixture["defaults"].as_object().unwrap() {
        let value = if key == slot {
            case["value"].as_str().unwrap()
        } else {
            default.as_str().unwrap()
        };
        text = text.replace(&format!("{{{key}}}"), value);
    }
    text
}

/// What a reading is recorded as (see the module comment).
fn result_of(fixture: &Value, case: &Value, read: &Result<Value, String>, base: &Value) -> Value {
    let config = match read {
        Ok(config) => config,
        Err(e) if e == "panicked" => return json!("panicked"),
        Err(_) => return json!("refused"),
    };
    if let Some(slot) = case["slot"].as_str() {
        let pointer = fixture["pointers"][slot].as_str().unwrap();
        if let (Some(got), Some(want)) = (config.pointer(pointer), base.pointer(pointer)) {
            let mut rest = config.clone();
            *rest.pointer_mut(pointer).unwrap() = want.clone();
            if &rest == base {
                return json!({ "slot": got });
            }
        }
    }
    json!({ "ok": config })
}

fn write_fixture(fixture: &Value) {
    let mut text = String::from("{\n");
    for key in ["template", "defaults", "pointers"] {
        text.push_str(&format!(" \"{key}\": {},\n", fixture[key]));
    }
    text.push_str(" \"cases\": [\n");
    let cases: Vec<String> = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| format!("  {c}"))
        .collect();
    text.push_str(&cases.join(",\n"));
    text.push_str("\n ]\n}\n");
    std::fs::write(FIXTURE, text).unwrap();
}

#[test]
fn challenge_configs_read_as_recorded() {
    let text = std::fs::read_to_string(FIXTURE).expect("fixture");
    let mut fixture: Value = serde_json::from_str(&text).unwrap();
    let record = std::env::var_os("SAWABONA_RECORD_YAML_READING").is_some();
    let cases = fixture["cases"].as_array().unwrap().clone();
    assert!(cases.len() > 2000, "the corpus shrank");

    let base_case = cases.iter().find(|c| c["name"] == "base").unwrap();
    let base = read(&yaml_of(&fixture, base_case), usize::MAX).expect("base reads");
    let recorded: std::collections::HashMap<String, Value> = cases
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c["result"].clone()))
        .collect();
    if !record {
        assert_eq!(json!({ "ok": base }), recorded["base"], "base");
    }

    let mut failures = Vec::new();
    let mut results = Vec::with_capacity(cases.len());
    for (i, case) in cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let reading = read(&yaml_of(&fixture, case), i);
        let result = result_of(&fixture, case, &reading, &base);
        if record {
            println!(
                "{name:<70} {}",
                reading
                    .as_ref()
                    .err()
                    .map_or("ok", |e| e.as_str())
                    .lines()
                    .next()
                    .unwrap_or("")
            );
            results.push(result);
            continue;
        }
        let expected = match DEVIATIONS.iter().find(|(n, _, _)| *n == name) {
            Some((_, now, _)) => deviation_result(now, &recorded),
            None => case["result"].clone(),
        };
        if expected != result {
            failures.push(format!(
                "{name}: expected {expected} got {result} ({:?})",
                reading.err()
            ));
        }
    }

    if record {
        for (case, result) in fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(results)
        {
            case["result"] = result;
        }
        write_fixture(&fixture);
        return;
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// Every deviation names a case that exists, so a renamed case cannot leave a
/// deviation that silently excuses nothing.
#[test]
fn deviations_name_real_cases() {
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("fixture")).unwrap();
    let names: Vec<&str> = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    for (i, (name, now, _)) in DEVIATIONS.iter().enumerate() {
        assert!(names.contains(name), "deviation for unknown case {name}");
        assert!(
            DEVIATIONS[..i].iter().all(|(n, _, _)| n != name),
            "deviation {name} listed twice"
        );
        assert!(
            *now == "refused" || now.starts_with('=') || names.contains(now),
            "deviation {name} points at unknown case {now}"
        );
    }
}
