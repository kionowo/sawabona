//! How a YAML target-set file is read, pinned case by case.
//!
//! A target-set file is configuration, but a value read differently changes
//! which figures a target set describes. `tests/fixtures/yaml_reading.json`
//! holds a corpus — the YAML file the engine ships, every scalar form a field
//! can take (YAML 1.1 booleans, octal, `~`, tags, …), anchors, merge keys,
//! duplicate keys, several documents — and, for each, what the reader produced
//! when it was `serde_yaml` 0.9.34, the library the kernel used until it was
//! replaced by `serde-saphyr`: the parsed configuration as JSON, or a refusal.
//!
//! The reader must keep producing exactly that. Error messages are not pinned
//! (they belong to the library), only whether a file is accepted and what it
//! means. The file `to_yaml_file` writes must read back as what was written,
//! and so must what the old writer wrote (`written` in the fixture).
//!
//! The expected results are a record, not a target: do not re-record them to
//! make this pass. Where the reader departs from the record on purpose, the
//! case is listed in `DEVIATIONS` with the reason; each one refuses a file
//! `serde_yaml` read, or accepts a file it refused — none reads an accepted file
//! as a different value.

use sawabona_proof::targets::{TargetSetLoader, TargetSetRegistry, TargetSetsConfig};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/yaml_reading.json"
);

/// `(case, what it now reads as, why)`. "refused", or the name of the case whose
/// recorded result it now shares.
const DEVIATIONS: &[(&str, &str, &str)] = &[
    (
        "nel-in-quoted",
        "refused",
        "a raw U+0085 is a line break to YAML 1.1 (serde_yaml folded it to a space) \
         and a character to YAML 1.2: refused rather than read either way",
    ),
    (
        "figure_count=!!str 24",
        "refused",
        "serde_yaml read a scalar explicitly tagged as a string into the usize \
         field as 24; serde-saphyr refuses the contradiction",
    ),
    (
        "figure_count=!!float 24",
        "refused",
        "serde_yaml read a scalar explicitly tagged as a float into the usize \
         field as 24; serde-saphyr refuses it",
    ),
    (
        "name=!!null ~",
        "refused",
        "explicit core-schema tags that contradict the field's type: serde_yaml \
         ignored the tag and kept the text, serde-saphyr refuses",
    ),
    ("name=!!bool yes", "refused", "as name=!!null ~"),
    ("name=!!int 5", "refused", "as name=!!null ~"),
    ("name=!!float 1.5", "refused", "as name=!!null ~"),
    (
        "figure_count=!!int '24'",
        "figure_count=24",
        "serde_yaml refused a quoted scalar tagged !!int for a usize field; \
         serde-saphyr reads it as the integer the tag names",
    ),
];

fn scratch(tag: &str, i: usize, ext: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sawabona-yaml-reading-{}-{tag}-{i}.{ext}",
        std::process::id()
    ))
}

fn read(path: &Path) -> Result<Value, String> {
    TargetSetsConfig::from_yaml_file(path).map(|c| serde_json::to_value(c).unwrap())
}

/// What the loader does with the same bytes under each YAML extension.
fn loaded(path: &Path) -> Value {
    let registry = TargetSetRegistry::new();
    match TargetSetLoader::load_from_file(&registry, path) {
        Ok(n) => {
            let mut names = registry.list().unwrap();
            names.sort();
            let metadata: Vec<Value> = names
                .iter()
                .map(|n| serde_json::to_value(registry.get_metadata(n).unwrap()).unwrap())
                .collect();
            json!({"count": n, "names": names, "metadata": metadata})
        }
        Err(_) => json!("refused"),
    }
}

fn outcome(yaml: &str, i: usize) -> (Value, Option<String>, Option<String>, Value) {
    let path = scratch("in", i, "yaml");
    std::fs::write(&path, yaml).unwrap();
    let result = read(&path);
    let load_yaml = loaded(&path);
    let yml = scratch("in", i, "yml");
    std::fs::write(&yml, yaml).unwrap();
    assert_eq!(loaded(&yml), load_yaml, "case {i}: .yml and .yaml differ");
    let _ = std::fs::remove_file(&yml);
    let (value, error, written) = match result {
        Ok(v) => {
            let config: TargetSetsConfig = serde_json::from_value(v.clone()).unwrap();
            let out = scratch("out", i, "yaml");
            config.to_yaml_file(&out).expect("write");
            let written = std::fs::read_to_string(&out).unwrap();
            let _ = std::fs::remove_file(&out);
            (json!({"ok": v}), None, Some(written))
        }
        Err(e) => (json!("refused"), Some(e), None),
    };
    let _ = std::fs::remove_file(&path);
    (value, error, written, load_yaml)
}

#[test]
fn yaml_target_sets_read_as_recorded() {
    let text = std::fs::read_to_string(FIXTURE).expect("fixture");
    let mut fixture: Value = serde_json::from_str(&text).unwrap();
    let record = std::env::var_os("SAWABONA_RECORD_YAML_READING").is_some();
    let cases = fixture["cases"].as_array_mut().unwrap();
    assert!(cases.len() > 150, "the corpus shrank");
    let mut failures = Vec::new();
    let recorded: std::collections::HashMap<String, Value> = cases
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c["result"].clone()))
        .collect();

    for (i, case) in cases.iter_mut().enumerate() {
        let name = case["name"].as_str().unwrap().to_string();
        let yaml = case["yaml"].as_str().unwrap().to_string();
        let (result, error, written, load) = outcome(&yaml, i);

        if record {
            println!("{name:<60} {}", error.as_deref().unwrap_or("ok"));
            case["result"] = result;
            case["loaded"] = load;
            case["written"] = written.map(Value::String).unwrap_or(Value::Null);
            continue;
        }

        let deviation = DEVIATIONS.iter().find(|(n, _, _)| *n == name);
        let expected = match deviation {
            Some((_, "refused", _)) => json!("refused"),
            Some((_, other, _)) => recorded[*other].clone(),
            None => case["result"].clone(),
        };
        if expected != result {
            failures.push(format!(
                "{name}: expected {expected} got {result} ({error:?})"
            ));
            continue;
        }
        if deviation.is_none() && case["loaded"] != load {
            failures.push(format!(
                "{name}: loader expected {} got {load}",
                case["loaded"]
            ));
        }
        if let Some(v) = result.get("ok") {
            // What this writer writes reads back as what it wrote...
            let out = scratch("rt", i, "yaml");
            std::fs::write(&out, written.as_deref().unwrap()).unwrap();
            let back = read(&out);
            if back.as_ref() != Ok(v) {
                failures.push(format!("{name}: own round trip gave {back:?}"));
            }
            // ...and so does what the previous writer wrote.
            if let Some(old) = case["written"].as_str() {
                std::fs::write(&out, old).unwrap();
                let back = read(&out);
                if back.as_ref() != Ok(v) {
                    failures.push(format!("{name}: old writer's file read as {back:?}"));
                }
            }
            let _ = std::fs::remove_file(&out);
        }
    }

    if record {
        let mut text = serde_json::to_string_pretty(&fixture).unwrap();
        text.push('\n');
        std::fs::write(FIXTURE, text).unwrap();
        return;
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
