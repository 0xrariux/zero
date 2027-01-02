// SPDX-License-Identifier: GPL-3.0-only
use serde_json::{Value, json};
use std::fs;
use std::process::Command;

const API: &str = "examples/modules/interfaces/regions.copy_checked.zmi";

fn describe(target: &str, path: &str, valid: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_zero"))
        .args(["module", "describe", target, path])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.success(), valid, "{v}");
    v
}

fn temp(label: &str) -> String {
    format!("target/{label}-{}.zmi", std::process::id())
}

#[test]
fn semantic_identity_and_target_separation() {
    let original = describe("linux", API, true);
    let mut v: Value = serde_json::from_slice(&fs::read(API).unwrap()).unwrap();
    v["comment"] = json!("Same effect relation");
    let file = temp("normalization");
    fs::write(&file, v.to_string()).unwrap();
    assert_eq!(original, describe("linux", &file, true));
    for profile in ["macos", "bare", "boot"] {
        assert_ne!(
            original["contract_sha256"],
            describe(profile, &file, true)["contract_sha256"]
        );
    }
    v["limit"] = json!(12);
    fs::write(&file, v.to_string()).unwrap();
    assert_ne!(
        original["contract_sha256"],
        describe("linux", &file, true)["contract_sha256"]
    );
    fs::remove_file(file).unwrap();
}

#[test]
fn unknown_effects_and_ambiguous_declarations_fail_closed() {
    let file = temp("contract");
    let src = fs::read_to_string(API).unwrap();
    for change in [
        src.replace("copy-or-refuse", "may-restore"),
        src.replace("whole-source", "consumed-only"),
        src.replace("caller-exclusive", "from-input"),
        src.replace("\"format\": 1", "\"format\": 1, \"format\": 1"),
        src.replace("\"limit\": 64", "\"limit\": 65536"),
        src.replace("\"stack\": 0", "\"stack\": 15"),
    ] {
        fs::write(&file, change).unwrap();
        assert_eq!(describe("linux", &file, false)["certified"], false);
    }
    fs::remove_file(file).unwrap();
}

#[test]
fn closed_graph_cannot_hide_a_module_obligation() {
    let result = Command::new(env!("CARGO_BIN_EXE_zero"))
        .args([
            "compose",
            "check",
            "examples/modules/messages/copy_message.zero",
            "examples/views/check_message.zero",
            "examples/rules/range_fits.zero",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("external region call requires zero module emit")
    );
}
