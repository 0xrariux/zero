// SPDX-License-Identifier: GPL-3.0-only
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

const MESSAGE: &str = "examples/views/check_message.zero";
const RULE: &str = "examples/rules/range_fits.zero";
fn zero() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zero"))
}

#[test]
fn layout_errors_have_locations() {
    let path = format!("target/layout-{}.zero", std::process::id());
    let src = fs::read_to_string(MESSAGE).unwrap();
    for (before, after, issue) in [
        ("size 16", "size 15", "divide"),
        ("size 16", "size 4096", "size"),
        ("size 16", "size 18446744073709551616", "immediate"),
        ("align 8", "align 0", "alignment"),
        ("align 8", "align 4", "natural"),
        ("little", "big", "little"),
        ("u32 @8", "u32 @10", "natural"),
        ("u16 @14", "u16 @16", "outside"),
        ("u16 @14", "u16 @65535", "overflows"),
        ("u16 @14", "u16 @12", "overlapping"),
        ("flags:", "kind:", "duplicate"),
        ("kind:", "if:", "reserved"),
        ("kind:", "12bad:", "identifier"),
        ("kind: u16", "kind: i16", "u16"),
        ("m.kind", "m.unknown", "unknown field"),
        ("return if let", "return m.kind if let", "expected 'if'"),
        ("else { 2 }", "else { m.flags }", "expected '2'"),
        (
            "read(MessageV1, view)",
            "read(MessageV1, capacity)",
            "expected 'view'",
        ),
        ("m.length, capacity", "m.length, m.length", "unused scalar"),
        ("m.kind == 1", "m.kind == 4096", "12-bit"),
        ("m.flags == 0", "m.kind == 0", "duplicate"),
        ("view: bytes", "view: u64", "bytes"),
        ("let m =", "let view =", "duplicate"),
    ] {
        assert!(src.contains(before));
        fs::write(&path, src.replacen(before, after, 1)).unwrap();
        let out = zero().args(["check", &path]).output().unwrap();
        let error = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{after}");
        assert!(
            error.starts_with(&format!("{path}:")) && error.contains(issue),
            "{after}: {error}"
        );
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn layout_inspection_and_short_trace() {
    let out = zero().args(["inspect", MESSAGE]).output().unwrap();
    assert!(out.status.success());
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["size"], 16);
    assert_eq!(info["align"], 8);
    assert_eq!(info["holes"], json!([]));
    assert_eq!(
        info["fields"][2],
        json!({"name":"kind","offset":12,"width":2})
    );
    for (input, expected) in [
        ("0 - 64", Some(2)),
        ("1 - 64", None),
        ("0 -", None),
        ("15 38000000000000000800000001000000 64", Some(2)),
        ("16 38000000000000000800000001000000 64", Some(1)),
        ("16 38000000000000000800000001000000 63", Some(0)),
    ] {
        let mut child = zero()
            .args(["compose", "decode", "check_message", "--", MESSAGE, RULE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{input}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.success(), expected.is_some());
        if let Some(value) = expected {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["result"], value);
            if value == 2 {
                assert_eq!(report["trace"], json!(["check_message"]));
            }
        }
    }
}

#[test]
fn bytes_are_distinct_from_scalars_and_entry_metadata() {
    let path = format!("target/entry-view-{}.zero", std::process::id());
    let src = fs::read_to_string("examples/views/start.zero").unwrap();
    for (before, after, issue) in [
        ("bytes, u64", "u64, u64", "bytes/scalar"),
        ("load64(8)", "load64(16)", "metadata"),
        ("choose8(result, 32", "choose8(result, 256", "byte constant"),
    ] {
        assert!(src.contains(before));
        fs::write(&path, src.replacen(before, after, 1)).unwrap();
        let out = zero()
            .args(["boot", "check", &path, MESSAGE, RULE])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8(out.stdout).unwrap().contains(issue));
    }
    fs::write(&path, "import fn check_message(u64, u64) -> u64\nexport fn caller(a: u64, b: u64) -> u64 {\n    return check_message(a, b)\n}\n").unwrap();
    let out = zero()
        .args(["compose", "check", &path, MESSAGE, RULE])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("bytes/scalar")
    );
    fs::remove_file(path).unwrap();
}
