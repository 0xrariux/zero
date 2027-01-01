// SPDX-License-Identifier: GPL-3.0-only
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

const DIRECT: &str = "examples/regions/copy_checked.zero";
const MESSAGE: &str = "examples/regions/copy_message.zero";
const SAMPLE: &str = "examples/regions/record_sample.zero";
const DEPS: [&str; 5] = [
    "examples/views/check_message.zero",
    "examples/views/check_sample.zero",
    "examples/rules/sample_event.zero",
    "examples/rules/range_fits.zero",
    "examples/rules/tile_changed.zero",
];
fn zero() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zero"))
}

#[test]
fn rejects_fabrication_escape_and_unvalidated_fields() {
    let path = format!("target/bad-region-{}.zero", std::process::id());
    for (file, before, after, issue) in [
        (DIRECT, "dst: grant", "dst: u64", "grant"),
        (DIRECT, "dst: grant", "dst: bytes", "grant"),
        (DIRECT, "src, dst,", "src, src,", "write grant"),
        (DIRECT, "src, dst,", "src, 42,", "write grant"),
        (DIRECT, "src, dst,", "src, offset,", "write grant"),
        (
            DIRECT,
            "return copy_checked",
            "return store",
            "copy_checked",
        ),
        (DIRECT, "n, 64", "n, n", "static"),
        (DIRECT, "n, 64", "n, 0", "positive"),
        (
            DIRECT,
            "return copy_checked",
            "let part = restrict(src, 1, 7)\n    return copy_checked",
            "dst",
        ),
        (
            DIRECT,
            "return copy_checked",
            "let part = restrict(dst, 1, 7)\n    return copy_checked",
            "write grant",
        ),
        (
            DIRECT,
            "return copy_checked",
            "let part = restrict(dst, 1, 7)\n    return part\n    return copy_checked",
            "copy_checked",
        ),
        (
            DIRECT,
            "return copy_checked",
            "let part = restrict(dst, 4095, 2)\n    return copy_checked",
            "end",
        ),
        (
            DIRECT,
            "return copy_checked",
            "@byte_register(0)\n    return copy_checked",
            "volatile",
        ),
        (
            MESSAGE,
            "payload, destination",
            "payload, m.offset",
            "write grant",
        ),
        (MESSAGE, "extent(destination)", "m.length", "extent"),
        (
            MESSAGE,
            "m.offset, m.length",
            "descriptor.offset, m.length",
            "expected 'm'",
        ),
        (
            MESSAGE,
            "m.offset, m.length",
            "m.offset, m.other",
            "unknown field",
        ),
        (
            MESSAGE,
            "let m = validate",
            "return m.offset\n    let m = validate",
            "let",
        ),
        (MESSAGE, "else 0", "else 1", "status"),
        (SAMPLE, "bytes_of(s.score)", "sample", "bytes_of"),
        (SAMPLE, "s.offset, 8", "s.offset, 9", "exactly one field"),
        (SAMPLE, "s.offset, 8", "s.offset, 7", "exactly one field"),
    ] {
        let src = fs::read_to_string(file).unwrap();
        assert!(src.contains(before));
        fs::write(&path, src.replacen(before, after, 1)).unwrap();
        let out = zero()
            .args(["compose", "check", &path])
            .args(DEPS)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{after}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let diag = report["issue"].as_str().unwrap();
        assert!(
            diag.starts_with(&format!("{path}:")) && diag.contains(issue),
            "{after} · {diag}"
        );
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn scalar_calls_cannot_supply_grants() {
    let file = format!("target/forged-grant-{}.zero", std::process::id());
    fs::write(&file,"import fn copy_checked(u64,u64,u64,u64) -> u64\nexport fn fake(a: u64) -> u64 {\n    return copy_checked(a,a,a,a)\n}\n").unwrap();
    let out = zero()
        .args(["compose", "check", &file, DIRECT])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("grant signature mismatch")
    );
    fs::remove_file(file).unwrap();
}

fn transfer(line: &str) -> std::process::Output {
    let mut child = zero()
        .args(["compose", "transfer", "copy_checked", "--", DIRECT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{line}").unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn full_source_disjointness_and_empty_grants() {
    let input = "0011223380feff00";
    for (args, want) in [
        ("0 4 3 1 1 0 1", "0 0011223380feff00"),
        ("0 4 0 8 1 4 4", "1 0011223300112233"),
        ("0 4 4 3 1 0 4", "0 0011223380feff00"),
        ("0 4 4 4 0 0 4", "0 0011223380feff00"),
        ("0 4 4 4 2 0 4", "0 0011223380feff00"),
        ("2 3 3 0 1 0 0", "1 0011223380feff00"),
        ("8 0 8 0 0 0 0", "0 0011223380feff00"),
        ("8 0 8 0 1 0 0", "1 0011223380feff00"),
        ("0 1 2 1 1 18446744073709551615 1", "0 0011223380feff00"),
    ] {
        let out = transfer(&format!("{input} {args}"));
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), want);
    }
    for args in [
        "8 1 0 1 1 0 1",
        "0 1 8 1 1 0 1",
        "0 1 1 18446744073709551615 1 0 1",
    ] {
        let out = transfer(&format!("{input} {args}"));
        assert_eq!(out.status.code(), Some(1));
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("allocation")
        );
    }
}
