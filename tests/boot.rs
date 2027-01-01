// SPDX-License-Identifier: GPL-3.0-only
use serde_json::Value;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use serde_json::json;
use std::fs;
use std::process::Command;

const SOURCES: [&str; 4] = [
    "examples/boot/start.zero",
    "examples/rules/range_fits.zero",
    "examples/rules/tile_changed.zero",
    "examples/rules/sample_event.zero",
];

fn boot(args: &[&str], ok: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_zero"))
        .arg("boot")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(if ok { 0 } else { 1 }),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    if !ok {
        assert_eq!(report["certified"], false)
    }
    report
}

#[test]
fn entry_language_rejects_bad_effects() {
    let path = format!("target/bad-entry-{}.zero", std::process::id());
    let src = fs::read_to_string(SOURCES[0]).unwrap();
    let mut args = vec!["check", path.as_str()];
    args.extend(&SOURCES[1..]);
    for (before, after, message) in [
        ("init_stack()", "write32(48, 0)", "init_stack"),
        ("load64(0)", "load64(1)", "misaligned"),
        ("load64(24)", "load64(32)", "outside"),
        ("write32(48, 0)", "write32(24, 0)", "PL011"),
        ("write32(0, r)", "write32(0, score)", "range"),
        ("write32(0, r)", "write32(0, 256)", "range"),
        (
            "wait_clear32(24, 5, 4096)",
            "wait_clear32(0, 5, 4096)",
            "PL011 wait",
        ),
        (
            "wait_clear32(24, 5, 4096)",
            "wait_clear32(24, 5, 0)",
            "positive bound",
        ),
        ("wait_clear32(24, 5, 4096)", "", "TXFF wait"),
        ("halt(1)", "halt(0)", "failure"),
        ("current_el()", "asm(0)", "primitive"),
        ("halt(0)", "return 0", "primitive"),
        ("add8(range, 48)", "add8(missing, 48)", "binding"),
    ] {
        assert!(src.contains(before));
        fs::write(&path, src.replacen(before, after, 1)).unwrap();
        let err = boot(&args, false);
        assert!(
            err["issue"].as_str().unwrap().contains(message),
            "{before}: {err}"
        );
    }
}

#[test]
fn boot_only_accepts_a_closed_graph() {
    let mut args = vec!["check"];
    args.extend(SOURCES);
    let ir = boot(&args, true);
    assert_eq!(ir["ir"]["slots"], 11);
    assert_eq!(ir["order"][3], "_start");
    assert_eq!(ir["placement"]["__input_end"], 0x40600020);
    assert!(
        boot(&args[..4], false)["issue"]
            .as_str()
            .unwrap()
            .contains("undefined symbol")
    );
    args.push(SOURCES[1]);
    assert!(
        boot(&args, false)["issue"]
            .as_str()
            .unwrap()
            .contains("collision")
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn primitives_work_without_the_three_predicates() {
    let tmp = format!("target/other-entry-{}", std::process::id());
    fs::create_dir_all(&tmp).unwrap();
    let file = format!("{tmp}/different.zero");
    fs::write(
        &file,
        "entry fn _start() -> never {
        init_stack()
        let number = load64(16)
        let byte = add8(number, 7)
        wait_clear32(24, 5, 3)
        write32(0, byte)
        halt(0)
    } on_error { halt(1) }
    ",
    )
    .unwrap();
    let dir = format!("{tmp}/obj");
    let r = boot(&["emit", &dir, &file], true);
    let proof = &r["objects"]["_start"]["proof"];
    assert_eq!(proof["max_stack"], 16);
    assert_eq!(proof["max_status_reads"], 3);
    assert_eq!(proof["sites"], json!([]));
    assert_eq!(proof["steps"][1]["effects"]["read64_le"], 0x40600010);
}
