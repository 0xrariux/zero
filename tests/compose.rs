// SPDX-License-Identifier: GPL-3.0-only
use serde_json::{Value, json};
use std::{fs, process::Command};

const FILES: [&str; 3] = [
    "examples/rules/range_fits.zero",
    "examples/rules/tile_changed.zero",
    "examples/rules/sample_event.zero",
];
fn invoke(args: &[&str], ok: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_zero"))
        .arg("compose")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(if ok { 0 } else { 1 }),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    if !ok {
        assert_eq!(v["certified"], false)
    }
    v
}

#[test]
fn short_circuit_by_value() {
    for (x, y, z, t, r, fits) in [
        (56u64, 64, 5120, 5120, 1, true),
        (57, 64, 5120, 5120, 0, false),
        (u64::MAX, 64, 5120, 5120, 0, false),
        (56, 64, 5119, 5120, 0, true),
        (56, 64, 65280, 65280, 1, true),
        (56, 64, 65281, 5120, 0, true),
        (56, 64, 5120, 0, 0, true),
        (0, 7, 0, 1, 0, false),
    ] {
        let mut args = vec!["run", "sample_event"];
        let vals = [x, y, z, t].map(|v| v.to_string());
        args.extend(vals.iter().map(String::as_str));
        args.push("--");
        args.extend(FILES);
        let v = invoke(&args, true);
        assert_eq!(v["result"], r);
        assert_eq!(
            v["trace"],
            if fits {
                json!(["sample_event", "range_fits", "tile_changed"])
            } else {
                json!(["sample_event", "range_fits"])
            }
        );
    }
}
#[test]
fn graph_diagnostics() {
    let dir = format!("target/errors-{}", std::process::id());
    fs::create_dir_all(&dir).unwrap();
    let a = format!("{dir}/a.zero");
    let b = format!("{dir}/b.zero");
    let origin = "import fn b(u64) -> u64\nexport fn a(x:u64)->u64 {return b(x)}";
    fs::write(&a, origin).unwrap();
    let reject = |files: &[&str], msg: &str| {
        let mut args = vec!["check"];
        args.extend_from_slice(files);
        let r = invoke(&args, false);
        assert!(r["issue"].as_str().unwrap().contains(msg), "{r}");
    };
    reject(&[&a], "undefined symbol");
    reject(&[&a, &a], "collision");
    fs::write(&b, "export fn b(u64arg:u64, y:u64)->u64 {return 1}").unwrap();
    reject(&[&b, &a], "signature mismatch");
    fs::write(
        &b,
        "import fn a(u64) -> u64\nexport fn b(t:u64)->u64 {return a(t)}",
    )
    .unwrap();
    reject(&[&a, &b], "recursion");
    for (bad, msg) in [
        (origin.replace("b(x)", "b(x,x)"), "u64 arguments"),
        (origin.replace("b(x)", "missing(x)"), "imported signature"),
        (origin.replace("fn a", "fn b"), "recursion"),
        (origin.replace("export", "@no_stack\nexport"), "@no_stack"),
        (origin.replace("(u64)", "(u32)"), "u64"),
        (origin.replace("b(x)", "b(18446744073709551616)"), "literal"),
    ] {
        fs::write(&a, bad).unwrap();
        reject(&[&a, &b], msg);
    }
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn transitive_bound_and_generic_literals() {
    let dir = format!("target/compose-{}", std::process::id());
    fs::create_dir_all(&dir).unwrap();
    let srcs = [
        "export fn nonzero(a:u64)->u64 {return if a > 0 {1} else {0}}",
        "import fn nonzero(u64)->u64\nexport fn test_flag(p:u64)->u64 {return nonzero(p)}",
        "import fn test_flag(u64)->u64\nexport fn run_flag(q:u64)->u64 {let v=test_flag(q)\nreturn if v != 1 {test_flag(18446744073709551615)} else {v}}",
    ];
    let paths: [String; 3] = std::array::from_fn(|i| format!("{dir}/unit{i}.zero"));
    for (p, s) in paths.iter().zip(srcs) {
        fs::write(p, s).unwrap()
    }
    fs::write(
        format!("{dir}/unit0.json"),
        r#"{"inputs":["foo"],"all":[{"left":["foo"],"op":"!=","right":[0]}]}"#,
    )
    .unwrap();
    let out = format!("{dir}/obj");
    let [a, b, c] = paths.each_ref().map(String::as_str);
    let r = invoke(&["emit", "bare", &out, c, a, b], true);
    assert_eq!(r["objects"]["run_flag"]["max_stack"], 64);
    assert_eq!(r["objects"]["test_flag"]["max_stack"], 32);
    let v = invoke(&["run", "run_flag", "0", "--", c, b, a], true);
    assert_eq!(v["result"], 1);
    assert_eq!(
        v["trace"],
        json!(["run_flag", "test_flag", "nonzero", "test_flag", "nonzero"])
    );
}
