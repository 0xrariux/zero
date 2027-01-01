// SPDX-License-Identifier: GPL-3.0-only
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};

struct Case(PathBuf);
impl Case {
    fn new(label: &str) -> Self {
        let d = PathBuf::from(format!("target/test-rule-{}-{label}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn put(&self, file: &str, s: &str) {
        fs::write(self.0.join(file), s).unwrap();
    }
    fn call(&self, args: &[&str], ok: bool) -> (String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_zero"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        assert_eq!(
            o.status.code(),
            Some(if ok { 0 } else { 1 }),
            "{args:?} {err}"
        );
        (String::from_utf8(o.stdout).unwrap(), err)
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn json(&self, args: &[&str], ok: bool) -> Value {
        serde_json::from_str(&self.call(args, ok).0).unwrap()
    }
    fn run(&self, args: &[u64]) -> u64 {
        let text = args.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut argv = vec!["run", "in.zero"];
        argv.extend(text.iter().map(String::as_str));
        self.call(&argv, true).0.trim().parse().unwrap()
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn audit(&self, ok: bool) -> Value {
        self.json(
            &[
                "audit-rule",
                "out.o",
                "--spec",
                "in.zero",
                "--contract",
                "c.json",
                "--json",
            ],
            ok,
        )
    }
}

#[test]
fn diagnostics_and_bounds() {
    let c = Case::new("types");
    for (expr, msg) in [
        ("x < 3", "type u64"),
        ("if 1 { 1 } else { 0 }", "type bool"),
        ("if x <= 3 && x { 1 } else { 0 }", "type bool"),
        ("if x > 5 { x == 6 } else { 0 }", "type bool"),
        ("if x > 5 { 0 } else { x == 6 }", "type u64"),
        ("if 1 < x < 3 { 1 } else { 0 }", "type u64"),
        ("(x == 0) + 1", "type u64"),
        ("x - (x < 1)", "type u64"),
        ("x << 64", "shift"),
        ("x << x", "shift"),
        ("18446744073709551616", "literal"),
        ("-1", "expression"),
        ("if x != 0 { 1 }", "else"),
        ("x + missing", "unknown name"),
    ] {
        c.put(
            "in.zero",
            &format!("export fn f(x:u64)->u64 {{return {expr}}}"),
        );
        let err = c.call(&["check", "in.zero", "--rule"], false).1;
        assert!(
            err.contains("in.zero:1:") && err.contains(msg),
            "{expr}: {err}"
        );
    }
    for source in [
        "export fn f(x:u64,x:u64)->u64 {return 1}",
        "export fn f(x:u64)->u64 {let x=2\nreturn x}",
        "export fn f(if:u64)->u64 {return 1}",
        "export fn f()->u64 {return 1}",
        "export fn f(a:u64,b:u64,c:u64,d:u64,e:u64)->u64 {return 0}",
    ] {
        c.put("in.zero", source);
        c.call(&["check", "in.zero"], false);
    }
    c.put("in.zero", "export fn foo(x:u64)->u64 {return x - 1}");
    for args in [
        vec![],
        vec!["-1"],
        vec!["18446744073709551616"],
        vec!["1", "2"],
    ] {
        let mut cmd = vec!["run", "in.zero"];
        cmd.extend(args);
        c.call(&cmd, false);
    }
    assert_eq!(c.run(&[0]), u64::MAX);
}

#[test]
fn precedence_high_bits_and_reuse() {
    let c = Case::new("eval");
    c.put(
        "in.zero",
        r#"export fn delta(x:u64,y:u64)->u64 {
        let d = x - y - 1 + x << 1
        let tie = if y >= x { y == x } else { x != 0 }
        return if tie && d > 0 { d + d } else { 18446744073709551615 }
    }"#,
    );
    for a in [0u64, 1, 2, 1 << 32, 1 << 63, u64::MAX] {
        for b in [0, 1, 2, 1 << 63, u64::MAX] {
            let d = a.wrapping_mul(3).wrapping_sub(b).wrapping_sub(1);
            assert_eq!(
                c.run(&[a, b]),
                if a >= b && d != 0 {
                    d.wrapping_mul(2)
                } else {
                    u64::MAX
                }
            );
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn independent_names_and_arity() {
    let c = Case::new("new");
    c.put(
        "in.zero",
        r#"@no_stack
    export fn screen(p:u64,q:u64,r:u64,s:u64)->u64 {
        let k = 18446744073709551615
        let ok = p << 0 < q && r == k
        return if ok && s != 0 { 1 } else { 0 }
    }"#,
    );
    c.put(
        "c.json",
        r#"{"inputs":["foo","bar","limit","flag"],"all":[
        {"left":["bar"],"op":">","right":["foo"]},
        {"left":[18446744073709551615],"op":"<=","right":["limit"]},
        {"left":["flag"],"op":">=","right":[1]}]}"#,
    );
    assert_eq!(c.run(&[2, 3, u64::MAX, 1]), 1);
    assert_eq!(c.run(&[2, 3, u64::MAX - 1, 1]), 0);
    c.call(&["emit-object", "in.zero", "-o", "out.o"], true);
    let r = c.audit(true);
    assert_eq!(r["certified"], true);
    assert_eq!(r["abi"]["arguments"][3]["register"], "X3");
    assert_eq!(r["machine_output"], r["contract_output"]);
    let mut stale = r;
    stale["machine_output"][0] = json!(0);
    c.put("stale.json", &stale.to_string());
    let refused = c.json(
        &[
            "audit-rule",
            "out.o",
            "--spec",
            "in.zero",
            "--contract",
            "c.json",
            "--against",
            "stale.json",
            "--json",
        ],
        false,
    );
    assert_eq!(refused["certified"], false);
    for bad in [
        r#"{"inputs":["x"],"all":[]}"#,
        r#"{"inputs":["a","b","a","d"],"all":[{"left":[1],"op":"<","right":[2]}]}"#,
        r#"{"inputs":["a","b","c","d"],"all":[{"left":["e"],"op":"<","right":[2]}]}"#,
        r#"{"inputs":["a","b","c","d"],"all":[{"left":[],"op":"<","right":[2]}]}"#,
        r#"{"inputs":["a","b","c","d"],"all":[{"left":["a"],"op":"<","right":[2]}],"assume":[]}"#,
    ] {
        c.put("c.json", bad);
        c.call(
            &[
                "audit-rule",
                "out.o",
                "--spec",
                "in.zero",
                "--contract",
                "c.json",
            ],
            false,
        );
    }
    c.call(&["audit-rule", "out.o", "--spec", "in.zero"], false);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn faithful_wrap_is_refuted_and_probes_are_optional() {
    let c = Case::new("wrap");
    c.put("in.zero", include_str!("fixtures/rules/wrapped.zero"));
    c.put("c.json", include_str!("../examples/rules/range_fits.json"));
    c.call(&["emit-object", "in.zero", "-o", "out.o"], true);
    let r = c.audit(false);
    assert_eq!(r["translation_certified"], true);
    assert_eq!(r["properties"]["source_contract"], "refuted");
    let w = &r["witnesses"]["source_contract"];
    assert_eq!(w["input"], json!([u64::MAX, 1, 64]));
    assert_eq!(w["source"], 1);
    assert_eq!(w["x0"], 1);
    assert_eq!(w["contract"], 0);
    c.put(
        "c.json",
        r#"{"inputs":["a","b","c"],"all":[{"left":["a","b"],"op":"<=","right":["c"]}]}"#,
    );
    let alt = c.audit(false);
    let w = &alt["witnesses"]["machine_contract"];
    let v = |i: usize| w["input"][i].as_u64().unwrap();
    assert!(v(0).wrapping_add(v(1)) <= v(2) && v(0) as u128 + v(1) as u128 > v(2) as u128);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn budget_return_and_pressure_are_checked() {
    let c = Case::new("bounds");
    let source = "export fn high(x:u64)->u64 {return x << 63}";
    c.put("in.zero", source);
    c.call(&["emit-object", "in.zero", "--rule", "-o", "out.o"], true);
    c.put(
        "c.json",
        r#"{"inputs":["x"],"all":[{"left":["x"],"op":"!=","right":[0]}]}"#,
    );
    let r = c.audit(false);
    assert_eq!(r["translation_certified"], true);
    assert_eq!(r["properties"]["normalized"], "refuted");
    assert_eq!(r["witnesses"]["normalized"]["x0"], 1u64 << 63);
    c.put("in.zero", &format!("@max_instructions(1)\n{source}"));
    c.call(
        &["emit-object", "in.zero", "--rule", "-o", "denied.o"],
        false,
    );
    let r = c.audit(false);
    assert_eq!(r["properties"]["budget"], "refuted");
    assert_eq!(r["witnesses"]["budget"]["instructions"], 2);
    let mut long = "export fn busy(x:u64)->u64 {\n".to_string();
    for i in 0..17 {
        long.push_str(&format!("let a{i}=x+{i}\n"));
    }
    long.push_str("return x");
    for i in 0..17 {
        long.push_str(&format!("+a{i}"));
    }
    long.push('}');
    c.put("in.zero", &long);
    assert!(
        c.call(&["inspect", "in.zero"], false)
            .1
            .contains("registers")
    );
}
