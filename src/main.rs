// SPDX-License-Identifier: GPL-3.0-only
mod macho;
mod native;
mod rule;
mod source;
mod system;

use std::io::Read;
use std::{env, fs, process::ExitCode};

const USAGE: &str = concat!(
    "Zero ",
    env!("CARGO_PKG_VERSION"),
    " · AArch64
zero check|inspect FILE.zero
zero run FILE.zero [UNSIGNED ...]
zero emit FILE.zero -o FILE.s
zero emit-object FILE.zero -o FILE.o
zero audit-rule FILE --spec FILE.zero --contract FILE.json [--caller SYMBOL] [--against CERT] [--json]
zero module describe TARGET INTERFACE.zmi
zero module emit TARGET OUTPUT MODULE_DIR
zero module check TARGET MODULE_DIR OUTPUT
zero module audit TARGET STACK IMAGE [--against PRIOR] MODULE_DIR OUTPUT ...
zero compose check UNITS...
zero compose decode SYMBOL -- UNITS...  (stdin lines: LENGTH HEX|- [U64])
zero compose transfer SYMBOL -- UNITS...  (stdin lines described in docs/regions.md)
zero compose run SYMBOL ARGS... -- UNITS...
zero compose emit|audit-objects macos|linux|bare DIR UNITS...
zero compose audit macos|linux|bare DIR IMAGE UNITS...
zero boot check ENTRY.zero UNITS...
zero boot emit|audit-objects DIR ENTRY.zero UNITS...
zero boot audit DIR IMAGE ENTRY.zero UNITS...
zero system check MANIFEST
zero system build MANIFEST NEW_DIR
zero system audit MANIFEST DIR
zero rule-hash | --version | --help"
);

fn read_source(path: &str) -> Result<String, String> {
    if !path.ends_with(".zero") {
        return Err(format!("{path}: expected a .zero file"));
    }
    let mut s = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(source::MAX_BYTES as u64 + 1).read_to_string(&mut s))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(s)
}
fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| "expected UTF-8 arguments"))
        .collect::<Result<_, _>>()?;
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--version" | "-V"] => println!("zero {}", env!("CARGO_PKG_VERSION")),
        ["rule-hash"] => println!("{}", rule::rules_hash()),
        [] | ["--help" | "-h"] => println!("{USAGE}"),
        ["system", rest @ ..] => return system::command(rest),
        ["module", rest @ ..] => return rule::chain::module_command(rest),
        [m @ ("compose" | "boot"), rest @ ..] => return rule::chain::command(rest, *m == "boot"),
        ["audit-rule", rest @ ..] => return rule::audit_command(rest),
        [
            cmd @ ("check" | "run" | "inspect" | "emit" | "emit-object"),
            path,
            opts @ ..,
        ] => {
            let src = read_source(path)?;
            let opts = opts.strip_prefix(&["--rule"]).unwrap_or(opts);
            if let Some(region) = source::chain::region::parse(path, &src)? {
                match (*cmd, opts) {
                    ("inspect", []) => {
                        println!("{}", serde_json::to_string_pretty(&region).unwrap())
                    }
                    ("check", []) => println!(
                        "{} · local effects checked · use compose check to resolve fields and signatures",
                        region.name
                    ),
                    _ => return Err("use zero compose for region functions".into()),
                }
                return Ok(());
            }
            if let Some(view) = source::chain::view::parse(path, &src)? {
                match (*cmd, opts) {
                    ("inspect", []) => println!("{}", serde_json::to_string_pretty(&view).unwrap()),
                    ("check", []) => println!(
                        "{} · layout and body checked locally · use compose check to resolve imports",
                        view.name
                    ),
                    _ => return Err("use zero compose for view functions".into()),
                }
                return Ok(());
            }
            if let Some(c) = source::chain::parse(path, &src)? {
                return rule::chain::single(cmd, path, opts, c);
            }
            return rule::command(&source::rule::parse(path, &src)?, &src, cmd, opts);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
