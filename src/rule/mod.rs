// SPDX-License-Identifier: GPL-3.0-only
//! Standalone scalar expressions. The same proof rules apply
//! to a leaf in a larger graph and to a leaf tested on its own.
mod bdd;
pub(crate) mod chain;
mod contract;
mod emit;
mod machine;
mod proof;
use crate::{
    USAGE,
    native::{self, digest},
    source::rule::{self, Rule},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

pub(crate) fn rules_hash() -> String {
    digest(concat!(
        include_str!("../../Cargo.toml"),
        include_str!("../../Cargo.lock"),
        include_str!("../main.rs"),
        include_str!("../source.rs"),
        include_str!("../source/rule.rs"),
        include_str!("../native.rs"),
        include_str!("../macho.rs"),
        include_str!("../macho/executable.rs"),
        include_str!("mod.rs"),
        include_str!("emit.rs"),
        include_str!("machine.rs"),
        include_str!("bdd.rs"),
        include_str!("contract.rs"),
        include_str!("proof.rs"),
        include_str!("../source/chain.rs"),
        include_str!("chain/mod.rs"),
        include_str!("chain/emit.rs"),
        include_str!("chain/elf.rs"),
        include_str!("chain/mac.rs"),
        include_str!("chain/machine.rs"),
        include_str!("chain/audit.rs"),
        include_str!("../source/chain/entry.rs"),
        include_str!("chain/entry.rs"),
        include_str!("../source/chain/view.rs"),
        include_str!("chain/view.rs"),
        include_str!("chain/view_proof.rs"),
        include_str!("../source/chain/region.rs"),
        include_str!("chain/region.rs"),
        include_str!("chain/region_proof.rs"),
        include_str!("chain/modules.rs"),
        include_str!("chain/modules/interface.rs"),
        include_str!("chain/entry_proof.rs")
    ))
}
fn abi(f: &Rule) -> Value {
    let args: Vec<_> = f
        .params
        .iter()
        .enumerate()
        .map(|(i, name)| json!({"name":name,"type":"u64","register":format!("X{i}")}))
        .collect();
    json!({"target":"aarch64-apple-darwin","entry":format!("_{}",f.name),"arguments":args,
        "return":"u64 in X0","allowed_writes":["X0..X15","NZCV"],"preserved":["X16..X30","SP","V0..V31"],
        "stack_bytes":0,"memory":"none","calls":0,"simd":false,
        "no_stack_requested":f.limits.no_stack,"max_instructions_including_ret":f.limits.max})
}
fn store(path: &Path, data: impl AsRef<[u8]>) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("{} · {e}", path.display()))
}
pub(crate) fn command(f: &Rule, src: &str, cmd: &str, opts: &[&str]) -> Result<(), String> {
    match (cmd, opts) {
        ("check", []) => println!(
            "{} · {} u64 parameters · {} typed values",
            f.name,
            f.params.len(),
            f.nodes.len()
        ),
        ("run", args) => {
            if args.len() != f.params.len() {
                return Err(format!("expected {} u64 arguments", f.params.len()));
            }
            let input = args
                .iter()
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| format!("expected u64 argument · {v}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            println!("{}", f.evaluate(&input));
        }
        ("inspect", [] | ["--all"]) => {
            let p = emit::lower(f)?;
            let info = json!({"schema":"zero.rule/1","abi":abi(f),"ir":f.nodes,"bindings":f.bindings,"result":f.result,
                "source_sha256":digest(src),"rules_sha256":rules_hash(),"instructions":p.sites.len(),"sites":p.sites,
                "assembly":p.text,"evaluation":"source short-circuits && and if, machine selects pure total values"});
            println!("{}", serde_json::to_string_pretty(&info).unwrap())
        }
        ("emit", ["-o", out]) if out.ends_with(".s") => {
            store(Path::new(out), emit::lower(f)?.text)?
        }
        ("emit-object", ["-o", out]) if out.ends_with(".o") => {
            let plan = emit::lower(f)?;
            let work = Path::new("target/zero").join(format!("pure-{}", std::process::id()));
            let bytes = native::assemble_text(&work, &plan.text)?;
            let report = proof::audit(f, src, &bytes, None, None);
            if report["translation_certified"] != true {
                return Err(format!(
                    "translation rejected · {} · {}",
                    report["issue"], report["witnesses"]
                ));
            }
            let p = Path::new(out);
            store(p.with_extension("s").as_path(), plan.text)?;
            store(p.with_extension("rs").as_path(), emit::binding(f))?;
            store(
                p.with_extension("translation.json").as_path(),
                serde_json::to_vec_pretty(&report).unwrap(),
            )?;
            store(p, bytes)?;
            println!(
                "_{} · {} instructions · translation verified · audit the contract after linking",
                f.name, report["body"]["instructions"]
            );
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
pub(crate) fn audit_command(args: &[&str]) -> Result<(), String> {
    let [path, opts @ ..] = args else {
        return Err(USAGE.into());
    };
    let (mut spec, mut file, mut probe, mut against, mut symbol, mut json) =
        (None, None, None, None, None, false);
    let mut it = opts.iter().copied();
    while let Some(k) = it.next() {
        if k == "--json" && !json {
            json = true;
            continue;
        }
        let dest = match k {
            "--spec" => &mut spec,
            "--contract" => &mut file,
            "--caller" => &mut probe,
            "--against" => &mut against,
            "--symbol" => &mut symbol,
            _ => return Err(USAGE.into()),
        };
        if dest.is_some() {
            return Err(format!("duplicate option · {k}"));
        }
        *dest = Some(it.next().ok_or(USAGE)?);
    }
    let spec = spec.ok_or("--spec is required")?;
    let src = crate::read_source(spec)?;
    let f = rule::parse(spec, &src)?;
    if let Some(name) = symbol
        && name != format!("_{}", f.name)
    {
        return Err("symbol differs from source".into());
    }
    let read = |s: &str| fs::read(s).map_err(|e| format!("{s} · {e}"));
    let raw = String::from_utf8(read(file.ok_or("certification requires --contract")?)?)
        .map_err(|e| e.to_string())?;
    if raw.len() > crate::source::MAX_BYTES {
        return Err("contract too long".into());
    }
    let c = contract::Contract::parse(&raw, f.params.len())?;
    let mut report = proof::audit(&f, &src, &read(path)?, Some((&c, &raw)), probe);
    if let Some(old) = against {
        let mut previous: Value = serde_json::from_slice(&read(old)?).map_err(|e| e.to_string())?;
        if let Some(data) = previous.as_object_mut() {
            data.insert("audit_ns".into(), report["audit_ns"].clone());
        }
        if report != previous {
            report["certified"] = json!(false);
            report["comparison"] = json!("certificate differs beyond timing")
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap())
    } else {
        println!(
            "{} · {} ns\n{}\n{}\n{}",
            report["symbol"],
            report["audit_ns"],
            report["properties"],
            report["witnesses"],
            report["issue"]
        )
    }
    if report["certified"] == true {
        Ok(())
    } else {
        Err("rule certification failed".into())
    }
}
