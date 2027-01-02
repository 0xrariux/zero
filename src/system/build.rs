// SPDX-License-Identifier: GPL-3.0-only
//! Fresh assembly and link. Rebuild when reopening a certificate.
use super::*;
use std::{env, path::PathBuf, process::Command};

fn err(e: impl ToString) -> String {
    e.to_string()
}
fn save(path: &Path, name: &str, data: impl AsRef<[u8]>) -> Result<()> {
    fs::write(path.join(name), data).map_err(err)
}
fn run(dir: &Path, tool: &str, args: &[&str]) -> Result<String> {
    use std::io::Write;
    let mut log = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(dir.join("commands.jsonl"))
        .map_err(err)?;
    writeln!(log, "{}", json!({"program":tool,"arguments":args})).map_err(err)?;
    let result = Command::new(tool)
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| format!("{tool}: {e}"))?;
    if !result.status.success() {
        return Err(format!(
            "{tool} failed: {}",
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}
fn linker(dir: &Path) -> Result<String> {
    let sysroot = run(dir, "rustc", &["--print", "sysroot"])?;
    let version = run(dir, "rustc", &["-vV"])?;
    let host = version
        .lines()
        .find_map(|s| s.strip_prefix("host: "))
        .ok_or("missing rustc host")?;
    Ok(format!("{sysroot}/lib/rustlib/{host}/bin/rust-lld"))
}
fn flags(sec: &str) -> u32 {
    match sec {
        "rodata" => 4,
        "data" | "bss" => 6,
        _ => 5,
    }
}
fn script(p: &Platform, sizes: &Map<String, u64>) -> Result<(String, Vec<String>)> {
    let mut names: Vec<_> = sizes.keys().cloned().collect();
    names.sort_by_key(|s| p.area(s).0);
    let mut headers = String::new();
    let mut sections = String::new();
    for s in &names {
        let (start, cap) = p.area(s);
        if sizes[s] == 0 || sizes[s] > cap {
            return Err(format!("invalid section extent {s}"));
        }
        headers.push_str(&format!("{s} PT_LOAD FLAGS({});\n", flags(s)));
        let pattern = match s.as_str() {
            "kernel" => "*(.text.kernel) *(.text)".to_owned(),
            "vectors" | "rodata" | "data" | "bss" => format!("*(.{s})"),
            _ => format!("*(.text.{s})"),
        };
        // Assemblers disagree on the default alignment of custom code sections.
        let align = match s.as_str() {
            "vectors" => " ALIGN(2048)",
            "a" | "b" | "service" => " ALIGN(4)",
            _ => "",
        };
        sections.push_str(&format!(".{s} {start:#x} :{align} {{ {pattern} }} :{s}\n"));
    }
    Ok((
        format!(
            "ENTRY(_start)\nPHDRS {{\n{headers}}}\nSECTIONS {{\n{sections}/DISCARD/ : {{ *(.comment) *(.note.GNU-stack) }}\n}}\n"
        ),
        names,
    ))
}
fn take<const N: usize>(raw: &[u8], pos: usize) -> Result<[u8; N]> {
    raw.get(pos..)
        .and_then(|b| b.get(..N))
        .ok_or("truncated ELF")
        .map(|v| v.try_into().unwrap())
        .map_err(err)
}
fn field(raw: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(take(raw, i)?))
}
fn section<'a>(raw: &'a [u8], name: &str) -> Result<&'a [u8]> {
    let off = field(raw, 40)? as usize;
    let num = u16::from_le_bytes(take(raw, 60)?) as usize;
    let stridx = u16::from_le_bytes(take(raw, 62)?) as usize;
    if off > raw.len() || num > (raw.len() - off) / 64 || stridx >= num {
        return Err("invalid section table".into());
    }
    let strings = field(raw, off + stridx * 64 + 24)? as usize;
    let strings = raw.get(strings..).ok_or("invalid string table")?;
    for j in 0..num {
        let h = off + 64 * j;
        let pos = u32::from_le_bytes(take(raw, h)?) as usize;
        let key = strings
            .get(pos..)
            .ok_or("invalid name offset")?
            .split(|v| *v == 0)
            .next();
        if key == Some(name.as_bytes()) {
            let start = field(raw, h + 24)? as usize;
            return raw
                .get(start..)
                .and_then(|s| s.get(..field(raw, h + 32).ok()? as usize))
                .ok_or_else(|| "invalid section".into());
        }
    }
    Err(format!("missing section {name}"))
}
fn verify(
    p: &Platform,
    obj: &emit::Object,
    linked: &[u8],
    sizes: &Map<String, u64>,
    names: &[String],
    files: &Map<String, Vec<u8>>,
    provider: &[u8],
) -> Result<()> {
    let fail = || "ELF segment or instruction mismatch".to_owned();
    if linked.get(..6) != Some(b"\x7fELF\x02\x01")
        || take::<4>(linked, 16)? != [2, 0, 183, 0]
        || field(linked, 24)? != p.area("kernel").0
        || field(linked, 32)? != 64
        || u16::from_le_bytes(take(linked, 54)?) != 56
        || u16::from_le_bytes(take(linked, 56)?) as usize != names.len()
    {
        return Err(fail());
    }
    let mut symbols: Map<_, _> = obj
        .symbols
        .iter()
        .map(|(k, (d, a, _))| (k.as_str(), p.area(d).0 + a))
        .collect();
    symbols.insert("copy_checked", p.area("kernel").0 + obj.sections["kernel"]);
    for (i, s) in names.iter().enumerate() {
        let h = 64 + i * 56;
        let address = p.area(s).0;
        let offset = field(linked, h + 8)? as usize;
        let n = if s == "bss" { 0 } else { sizes[s] };
        if field(linked, h)? != 1 + (u64::from(flags(s)) << 32)
            || field(linked, h + 16)? != address
            || field(linked, h + 24)? != address
            || field(linked, h + 32)? != n
            || field(linked, h + 40)? != sizes[s]
            || field(linked, h + 48)? != 4096
            || !offset.is_multiple_of(4096)
        {
            return Err(fail());
        }
        let actual = linked
            .get(offset..)
            .and_then(|r| r.get(..n as usize))
            .ok_or_else(fail)?;
        if let Some(value) = obj.data.get(s) {
            if s != "bss" && actual != value.to_le_bytes() {
                return Err(fail());
            }
            continue;
        }
        if s == "vectors" {
            for (j, key) in obj.vectors.iter().enumerate() {
                let at = j * 128;
                let word = u32::from_le_bytes(take(actual, at)?);
                if word >> 26 != 5
                    || branch(address + at as u64, word) != symbols[key.as_str()]
                    || actual[at + 4..at + 128].iter().any(|b| *b != 0)
                {
                    return Err(fail());
                }
            }
            continue;
        }
        let file = files
            .get(s)
            .or_else(|| files.get("system"))
            .ok_or("missing object")?;
        let original = section(file, &format!(".text.{s}"))?;
        if original.len() != obj.sections[s] as usize {
            return Err(fail());
        }
        for (j, (_, _, loc, op)) in obj.lines.iter().filter(|l| &l.0 == s).enumerate() {
            let w = u32::from_le_bytes(take(actual, 4 * j)?);
            let before = u32::from_le_bytes(take(original, 4 * j)?);
            let pc = address + 4 * j as u64;
            if s != "kernel" {
                // User code has no stack operations or privileged control flow.
                let fp = w >> 25 & 7 == 7 || w & 0x0e000000 == 0x0c000000;
                if (fp && !(w == 0x9e6703e0 && op == "fmov d0, xzr"))
                    || op.contains("sp,")
                    || op.contains("[sp")
                    || op.ends_with(", sp")
                    || op.starts_with("msr ")
                    || op.starts_with("mrs ")
                    || op.starts_with("tlbi ")
                    || op.starts_with("bl ")
                    || op == "eret"
                {
                    return Err(format!("{loc}: invalid user instruction"));
                }
            }
            let mut ok = before == w;
            if let Some((kind, target)) = op.split_once(' ')
                && (kind == "b" || kind == "bl" || kind.starts_with("b."))
            {
                let dest = branch(pc, w);
                if let Some(&symbol) = symbols.get(target) {
                    let mask = if kind.starts_with("b.") {
                        0xff00001f
                    } else {
                        0xfc000000
                    };
                    ok = before & mask == w & mask && symbol == dest;
                }
                ok &= (address..address + n).contains(&dest);
            }
            if !ok {
                return Err(format!("{loc}: linked instruction mismatch at {pc:#x}"));
            }
        }
        if s == "kernel" && actual.get(original.len()..) != Some(provider) {
            return Err("J19 leaf mismatch".into());
        }
    }
    Ok(())
}
pub(super) fn branch(pc: u64, w: u32) -> u64 {
    let delta = if matches!(w >> 26, 5 | 37) {
        ((w << 6) as i32) >> 4
    } else {
        (((w & !31) << 8) as i32) >> 11
    };
    pc.wrapping_add_signed(i64::from(delta))
}
fn provider(manifest: &Path, p: &Program, dir: &Path, lld: &str) -> Result<(Vec<u8>, Value)> {
    use crate::rule::chain::system_module;
    let src = dir.join("import");
    let dst = dir.join("provider");
    fs::create_dir(&src).map_err(err)?;
    let mut inputs = Map::new();
    for file in &p.manifest.transfer {
        let path = manifest.parent().unwrap().join(file);
        let name = path.file_name().ok_or("missing transfer source name")?;
        let data = fs::read(&path).map_err(err)?;
        if inputs
            .insert(name.to_string_lossy().to_string(), digest(&data))
            .is_some()
        {
            return Err("duplicate transfer input".into());
        }
        fs::write(src.join(name), data).map_err(err)?;
    }
    let source = src.to_str().ok_or("invalid path")?;
    let target = dst.to_str().ok_or("invalid path")?;
    let proof = system_module(&["emit", "bare", target, source])?;
    let contract = &proof["export"]["canonical"]["declaration"];
    if proof["status"] != "provider proved"
        || proof["required_stack"] != 0
        || *contract
            != serde_json::from_str::<Value>(include_str!(
                "../../examples/modules/interfaces/regions.copy_checked.zmi"
            ))
            .map_err(err)?
        || contract["name"] != "regions.copy_checked"
        || contract["limit"] != 64
        || contract["role"] != "transfer"
        || contract["effects"] != "copy-or-refuse"
    {
        return Err("unresolved J19 RAM contract".into());
    }
    save(
        dir,
        "provider.ld",
        include_str!("../../examples/views/library.ld"),
    )?;
    run(
        dir,
        lld,
        &[
            "-flavor",
            "gnu",
            "-m",
            "aarch64elf",
            "--no-undefined",
            "--no-relax",
            "--build-id=none",
            "-T",
            "provider.ld",
            "--entry=0",
            "provider/copy_checked.o",
            "-o",
            "provider.elf",
            "provider.ld",
        ],
    )?;
    let image = dir.join("provider.elf");
    let linked = system_module(&[
        "audit",
        "bare",
        "160",
        image.to_str().ok_or("invalid path")?,
        source,
        target,
    ])?;
    if linked["certified"] != true {
        return Err(format!("J19 provider rejected {linked}"));
    }
    save(
        dir,
        "verified.json",
        serde_json::to_string_pretty(&linked).unwrap().replace(
            &serde_json::to_string(&src.join("copy_checked.zero")).unwrap(),
            &serde_json::to_string("import/copy_checked.zero").unwrap(),
        ),
    )?;
    let raw = fs::read(dst.join("copy_checked.o")).map_err(err)?;
    let text = section(&raw, ".text")?;
    if section(&fs::read(image).map_err(err)?, ".text")? != text {
        return Err("provider text mismatch".into());
    }
    Ok((
        text.to_vec(),
        json!({"inputs":inputs,"object":digest(&raw),"contract":proof["export"],"proof":proof["proof_sha256"],"audit":linked["image"]["sha256"]}),
    ))
}
pub(super) fn compile(manifest: &Path, dir: &Path) -> Result<Value> {
    let p = Program::read(manifest)?;
    let checked = check::check(&p)?;
    let obj = emit::lower(&p)?;
    fs::create_dir(dir).map_err(|e| format!("need a fresh output directory: {e}"))?;
    let lld = linker(dir)?;
    let mut sizes = obj.sections.clone();
    if !obj.vectors.is_empty() {
        sizes.insert("vectors".into(), 2048);
    }
    for (n, v) in &obj.data {
        sizes.insert(n.clone(), if n == "bss" { *v } else { 8 });
    }
    let (provider, binding) = if obj.calls.is_empty() {
        (Vec::new(), Value::Null)
    } else {
        provider(manifest, &p, dir, &lld)?
    };
    *sizes.get_mut("kernel").unwrap() += provider.len() as u64;
    let (ld, names) = script(&p.platform, &sizes)?;
    save(dir, "layout.ld", ld)?;
    let mut parts: Map<String, String> = Map::new();
    if p.users() {
        // The emitter owns all section directives. No user assembly is accepted.
        for block in obj
            .text
            .split_inclusive('\n')
            .scan(String::new(), |sec, line| {
                if let Some(header) = line.strip_prefix(".section ") {
                    *sec = header.split(',').next().unwrap().to_string();
                }
                Some((sec.clone(), line))
            })
        {
            let name = block
                .0
                .strip_prefix(".text.")
                .filter(|s| *s != "kernel")
                .unwrap_or("system");
            parts.entry(name.to_string()).or_default().push_str(block.1);
        }
    } else {
        parts.insert("system".into(), obj.text.clone());
    }
    let mut files = Map::new();
    for (name, asm) in parts {
        let file = format!("{name}.s");
        let output = format!("{name}.o");
        save(dir, &file, asm)?;
        run(
            dir,
            "clang",
            &["-target", "aarch64-none-elf", "-c", &file, "-o", &output],
        )?;
        files.insert(name, fs::read(dir.join(output)).map_err(err)?);
    }
    let objects = files
        .keys()
        .map(|name| format!("{name}.o"))
        .collect::<Vec<_>>();
    let mut args = vec![
        "-flavor",
        "gnu",
        "-m",
        "aarch64elf",
        "--no-relax",
        "--no-undefined",
        "--build-id=none",
        "-z",
        "max-page-size=4096",
        "-Map=image.map",
        "-T",
        "layout.ld",
    ];
    args.extend(objects.iter().map(String::as_str));
    if !provider.is_empty() {
        args.push("provider/copy_checked.o")
    }
    args.extend(["-o", "image.elf"]);
    run(dir, &lld, &args)?;
    let linked = fs::read(dir.join("image.elf")).map_err(err)?;
    verify(
        &p.platform,
        &obj,
        &linked,
        &sizes,
        &names,
        &files,
        &provider,
    )?;
    let offset = field(&linked, 72)? as usize;
    let flow = flow::verify(
        &p,
        &obj,
        &linked[offset..offset + obj.sections["kernel"] as usize],
    )?;
    save(dir, "flow.json", serde_json::to_vec_pretty(&flow).unwrap())?;
    let mut spans = Vec::new();
    let kernel = p.platform.area("kernel").0;
    let mut pcs = Map::new();
    for (sec, _, loc, _) in &obj.lines {
        let pc = pcs.entry(sec).or_insert(p.platform.area(sec).0);
        spans.push(json!({"pc":*pc,"bytes":4,"kind":"code","source":loc}));
        *pc += 4;
    }
    if !provider.is_empty() {
        spans.push(json!({"pc":kernel+obj.sections["kernel"],"bytes":provider.len(),"kind":"verified leaf","source":"import/copy_checked.zero"}));
    }
    for (unit, u) in &p.units {
        for (i, target) in u.vectors.iter().enumerate() {
            let pc = p.platform.area("vectors").0 + 128 * i as u64;
            spans.push(json!({"pc":pc,"bytes":4,"kind":"vector","source":format!("{unit}.zero"),"target":target}));
            spans.push(json!({"pc":pc+4,"bytes":124,"kind":"zero padding","source":format!("{unit}.zero")}));
        }
        for name in u.data.keys() {
            spans.push(json!({"pc":p.platform.area(name).0,"bytes":sizes[name],"kind":name,"source":format!("{unit}.zero")}));
        }
    }
    save(
        dir,
        "origins.json",
        serde_json::to_vec_pretty(&spans).unwrap(),
    )?;
    let meta = json!({"checked":checked,"object":obj,"sizes":sizes,"spec":p.manifest});
    let meta = serde_json::to_vec_pretty(&meta).unwrap();
    save(dir, "units.json", &meta)?;
    let record = json!({"binary":digest(&linked),"inputs":p.inputs,"units":digest(meta),"transfer":binding,
        "compiler":digest(fs::read(env::current_exe().map_err(err)?).map_err(err)?),
        "objects":files.iter().map(|(k,v)|(k,digest(v))).collect::<Map<_,_>>(),
        "flow":flow, "origins":digest(fs::read(dir.join("origins.json")).map_err(err)?),"linker_script":digest(fs::read(dir.join("layout.ld")).map_err(err)?),
        "scope":"Rebuilt linked provenance, declared effects and conditional stack bound. Trusted lowering, assembler, loader, stable RAM and device behavior. No liveness or general functional proof."});
    save(
        dir,
        "binding.json",
        serde_json::to_vec_pretty(&record).unwrap(),
    )?;
    Ok(record)
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub(super) fn audit(manifest: &Path, dir: &Path) -> Result<Value> {
    let scratch = env::temp_dir().join(format!("zero-audit-{}", std::process::id()));
    fs::create_dir(&scratch).map_err(err)?;
    let _guard = Scratch(scratch.clone());
    let fresh = scratch.join("fresh");
    let record = compile(manifest, &fresh)?;
    let mut artifacts = vec![
        "image.elf",
        "binding.json",
        "units.json",
        "system.o",
        "system.s",
        "layout.ld",
        "flow.json",
        "origins.json",
    ];
    if !record["transfer"].is_null() {
        artifacts.extend([
            "provider/copy_checked.o",
            "provider/proof.json",
            "provider.elf",
            "provider.ld",
            "verified.json",
        ])
    }
    for k in record["objects"].as_object().unwrap().keys() {
        for ext in ["s", "o"] {
            let name = format!("{k}.{ext}");
            if fs::read(dir.join(&name)).map_err(err)?
                != fs::read(fresh.join(&name)).map_err(err)?
            {
                return Err(format!("stale or modified {name}"));
            }
        }
    }
    for file in artifacts {
        if fs::read(dir.join(file)).map_err(err)? != fs::read(fresh.join(file)).map_err(err)? {
            return Err(format!("stale or modified {file}"));
        }
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linked_displacements_preserve_condition_bits() {
        for (opcode, delta) in [
            (0x54000041, 8),
            (0x54ffffe8, -4),
            (0x97ffffff, -4),
            (0x14000003, 12),
        ] {
            assert_eq!(branch(0x1000, opcode), 0x1000u64.wrapping_add_signed(delta));
        }
    }
}
