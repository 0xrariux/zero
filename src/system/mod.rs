// SPDX-License-Identifier: GPL-3.0-only
//! System profile. Only the manifest selects translation units. No stage dispatch.
mod build;
mod check;
mod emit;
mod flow;

use crate::{
    native::digest,
    source::{
        chain::Atom,
        system::{self, Expr, Function, Stmt, Unit},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::Path,
};
type Result<T> = std::result::Result<T, String>;
const FRAME: u64 = 288;
const REG: [u8; 19] = [
    19, 20, 21, 22, 23, 24, 25, 26, 27, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8,
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    stage: Value,
    order: Vec<String>,
    imports: Map<String, Vec<String>>,
    domains: Map<String, String>,
    stack_bytes: u64,
    #[serde(default)]
    local_units: Map<String, String>,
    #[serde(default)]
    ordinary: Vec<String>,
    #[serde(default)]
    transfer: Vec<String>,
}
#[derive(Deserialize)]
struct Platform {
    sections: Map<String, (String, u64)>,
    ports: Map<String, (String, String, u64)>,
}
impl Platform {
    fn area(&self, name: &str) -> (u64, u64) {
        let (s, n) = &self.sections[name];
        (
            u64::from_str_radix(&s[2..], 16).expect("fixed platform"),
            *n,
        )
    }
    fn bank(&self, key: &str) -> (u64, u64) {
        match key {
            "frame" => {
                let (a, n) = self.area("stack");
                (a + n - FRAME, FRAME)
            }
            "rodata" | "data" => (self.area(key).0, 8),
            "local" => (0x41010000, 8192),
            "private_stack" => (0x41020000, 4096),
            "extra" => (0x41030000, 4096),
            _ => self.area(key),
        }
    }
}
struct Program {
    manifest: Manifest,
    platform: Platform,
    units: Vec<(String, Unit)>,
    inputs: Map<String, String>,
}
impl Program {
    fn users(&self) -> bool {
        self.manifest.domains.values().any(|d| d != "kernel")
    }
    fn read(path: &Path) -> Result<Self> {
        let dir = path.parent().ok_or("missing source directory")?;
        let mut inputs = Map::new();
        let mut read = |file: &Path, key: &str| -> Result<String> {
            let raw = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            inputs.insert(key.to_owned(), digest(&raw));
            Ok(raw)
        };
        let manifest: Manifest =
            serde_json::from_str(&read(path, "manifest")?).map_err(|e| e.to_string())?;
        let cfg = read(&dir.join("platform.json"), "platform")?;
        let platform: Platform = serde_json::from_str(&cfg).map_err(|e| e.to_string())?;
        let mut intervals = vec![(0x40000000, 0x40100000)];
        for name in platform.sections.keys() {
            let (address, n) = &platform.sections[name];
            let a = address
                .strip_prefix("0x")
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .ok_or("invalid RAM address")?;
            let n = *n;
            if a % 4096 != 0
                || n == 0
                || n % 4096 != 0
                || a < 0x40000000
                || a.checked_add(n).is_none_or(|end| end > 0x48000000)
            {
                return Err("invalid RAM layout".into());
            }
            intervals.push((a, a + n));
        }
        intervals.sort();
        if intervals.windows(2).any(|p| p[0].1 > p[1].0) {
            return Err("overlapping RAM layout".into());
        }
        if cfg != include_str!("../../systems/platform.json") {
            return Err("unsupported platform contract".into());
        }
        let cap = manifest.stack_bytes;
        if cap > platform.area("stack").1 || !cap.is_multiple_of(16) {
            return Err("invalid EL1 stack reservation".into());
        }
        let mut units = Vec::new();
        let mut seen = Set::new();
        for name in &manifest.order {
            if name.is_empty()
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || !seen.insert(name)
                || !manifest.imports.contains_key(name)
            {
                return Err(format!("invalid or duplicate unit {name}"));
            }
            let file = format!("{name}.zero");
            let raw = read(&dir.join(&file), &file)?;
            let mut unit = system::parse(&file, &raw)?;
            if let Some(role) = manifest.local_units.get(name) {
                if !manifest.ordinary.contains(name)
                    || !matches!(role.as_str(), "a" | "b" | "service")
                {
                    return Err("local unit needs an ordinary interface and a user role".into());
                }
                unit.localize(role)?;
            }
            units.push((name.clone(), unit));
        }
        if units.len() != manifest.imports.len()
            || manifest.local_units.keys().any(|k| !seen.contains(k))
        {
            return Err("unbound interface".into());
        }
        Ok(Self {
            manifest,
            platform,
            units,
            inputs,
        })
    }
}
pub fn command(args: &[&str]) -> Result<()> {
    let result = match args {
        ["check", m] => {
            let p = Program::read(Path::new(m))?;
            serde_json::to_value(check::check(&p)?).unwrap()
        }
        ["build", m, out] => build::compile(Path::new(m), Path::new(out))?,
        ["audit", m, out] => build::audit(Path::new(m), Path::new(out))?,
        _ => return Err("use zero system check MANIFEST or build|audit MANIFEST DIRECTORY".into()),
    };
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
    Ok(())
}
