// SPDX-License-Identifier: GPL-3.0-only
//! Host helpers. No Rust runtime is linked into a Zero object.
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn assemble_text(dir: &Path, text: &str) -> Result<Vec<u8>, String> {
    let run = || -> std::io::Result<_> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("leaf.s"), text)?;
        let result = Command::new("xcrun")
            .current_dir(dir)
            .args(["clang", "-arch", "arm64", "-c", "leaf.s", "-o", "leaf.o"])
            .output()?;
        if !result.status.success() {
            return Err(std::io::Error::other(
                String::from_utf8_lossy(&result.stderr).to_string(),
            ));
        }
        fs::read(dir.join("leaf.o"))
    };
    run().map_err(|e| format!("Mach-O assembly requires the Apple command line tools: {e}"))
}
