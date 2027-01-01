# SPDX-License-Identifier: GPL-3.0-only
"""Run the Linux consumer with its audited Zero functions in a diskless QEMU guest."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import zlib


def sha(data):
    return hashlib.sha256(data).hexdigest()


def member(name, data, ino):
    # Deterministic newc header and four-byte padding.
    fields = [ino, 0o100755, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0]
    h = b"070701"+b"".join(f"{n:08x}".encode() for n in fields)+name.encode()+b"\0"
    return h + bytes(-len(h) % 4) + data + bytes(-len(data) % 4)


def run():
    image, proof = map(Path, sys.argv[1:3])
    body = image.read_bytes()
    cert = json.loads(proof.read_text())
    if not (cert["certified"] and cert["target"] == "aarch64-unknown-linux-musl"
            and cert["image"]["sha256"] == sha(body)):
        raise SystemExit("Linux image does not match the successful audit")
    qemu = os.environ.get("QEMU", "qemu-system-aarch64")
    kernel = Path(os.environ["KERNEL"]).read_bytes()
    if sha(kernel) != "4ac63d06e6cf5820905ffa7741292cfbe90fb0cf1edba4c42e871f6daf699437":
        raise SystemExit("Unexpected kernel SHA-256. See docs/embedded.md for the tested release.")
    print("KERNEL_SHA256", sha(kernel))
    if kernel[4:8] == b"zimg" and kernel[24:28] == b"gzip":
        start, size = struct.unpack_from("<II", kernel, 8)
        kernel = zlib.decompress(kernel[start:start+size], 31)
    if kernel[56:60] != b"ARMd":
        raise SystemExit("Use an ARM64 Image or gzip EFI zboot kernel")
    initrd = member("init", body, 1)+member("TRAILER!!!", b"", 0)
    print("IMAGE_SHA256", sha(kernel), "INITRD_SHA256", sha(initrd))
    print(subprocess.check_output([qemu, "--version"], text=True).strip())
    with tempfile.TemporaryDirectory() as work:
        Path(work, "Image").write_bytes(kernel)
        Path(work, "init.cpio").write_bytes(initrd)
        command = [qemu, "-machine", "virt", "-cpu", "cortex-a72", "-accel", "tcg",
                   "-m", "256M", "-nodefaults", "-display", "none", "-nic", "none",
                   "-serial", "stdio", "-monitor", "none", "-no-reboot", "-kernel", "Image",
                   "-initrd", "init.cpio", "-append", "console=ttyAMA0 rdinit=/init panic=1"]
        print("QEMU", json.dumps(command), flush=True)
        with subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm:
            timer = threading.Timer(90, vm.kill)
            timer.start()
            try:
                for raw in vm.stdout:
                    line = raw.decode(errors="replace").strip()
                    print(line, flush=True)
                    if line == "ZERO_LINUX_OK":
                        return
                    if line == "ZERO_LINUX_ERROR":
                        break
                raise SystemExit("Linux guest did not report success")
            finally:
                timer.cancel()
                if vm.poll() is None:
                    vm.terminate()


if __name__ == "__main__":
    run()
