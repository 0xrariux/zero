# SPDX-License-Identifier: GPL-3.0-only
"""Negative copies are never loaded as programs. Record each proof boundary."""
import json
import shutil
import struct
from build import ZERO, load, save, sha
from model import classify, enumerate_arena, transfer, widened, words


def write_data(p, data):
    p.write_bytes(data)
    p.chmod(0o600)


def edited(data, info, changes):
    buf = bytearray(data)
    b = info["body"]
    for i, op in changes.items():
        assert 0 <= 4*i < b["size"]
        struct.pack_into("<I", buf, b["offset"]+4*i, op)
    return bytes(buf)


def edits(forward):
    code = [i["op"] for i in forward["proof"]["instructions"]]
    at = code.index("n == 0")
    loop = code.index("LDRB Wt,[X0,X10]")-1
    success = code.index("success return")-1
    fail = success+2
    assert (at, loop) == (11, 23)
    # C changes end(S) to end(consumed). D uses both entire parents,
    # including empty-parent handling, before the zero-count exit.
    prefix = {at+2: 0x8b060009}
    parents = {
        11: 0xb4000001 | (success-11) << 5, 12: 0xb4000003 | (success-12) << 5,
        13: 0x8b010009, 14: 0xeb09005f, 15: 0x54000002 | (20-15) << 5,
        16: 0x8b030049, 17: 0xeb00013f, 18: 0x54000009 | (20-18) << 5,
        19: 0x14000000 | (fail-19), 20: 0xb4000006 | (success-20) << 5,
        21: 0x8b050048, 22: 0xd503201f}
    return prefix, parents


class Faults:
    def __init__(self, b, a, other):
        self.b = b
        self.image, self.cert = a
        self.second = other[0]
        self.names = [*b.clients, "forward"]
        self.out = b.root/"faults"
        self.out.mkdir()
        self.rows = []

    def refuse(self, label, stage, cmd, reason, witness=None):
        path = self.out/(label+".json")
        self.b.run("reject-"+label, cmd, out=path, fail=True)
        result = load(path)
        assert not result["certified"] and reason in str(result["issue"]), (label, result["issue"], reason)
        self.rows.append(dict(test=label, stage=stage, obligation=reason, verdict="rejected",
                              issue=result["issue"], witness=witness))

    def audit(self, path):
        return self.b.command(self.names, path)

    def mutations(self):
        image = self.image.read_bytes()
        linked = self.cert["linked"]
        unit = linked["copy_checked"]
        pr = self.b.products["forward"]["objects"]["copy_checked"]
        modeled = []
        for label, change, (d, w, off), reason in zip(
                ["C", "D"], edits(unit), [(12, 4, 0), (12, 8, 4)], ["whole source", "effective W"], strict=True):
            binary = self.out/(label+".bin")
            raw = edited(image, unit, change)
            write_data(binary, raw)
            code = words(raw, unit)
            modeled.append(code)
            correct, weak, strict = classify(8, 8, d, w, off, 4)
            args = [8, 8, d, w, 1, off, 4]
            actual = transfer(code, args, bytes(range(32)))
            assert actual["result"] == (weak if label == "C" else strict) != correct
            if label == "C":
                assert actual["reads"] == list(range(8, 12)) and actual["writes"] == list(range(12, 16))
            else:
                assert actual["reads"] == actual["writes"] == []
            witness = dict(contract=int(correct), model=actual, args=args, sha256=sha(binary),
                           violation="protected suffix written" if label == "C" else "disjoint adjacent write incorrectly refused")
            self.refuse(label, "linked provider", self.audit(binary), reason, witness)
            assert load(self.out/(label+".json"))["image"]["sha256"] == sha(binary)
            obj = self.out/(label+"-objects")
            shutil.copytree(self.b.obj/"forward", obj)
            path = obj/"copy_checked.o"
            path.chmod(0o600)
            write_data(path, edited(path.read_bytes(), pr, change))
            assert words(path.read_bytes(), pr) == code
            self.refuse(label+"-object", "object provider",
                        [ZERO, "module", "check", self.b.t, self.b.src/"forward", obj], reason, witness)
        if self.b.mode == "quick":
            counts = enumerate_arena(*modeled)
            save(self.out/"annex.json", counts)
            print("Independent model", counts, flush=True)

        # Both the width used for validation and the width at BL are forged.
        # Altering only the latter would never reach this particular call.
        broken = self.out/"wider.bin"
        msg = linked["copy_message"]
        original = words(image, msg)
        change = {original.index(0xaa0503e2): 0xd2800802, original.index(0xf9401be3): 0xd2800803}
        raw = edited(image, msg, change)
        write_data(broken, raw)
        assert all(words(raw, u) == words(image, u) for k, u in linked.items() if k != "copy_message")
        witness = widened(raw, linked)
        witness["sha256"] = sha(broken)
        self.refuse("wider", "linked consumer", self.audit(broken), "granted extent", witness)
        unknown = self.out/"unknown.bin"
        write_data(unknown, edited(image, unit, {24: 0xffffffff}))
        self.refuse("unknown", "unsupported instruction", self.audit(unknown), "unsupported or incorrect")
        assert load(self.out/"unknown.json")["linked"]["copy_checked"]["proof"]["access"] == "unproved"
        assert sha(self.image) == self.cert["image"]["sha256"]

    def stale(self):
        b = self.b
        self.refuse("stale", "image identity",
                    b.command([*b.clients, "reverse"], self.second, self.image.parent/"audit.json"),
                    "prior image certificate differs")
        cmd = self.audit(self.image)
        cmd[4] = self.cert["max_stack"] - 16
        self.refuse("stack", "composition", cmd, "stack reserve",
                    dict(required=self.cert["max_stack"], available=cmd[4], path=self.cert["modules"]["critical_path"]))
        obj = self.out/"edited-proof"
        shutil.copytree(b.obj/"messages", obj)
        p = obj/"proof.json"
        p.chmod(0o600)
        proof = load(p)
        proof["objects"]["copy_message"]["proof"]["sites"][-1]["arguments"]["X2:X3:X4"] = "allow any width"
        save(p, proof)
        cmd = self.audit(self.image)
        cmd[cmd.index(b.obj/"messages")] = obj
        self.refuse("proof", "conditional replay", cmd, "altered conditional evidence")

    def interfaces(self):
        b = self.b
        def copy(label):
            path = self.out/label
            shutil.copytree(b.src/"messages", path)
            return path

        def check(path):
            return [ZERO, "module", "check", b.t, path, b.obj/"messages"]

        def update(p, **changes):
            v = load(p)
            v.update(changes)
            save(p, v)

        def cmd(path):
            return [ZERO, "module", "emit", b.t, self.out/(path.name+"-output"), path]

        copyfile = "regions.copy_checked.zmi"
        accepted = copy("comment")
        file = accepted/copyfile
        item = load(file)
        item["comment"] = "Presentation only"
        file.write_text(json.dumps(dict(reversed(item.items())), separators=(",", ":")))
        b.run("same-declaration", check(accepted), out=self.out/"same.json")
        assert load(self.out/"same.json") == b.products["messages"]
        for field, new, issue in [
                ("grant", "from-record", "authority"), ("protect", "prefix", "protected range"),
                ("alignment", 2, "alignment"), ("signature", "bytes,u64->u64", "signature"),
                ("abi", "other", "ABI"), ("effects", "1-on-denial", "return or access"),
                ("limit", 63, "width"), ("format", 2, "format"), ("extra", True, "unknown field")]:
            src = copy("bad-"+field)
            update(src/copyfile, **{field: new})
            self.refuse("interface-"+field, "import", check(src), issue)
        changed = copy("different-stack")
        update(changed/copyfile, stack=16)
        # Resolution rejects the mismatch before loading any proof.
        args = self.audit(self.image)
        args[args.index(b.src/"messages")] = changed
        self.refuse("different-contract", "composition", args, "canonical import mismatch")
        src = copy("layout")
        p = src/"messages.copy_message.zmi"
        obj = load(p)
        obj["layout"]["size"] += 8
        save(p, obj)
        self.refuse("layout", "type checking", cmd(src), "incompatible field layout")
        src = copy("private")
        update(src/"module.json", imports=["samples.range_fits"])
        self.refuse("private", "resolution", cmd(src), "private import")
        src = copy("cycle")
        update(src/"module.json", imports=["messages.copy_message"])
        self.refuse("cycle", "resolution", cmd(src), "recursive import")
        src = copy("ambiguous")
        shutil.copy2(src/copyfile, src/"second.zmi")
        self.refuse("ambiguity", "resolution", cmd(src), "ambiguous interface")
        src = copy("forged")
        p = src/"copy_message.zero"
        p.write_text(p.read_text().replace("payload, destination,", "payload, 64,"))
        self.refuse("fabricate", "type checking", cmd(src), "write grant")
        self.refuse("duplicate", "resolution", self.audit(self.image)+b.arguments(["reverse"]), "duplicate providers")
        self.refuse("missing", "resolution", b.command(b.clients, self.image), "missing public export")

    def wrong_target(self):
        # A second, independently certified function with the same PCS,
        # parameter types and different limit. Only the linked BL is changed.
        b = self.b
        src = b.src/"other"
        shutil.copytree(b.src/"forward", src)
        save(src/"module.json", {"name": "short_copy", "export": "other.other", "imports": []})
        decl = src/"regions.copy_checked.zmi"
        save(decl, dict(load(decl), name="other.other", limit=32))
        contract = src/"copy_checked.json"
        save(contract, dict(load(contract), limit=32))
        code = src/"copy_checked.zero"
        code.write_text(code.read_text().replace("fn copy_checked(", "fn other(").replace("n, 64)", "n, 32)"))
        b.run("other-provider", [ZERO, "module", "emit", b.t, b.obj/"other", src])
        names = [*self.names, "other"]
        extra = self.out/"alternate"
        extra.mkdir()
        b.bare(names, extra)
        file = extra/"image.elf"
        b.run("verify-alternate", b.command(names, file), out=extra/"audit.json")
        linked = load(extra/"audit.json")["linked"]
        caller = linked["copy_message"]
        site = caller["proof"]["sites"][-1]
        target = linked["other"]["body"]["start"]
        dst = self.out/"wrong-target.bin"
        op = 0x94000000 | ((target-site["pc"])//4 & 0x3ffffff)
        write_data(dst, edited(file.read_bytes(), caller, {site["offset"]//4: op}))
        self.refuse("wrong-target", "linked BL", b.command(names, dst), "different contract",
                    dict(site=hex(site["pc"]), reached=hex(target), limit=32, expected=64))

    def check(self):
        self.mutations()
        self.stale()
        if self.b.mode == "quick":
            self.interfaces()
            self.wrong_target()
        save(self.out/"results.json", self.rows)
        print(len(self.rows), "negative checks · altered images never executed", flush=True)
