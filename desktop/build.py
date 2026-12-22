#!/usr/bin/env python3
"""Build and validate freestanding ARM32 Win32 payloads against the witness DLLs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parent


class PE:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if self.data[:2] != b"MZ":
            raise ValueError(f"{path}: missing MZ header")
        pe = self.u32(0x3C)
        if self.data[pe:pe + 4] != b"PE\0\0":
            raise ValueError(f"{path}: missing PE signature")
        self.machine, sections = struct.unpack_from("<HH", self.data, pe + 4)
        self.optional = pe + 24
        self.magic = self.u16(self.optional)
        if self.magic != 0x10B:
            raise ValueError(f"{path}: expected PE32 optional header")
        self.subsystem = self.u16(self.optional + 68)
        self.entry = self.u32(self.optional + 16)
        section_base = self.optional + self.u16(pe + 20)
        self.sections = []
        for index in range(sections):
            pos = section_base + index * 40
            virtual_size, rva, raw_size, raw = struct.unpack_from("<IIII", self.data, pos + 8)
            self.sections.append((rva, max(virtual_size, raw_size), raw))

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def offset(self, rva):
        for base, size, raw in self.sections:
            if base <= rva < base + size:
                return raw + rva - base
        raise ValueError(f"{self.path}: unmapped RVA {rva:#x}")

    def string(self, rva):
        pos = self.offset(rva)
        return self.data[pos:self.data.index(b"\0", pos)].decode("ascii")

    def exports(self):
        rva = self.u32(self.optional + 96)
        if not rva:
            return set()
        pos = self.offset(rva)
        count = self.u32(pos + 24)
        names = self.offset(self.u32(pos + 32))
        return {self.string(self.u32(names + index * 4)) for index in range(count)}

    def imports(self):
        rva = self.u32(self.optional + 104)
        if not rva:
            return {}
        result = {}
        pos = self.offset(rva)
        while any(self.data[pos:pos + 20]):
            lookup, _, _, name, address = struct.unpack_from("<IIIII", self.data, pos)
            dll = self.string(name).lower()
            thunk = self.offset(lookup or address)
            names = []
            while self.u32(thunk):
                value = self.u32(thunk)
                if value & 0x80000000:
                    raise ValueError(f"{self.path}: ordinal import needs explicit verification")
                names.append(self.string(value + 2))
                thunk += 4
            result[dll] = names
            pos += 20
        return result


def run(arguments):
    subprocess.run([str(argument) for argument in arguments], check=True)


def main():
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("--clang", default=str(ROOT / ".build/tools/usr/bin/clang-18"))
    parser.add_argument("--link", default=str(ROOT / ".build/tools/usr/lib/llvm-18/bin/lld-link"))
    parser.add_argument("--system32", type=Path, default=ROOT / ".build/witness")
    parser.add_argument("--probe-only", action="store_true")
    args = parser.parse_args()
    build = ROOT / ".build/obj"
    stage = ROOT / "stage"
    build.mkdir(parents=True, exist_ok=True)
    stage.mkdir(exist_ok=True)
    exports = {}
    for name in ("kernel32", "user32", "gdi32"):
        dll = PE(args.system32 / f"{name}.dll")
        if dll.machine != 0x1C4:
            raise ValueError(f"{name}.dll is not ARMNT")
        exports[f"{name}.dll"] = dll.exports()
        definition = build / f"{name}.def"
        definition.write_text(f"LIBRARY {name}.dll\nEXPORTS\n" + "\n".join(sorted(dll.exports())) + "\n")
        run([args.link, "/lib", "/machine:arm", f"/def:{definition}", f"/out:{build / (name + '.lib')}"])
    sources = ["common", "probe"]
    if not args.probe_only:
        sources.append("desktop")
    for source in sources:
        run([args.clang, "--target=armv7-pc-windows-msvc", "-mcpu=cortex-a15",
             "-mthumb", "-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-mno-stack-arg-probe", "-Wall", "-Wextra", "-Werror", "-c",
             ROOT / f"{source}.c", "-o", build / f"{source}.obj"])
    targets = [("MochaProbe.exe", "probe", "console")]
    if not args.probe_only:
        targets.append(("MochaDesktop.exe", "desktop", "windows"))
    report = {"architecture": "ARMNT / PE32 / Thumb-2", "witness_system32": str(args.system32.resolve()),
              "runtime_verification": "pending coordinated guest execution", "files": {}}
    for filename, source, subsystem in targets:
        target = stage / filename
        run([args.link, "/machine:arm", "/nodefaultlib", "/entry:mainCRTStartup",
             f"/subsystem:{subsystem},6.02", "/dynamicbase", "/nxcompat", "/timestamp:0",
             "/opt:ref", "/opt:icf", "/stack:1048576,65536", f"/out:{target}", build / f"{source}.obj",
             build / "common.obj", *[build / f"{name}.lib" for name in ("kernel32", "user32", "gdi32")]])
        pe = PE(target)
        if pe.machine != 0x1C4 or not (pe.entry & 1):
            raise ValueError(f"{filename}: wrong machine or non-Thumb entry point")
        imports = pe.imports()
        for dll, names in imports.items():
            missing = set(names) - exports.get(dll, set())
            if missing:
                raise ValueError(f"{filename}: missing witness exports from {dll}: {sorted(missing)}")
        report["files"][filename] = {"sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                      "bytes": target.stat().st_size, "machine": hex(pe.machine),
                                      "subsystem": pe.subsystem, "entry_rva": hex(pe.entry), "imports": imports}
        print(f"{filename}: ARMNT, PE32, Thumb entry, {sum(map(len, imports.values()))} verified imports")
    if not args.probe_only:
        shutil.copyfile(ROOT / "start-desktop.cmd", stage / "start-desktop.cmd")
        for filename in ("start-desktop.cmd",):
            target = stage / filename
            report["files"][filename] = {"sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                          "bytes": target.stat().st_size}
    (stage / "imports.json").write_text(json.dumps(report, indent=2) + "\n")
    (stage / "SHA256SUMS").write_text("".join(f"{item['sha256']}  {name}\n" for name, item in report["files"].items()))
    print(json.dumps({name: {key: value for key, value in info.items() if key != "imports"}
                      for name, info in report["files"].items()}, indent=2))


if __name__ == "__main__":
    main()
