"""Measure an uninstalled, Name-only ACPI fixture. No Resource Hub query is made."""

from hashlib import sha256
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory


ASL = Path(__file__).resolve().with_name("wire.asl")
IASL = ASL.parents[2] / ".deps/acpica/usr/bin/iasl"
IASL_SHA256 = "07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327"
COMMON = struct.Struct("<BHBBBBHBH")  # Packed PNP_SERIAL_BUS_DESCRIPTOR.
I2C = struct.Struct("<IH")           # Speed, slave address; no vendor data.
EXPECTED = dict(resource_source=r"\_SB.I2C5", address_bits=7, slave_address=0x58,
                speed_hz=400000)
# Change one ASL operand per control. Each source is compiled independently.
CONTROLS = {
    "wrong_controller": ("I2C5", "I2C4", "resource_source", r"\_SB.I2C4"),
    "ten_bit": ("AddressingMode7Bit", "AddressingMode10Bit", "address_bits", 10),
    "wrong_address": ("0x0058", "0x0059", "slave_address", 0x59),
    "different_speed": ("400000", "100000", "speed_hz", 100000),
}


def _require(test: bool, message: str) -> None:
    if not test:
        raise ValueError(message)


def _split(aml: bytes) -> dict:
    # Deliberately only recognize the one Name(WIRE, Buffer(...)) in this fixture,
    # not an arbitrary AML term list or a Windows properties buffer.
    _require(len(aml) >= 45 and aml[:4] == b"SSDT" and
             struct.unpack_from("<I", aml, 4)[0] == len(aml) and sum(aml) % 256 == 0,
             "invalid fixture SSDT header, length, or checksum")
    term = aml[36:]
    _require(term[:6] == b"\x08WIRE\x11" and term[6] < 64 and
             term[6] == len(term) - 6 and term[7] == 0x0A and term[8] == len(term) - 9,
             "expected exactly one Name(WIRE, Buffer(ByteConst){...})")
    template = term[9:]
    _require(len(template) >= COMMON.size, "truncated common serial bus header")
    tag, length, rev, index, kind, general, specific, trev, ntype = COMMON.unpack_from(template)
    desc, end = template[:3 + length], template[3 + length:]
    _require(end == b"\x79\x00", "expected exactly one descriptor and a separate EndTag")
    _require((tag, rev, index, kind, general, trev, ntype) == (0x8E, 2, 0, 1, 2, 1, I2C.size)
             and specific in (0, 1), "unexpected fixture header or flags")
    source_offset = COMMON.size + ntype
    _require(len(desc) > source_offset, "missing I2C type data or resource source")
    speed, addr = I2C.unpack_from(desc, COMMON.size)
    source = desc[source_offset:]
    _require(source.endswith(b"\x00") and source.count(0) == 1,
             "expected one NUL-terminated resource-source string")
    return {
        "aml_sha256": sha256(aml).hexdigest(),
        "descriptor_hex": desc.hex(),
        "descriptor_bytes": len(desc),
        "header_hex": desc[:COMMON.size].hex(),
        "type_data_hex": desc[COMMON.size:source_offset].hex(),
        "resource_source_hex": source.hex(),
        "end_tag_hex": end.hex(),
        "resource_source": source[:-1].decode("ascii"),
        "speed_hz": speed,
        "slave_address": addr,
        "address_bits": 10 if specific else 7,
    }


def _compile(work: Path, name: str, text: str, expected: dict) -> dict:
    source = work / (name + ".asl")
    source.write_bytes(text.encode("ascii"))
    result = subprocess.run([IASL, "-we", "-p", name, source.name], cwd=work,
                            capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"iASL failed for {name}: {result.stdout}{result.stderr}")
    fields = _split((work / (name + ".aml")).read_bytes())
    _require(all(fields[k] == v for k, v in expected.items()),
             f"compiled I2C fields differ from the specification for {name}")
    return fields


def measure(workdir: Path) -> dict:
    """Return stable compiler-derived fixture bytes; use workdir only for scratch."""
    _require(sha256(IASL.read_bytes()).hexdigest() == IASL_SHA256, "unexpected iASL binary")
    text = ASL.read_text(encoding="ascii")
    workdir.mkdir(parents=True, exist_ok=True)
    variants = {}
    with TemporaryDirectory(prefix="r55-wire-", dir=workdir) as local:
        work = Path(local)
        fixture = _compile(work, "candidate", text, EXPECTED)
        for key, (old, new, field, value) in CONTROLS.items():
            _require(text.count(old) == 1, f"ambiguous ASL substitution for {key}")
            variants[key] = _compile(work, key, text.replace(old, new),
                                     {**EXPECTED, field: value})
    return {
        "basis": "uninstalled ASL compiler fixture, not board AML or measured hardware",
        "iasl_sha256": IASL_SHA256,
        "iasl_version": "20230628",
        "fixture": fixture,
        "variants": variants,
        "rh_returned_properties_hex": None,
        "rh_source_spelling": "not guaranteed by the WDK properties-buffer declaration",
    }
