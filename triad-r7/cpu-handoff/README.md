# Mocha R7: CPU handoff without a matched AP owner

**The board firmware still exposes CPU0 only.** This directory builds two separate things: a board firmware exterior whose CPU publisher cannot launch APs, and a linked late-entry parking routine for an AP that a trusted platform owner has *already* started. The second is **not** in the board link. Neither is a four-core Windows result. The archived active KB3 and PE1 builds remain held; no frozen firmware, media, or security policy was changed.

## Why the board does not launch APs

The [R6 platform evidence](<../../cpu-r6/platform-contract/README.md#L18>) finds no matched PI MP Services provider or per-core resident handoff. Its published DT has four CPU nodes but no release address, PSCI or enable method. Even an EFI processor count would not establish that the APs remain parked after ExitBootServices. The [passive run2 record](<../2026-12-02-passive-pe1-run2.json>) reports one active processor and one enabled GICC. That is the known board result, not a scheduling issue fixed by adding ACPI rows.

The [stock Mocha kernel reset client](<../../.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/reset.c#L39>) distinguishes secure and nonsecure builds. Its Linux reset destination and the [U-Boot chainload configuration](<../../build/u-boot-src/doc/board/xiaomi/mocha.rst#L98>) do not establish R7 ownership of that interface. The [held active path](<../../mocha_winacpi.c#L649>) tries to install a vector and change chip state before it has per-AP witnesses. The [historical builder](<../board/build.py#L21>) pins that source, so it is kept intact for archival verification; it is **not the new entry point**.

Use the [CPU handoff builder](<build.py#L35>) for this profile. With `-DCONFIG_MOCHA_R7=1`, the [board publisher](<board-publisher.c>) compiles the hash-pinned CPU0 publisher. Defining any `CONFIG_MOCHA_AP_OWNER` is a compile error, not an override. The final link excludes all AP launcher and resident objects, and the build checks its raw bytes, symbol map and both output extents against passive run2. No guessed calls, RAM scan, or added GICC is available even if memory holds three plausible receipts. The raw firmware link SHA-256 is `69f206c049d75a8ca10341e0b2fbfb5ce7d4044ccd2ba4f25c9ee736c3bb3057`; the linked media slot is just a zero-filled placeholder. The builder emits no boot image or disk.

## Contract of the isolated resident

The OS half follows the Windows ARM parking v1 [page layout](<../../build/u-boot-src/arch/arm/include/asm/acpi_table.h#L115>) and [protocol reference](<../../cpu-r6/firmware/README.md#L31>): a 4 KiB reserved page per CPU, little-endian 32-bit processor/interface ID at +0, little-endian 64-bit jump address at +8; the first 2 KiB belongs to the OS. The correct *cold* values are `0xffffffff` and zero, not an AP's expected ID. The code and owner data use only the firmware half. A generation, wake token, or receipt is private to this implementation, **not** a Tegra/EFI discovery mechanism or a change to the Windows ABI.

The sole supported entry is [resident_enter](<resident.S#L13>) at page+0xb00, A32 with r0 equal to this very page's physical base. It checks the PC-derived page before its first data load. The pinned [Tegra124 late adapter](<../../cpu-r6/firmware/tegra124_late.S#L15>) then checks A32 LE SVC with A/I/F masked, Cortex-A15, MMU/I/D off, SCTLR.Z against the descriptor, Mocha DRAM bounds, chip ID and G cluster, MPIDR and ACTLR.SMP, banked GIC target versus expected interface, GIC enables, PMR and non-split EOI. It branches to +0x800, which rechecks PC/r0. Neither the entry nor the adapter releases reset, starts a core, configures interrupt routes, or changes cache/clock/power controls. Do not enter the inner parking routine directly.

| Firmware-private offset | Little-endian words (32 bits each) |
| --- | --- |
| +0xf00 through +0xf10 | Existing MPA1 adapter descriptor: magic, expected MPIDR affinity, expected GIC CPU interface number, trace PA (must be zero), expected SCTLR.Z (0 or 0x800). |
| +0xf14, +0xf18, +0xf1c | Nonzero generation, magic OWN1, owner's GICv2 qualifying token (source interface in bits 12:10, SGI INTID in 3:0; other bits clear; source must not be this AP). |
| +0xf20 through +0xf34 | Cleared before launch: state, generation, actual MPIDR, verified GIC interface, actual page PA, physical WFI instruction address. |

After all six receipt words and the OS mailbox check cold, the AP stores the fields and commits `ARM1` last. **ARM1 means armed, not ready.** Only after WFI resumes, the AP acknowledges a matching source+SGI, writes the full IAR value to EOIR, and confirms the mailbox is still cold does it commit `RDY1` and return to WFI. An unrelated non-SGI interrupt violates the parking contract; the code will not acknowledge one at HPPIR. A real non-SGI that races into IAR is completed and faults the receipt. Spurious/special INTIDs do not get an EOI. On a later OS request, the AP requires its own interface ID, a stable, reachable-width, non-null, correctly aligned ARM/Thumb target, rechecks the full address and ID, marks `GONE`, clears the entire 64-bit slot, and branches. It does not write the ID or other OS bytes.

**Owner obligations, not properties a receipt proves:** a matched, authorized owner must already control the running AP; bind the code, security mode, G cluster, power/reset history, and executable, permanent, nonoverlapping per-core physical pages through EBS. It must establish memory attributes, cache maintenance/coherency, SGI-only interrupt grouping/priority/wake routing and EOImode=0, then supply a fresh cold descriptor and ensure no leftover qualifying SGI can satisfy it. The owner must observe ARM1 with ordering before originating its allowed SGI, and bind RDY1 to the same live boot, core, generation, page, interface and residence before any publication. RDY1 alone is not an authenticated ownership record; register bits do not prove cache coherence. This is a cold entry, not resume support. There is no BSP caller, SGI sender, owner discovery or multiprocessor ACPI publication in this delivery.

## Reproduce offline

From the Mocha workspace root, with retained ARM cross tools and the system-Python Unicorn binding (the full board-link build additionally uses retained iASL):

```sh
/usr/bin/python3 -B triad-r7/cpu-handoff/build.py --resident-only
/usr/bin/python3 -B triad-r7/cpu-handoff/build.py
/usr/bin/python3 -B triad-r7/cpu-handoff/build.py --owned-secondary
```

The `--resident-only`, no-flag full-build, and `--owned-secondary` commands use disposable scratch. `--owned-secondary` is replay-only and cannot be combined with `--publish` or `--resident-only`. To create the dedicated full-build output once (only if it does not already exist), run:

```sh
/usr/bin/python3 -B triad-r7/cpu-handoff/build.py --publish
```

To validate a previously published output, run:

```sh
(cd build/windows-triad-r7/cpu-handoff && sha256sum -c SHA256SUMS)
```

`--publish` never overwrites a previous result. The [verification record](<../../build/windows-triad-r7/cpu-handoff/verification.json>) binds code, artifacts and test results:

- [Linked A32 resident tests](<resident_tests.py#L108>): 49 cases on independent Cortex-A15 instruction contexts, including 27 entry rejections with zero stores. Affinities 1/2/3 use deliberately different GIC interfaces 3/1/2 and noncontiguous pages. Valid handoffs run actual mock ARM/Thumb instructions; wrong r0/affinity, pre-filled or stale pages, wrong or missing SGI, changed addresses/ID, spurious interrupts and invalid targets cannot synthesize a handoff. The model supplies CP15/MMIO values and injects wake at the instruction after WFI; it does not prove physical sleep, GIC delivery, concurrent visibility or Windows execution.
- [Linked board installer replay](<board_replay.py#L15>): runs the actual resource gate, libfdt and ACPI installer from the 392-input board link. With zero, two, or three pages produced by the isolated AP code, it made no access to those pages, read HIDREV once, made no chip writes, allocated one cold CPU0 parking page, and installed the same single-GICC MADT and one-CPU DSDT. Wrong-chip input returned EFI_UNSUPPORTED before allocation. EFI allocation/installation, cache flush, timer plumbing and board inputs are modeled; this is not a boot.

### Already-owned AP continuation replay

`--owned-secondary` is a host-only regression for the *continuation after a trusted owner has already entered an AP through the stock path*. It is not AP startup, owner discovery, a board observation, or integration into the boot/ACPI path. From the `mocha-uefi` workspace root, the command above compiles the isolated [332-byte continuation](<owned-secondary.S>) and replays it from the retained OEM 15035 dispatch/normal path in [owned_secondary.py](<owned_secondary.py#L197>). It checks the stock boundary `r0=SCTLR=0x00c51878` in A32 SVC with A/I/F masked, then requires the candidate to stop at the exact public resident entry with `r0` equal to its bound page; it rejects a wrong stop, bad page/descriptor, altered page bytes, or failure to reach a bounded stop. The healthy paths also proceed through the resident ARM1/RDY1 handshake, modeled GIC wake and the Windows 15035 mailbox/HAL path.

The verified run reported continuation SHA-256 `ef61cdb08a78e3002053b0edaad356b42fa7f9cab4663c687897f9279c486ae3`, size 332 bytes; CPU1/2/3 used fixture pages `0x93013000`/`0x93024000`/`0x93035000`, mapped to GIC interfaces 3/1/2. The replay observed distinct first HAL context words `0x231609fc`/`0x24170afd`/`0x25180bfe` (reported at each fixture page +`0xdc`). It passed 26 upstream controls, 2 resident-entry rejects, 2 wake/mailbox controls, one already-set-SMP control, and two ACTLR preservation controls. The added fault accepts SMP but corrupts another ACTLR bit at the candidate write; exact readback must reject it before any SCTLR write. The preservation controls supply ACTLR `0x2` or `0x42` at the already-owned continuation boundary, require final `0x42`, and require exactly one write or no write respectively; both then reach resident ARM1/RDY1. These two incoming register values are explicit fixtures, not values observed from the OEM prefix or physical hardware. Unicorn does not model per-core writable ACTLR.SMP here: the success fixture intercepts ACTLR reads/writes and permits/reads back bit `0x40`; a separate native-Unicorn control confirms its zero readback is rejected, and the already-set fixture verifies SMP is not rewritten. Thus this is an instruction-level replay with modeled CPU/GIC inputs—not physical AP, sleep, interrupt delivery, coherency, or Windows execution.

The continuation address is a fixture replacement, not a verified patch reservation. The authenticated [OEM snapshot](<../cpu-stock-secondary/snapshot.json#L485>) identifies `secondary_startup` at VA `0xc08f3a20` (PA `0x418f3a20`) with a 108-byte symbol extent; the original `tegra_secondary_startup` branch at VA `0xc08f4af8` targets it. The replay maps the 332-byte candidate at that PA in private emulator memory, extending 224 bytes beyond the original symbol extent. The authenticated symbol map places `__lookup_processor_type` at `0xc08f3ac0` (+`0xa0`) and `__error`/`__error_p` at `0xc08f3b04` (+`0xe4`), both inside the candidate 332-byte span. The snapshot retains bytes only for the 108-byte `secondary_startup` symbol, not the neighboring routines, so it cannot attest that those entries are unused or safely replaceable. It also does not reserve this region in the actual Windows RAM candidate or establish that the preceding firmware still owns it. Do not use this link address as an in-place patch location. Any integration needs an independently reserved executable region, a validated transfer to it, and an owner that keeps both that region and the AP pages alive through Windows handoff; changing the link address alone does not establish those conditions. The existing [CPU owner audit](<../cpu-owner-audit/README.md>) is still authoritative for the actual PE1 chain.

**Physical status remains unchanged:** no matched owner for this exact predecessor/chainload path has been identified; only CPU0 has been physically observed. This continuation is not integrated into startup, does not add AP startup calls or ACPI rows, and the replay performs no device operations. No board, VM, or Windows was booted here. Four physical CPUs remain blocked on an identified owner and three real, independently witnessed resident APs through Windows takeover.
