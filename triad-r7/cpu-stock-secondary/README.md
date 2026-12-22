# Shipped Mocha secondary CPU consumer path

The shipped TLK=y Linux binary really links its reset-vector registration to a three-register SMC #0 client. The normal Tegra12 secondary release path then uses PMC or the flow controller. This closes the previous source-name/selector ambiguity; it does not establish the resident secure provider, successful AP entry, or Windows CPU0-3 scheduling.

The original extraction and instruction audit below are static. The [arrival test](<arrival.py>) also executes the linked **ordinary-memory** bookkeeping on an emulated A15. It stops before the reset initializer or either power path. Neither check maps a peripheral, invokes a monitor or creates a bootable image.

## Input and reproduction

The previously named temporary boot file was absent. Acquisition reused the unchanged cpu-stock-boot-id/check.py and oem_range.py. The main agent verified the current GNOME desktop HTTPS proxy as 127.0.0.1:7897; only the acquisition command received that HTTPS_PROXY. The existing proxy guard, TLS validation, named OEM URL, exact HTTP 206 ranges, archive checks, and whole-member hash checks were preserved.

- Boot member: 8,921,088 bytes, SHA-256 3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f.
- Decompressed Image: 16,557,772 bytes, SHA-256 d835a07d366086f078769d61760605c899bb4c102484a2192d47201d92e2cfc7.
- Embedded selectors: SMP=y, NR_CPUS=4, ARCH_TEGRA_12x_SOC=y, TEGRA_USE_SECURE_KERNEL=y, TRUSTED_LITTLE_KERNEL=y, TRUSTED_FOUNDATIONS=n, ARM_PSCI=n.
- Link base: 0xc0008000. The embedded kallsyms table has 90,205 symbols; address/count layout, compressed-name markers, and all 256 token-index entries are checked.

From the repository root, the offline verification command is:

~~~sh
PYTHONDONTWRITEBYTECODE=1 python3 triad-r7/cpu-stock-secondary/verify.py
/usr/bin/python3 -B -W error triad-r7/cpu-stock-secondary/arrival.py --verify
~~~

To repeat extraction and the same checks directly against the authenticated OEM member, without retaining the member or Image:

~~~sh
HTTPS_PROXY=http://127.0.0.1:7897 PYTHONDONTWRITEBYTECODE=1 python3 triad-r7/cpu-stock-secondary/scan.py --fetch-oem --verify
~~~

The network command uses the presently verified local desktop proxy; it is not a portable proxy-discovery mechanism. An already available ordinary authenticated member can instead be supplied with --boot-img. Extraction/rendering require host Capstone (used version 5.0.7); verify.py itself uses only Python's standard library. Optional --output paths must be inside this new directory and are created exclusively.

Both fresh authenticated verification and the final offline replay passed (exit 0). The focused snapshot retains 68 symbol records and 28 snippets in 21,551 bytes; exploratory inventories/listings were removed. The final retained files are snapshot.json (symbol metadata and bounded snippets, not a bootable image), listing.txt (data-aware linear listing), verification.json (structured conclusions), scan.py, view.py and verify.py. A listing is not an execution trace. The offline verifier checks 23 exact code/data hashes and 11 actual direct B/BL destinations plus selector/opcode/data assertions. Fresh extraction is the check tying those snippets to the complete authenticated Image; snapshot verification alone cannot authenticate omitted Image bytes.

## Linked operations

The independently located Mocha machine descriptor at Image offset 14,128,268 has its SMP field at +32 pointing to 0xc0d83624. Its seven actual words are:

| SMP slot | Shipped target |
| --- | --- |
| init_cpus | 0xc0d32270 |
| prepare_cpus | 0xc0d32230 |
| secondary_init | 0xc08f4a90 |
| boot_secondary | 0xc08f4698 |
| cpu_kill | 0xc003ffa8 |
| cpu_die | 0xc0040024 |
| cpu_disable | 0xc004ac78 |

prepare_cpus sets CPU0 in tegra_cpu_init_bits and the pointed-to tegra_cpu_power_mask. If max_cpus==1 it writes the all-booted flag. Its final B at 0xc0d32264 goes to tegra_cpu_reset_handler_init at 0xc0d32384.

reset_handler_init writes ordinary reset-data slots at 0xc0904340: slot0 gets the first runtime cpu_present_mask word; slot3 gets physical 0x418f4af4 (tegra_secondary_startup); slot4 gets 0x41904180 (tegra_resume); slot5 gets 0x40001000. The explicit virtual-to-physical arithmetic adds 0x81000000 modulo 2^32. Initial slots1/2 (LP1/LP2 masks) are zero in the Image; they are runtime data, not proof of their later values. It calls v7_coherent_kern_range at 0xc0021d34 over 44 bytes, then tail-branches to reset_handler_enable at 0xc004acb8. Cache maintenance is an architectural effect; it was decoded only.

reset_handler_enable checks is_enabled==0 and length<=1024, then copies exactly 256 bytes, 0xc0904280..0xc090437f, to IRAM VA 0xfd600000. The actual tegra_io_desc data includes the VA-to-PFN mapping to physical 0x40000000. The reset-data offset in the copied area is 0xc0. At 0xc004ad14 the actual BL target is tegra_sm_generic at 0xc069be5c, with:

~~~text
r0 = 0x82000001
r1 = (0x00904280 - 0xc0904280) modulo 2^32 = 0x40000000
r2 = 0
~~~

The linked callee consists of a profiling call, SMC #0 at 0xc069be64 (word 0xe1600070), and BX LR. The actual profiling stub at 0xc000efe4 preserves r0-r2. There is no separate __generic_smc symbol: its operation is inlined. The source signature independently fetched by the main agent is u32 tegra_sm_generic(u32 arg0, u32 arg1, u32 arg2), but the finding here comes from the linked bytes. The SMC return in r0 is ignored; the caller writes is_enabled=1. This flag therefore cannot prove provider acceptance. No direct non-secure EVP CPU-reset-vector write exists in this selected registration body.

## Boot/release branch and external effects

boot_secondary first loads __cpu_logical_map[cpu], updates ordinary preset_lpj, and reads MPIDR bits11:8. Cluster zero proceeds through DMB and tegra_get_chip_id; that exact getter reads a cached ordinary RAM field, not MMIO. Chip ID 0x40 selects the code at 0xc08f495c. tegra11x_power_up_cpu is inlined, so matching a source function name alone would have missed its actual location.

The inlined path rejects the current CPU and a nonzero cluster, loads __cpu_logical_map a second time, and tests the runtime power-history bitmap. The raw Image's four logical-map entries are 0xff000000 sentinels, not an observed identity mapping.

- If the selected physical CPU's history bit is clear, the code at 0xc08f49e0 constructs 0x100|(cpu+8) for a nonzero CPU, or 0x10e for CPU0; after DSB, STR at 0xc08f49fc targets VA 0xfdc0e430, physical PMC 0x7000e430 (PWRGATE_TOGGLE +0x30). Values 0x109/0x10a/0x10b follow only when runtime mapping yields physical CPUs1/2/3. This branch returns zero without an AP-arrival handshake.
- If the history bit is set, BL at 0xc08f49c8 calls flowctrl_write_cpu_csr(cpu,1); BL at 0xc08f49d4 calls flowctrl_write_cpu_halt(cpu,0x48000000). The exact arrays are CSR {0x08,0x18,0x20,0x28} and HALT {0x00,0x14,0x1c,0x24}. Base VA is 0xfda07000, physical 0x60007000. Each helper performs STR, DSB SY and readback.
- The nonzero-cluster alternative checks CAR/flow-controller MMIO, obtains cpu/cpu_g clocks, updates CPU speed and calls tegra_cluster_switch before rejoining the cluster-zero path. That fallback exists in the shipped binary; it is not evidence that stock Mocha entered it. Tegra20/30 cases are separate branches and do not justify their additional reset/clamp operations on the chip0x40 branch.

Pointer tables, literal pools, masks, CPU mappings and compare/branch instructions are ordinary code/data. The IRAM copy, cache maintenance, MPIDR reads, SMC transition, PMC write and flow-controller writes/readbacks are distinct external or architectural effects. No success claim is inferred from merely taking the corresponding static branch.

## What the Android CPU flags actually certify

**The shipped kernel can set `tegra_all_cpus_booted` before any secondary CPU reports in.** The [host test](<arrival.py>) uses the original 100-byte `tegra_secondary_init` from the [pinned snapshot](<snapshot.json>), the actual SMP table, and the linked preparation and history-test instructions. Its eight [recorded cases](<arrival.json>) use serial calls with explicit CPU numbers; they are not measurements from the tablet.

| Modeled input | Result in the linked instructions |
| --- | --- |
| CPU0 prepares with `max_cpus=1`; no AP callback | Both masks are `0x1`; the flag is already 1 **before** reset-handler initialization. With a limit of 4 and no callbacks it stays 0. |
| Present mask `0x5`; only CPU2 reports after CPU0 | The flag becomes 1 with just two initialized bits. With `0xf` present it takes callbacks for all three distinct APs. Repeating a CPU number cannot substitute for the missing one. |
| Flag set; present mask later expands and the power-history mask is reduced in the fixture | A later callback updates the two masks but skips rereading the present mask. The flag stays 1. The subsequent release selector looks at **power history**, not this flag or the initialization mask. |

The secondary callback's comparison uses only the low four bits. The test executes the comparison, conditional stores and both linked map lookups; it supplies the ordinary bit-set operation and return from the FIQ helper, whose bodies are not in the snapshot. A rotated logical map and nonzero high mask bits are controls, not claims about the runtime map. No CPU, interrupt, monitor, reset or power transition is supplied as an observation. Android's remembered initialization state cannot qualify a parked CPU for Windows; that requires a per-core handoff in the **same boot** and independent Windows scheduling evidence. [Windows field evidence](<../cpu-hal-mailbox/README.md#built-in-gicv2-wake-callback>)

## Reset entry and the remaining provider boundary

The copied secure build begins with MPIDR read, not CPSID or a mode change. It masks the CPU number with 3, checks the CPU-present bit, checks LP1/LP2 masks, and on the normal nonzero-CPU path loads slot3 and BXes to it. The local labels at 0xc09042c4 and 0xc09042e0 establish these branches in the shipped bytes. The failure path writes its return address to PMC scratch41 (physical 0x7000e540), reads APB HIDREV and loops; it is not ordinary RAM bookkeeping.

Normal slot3 reaches tegra_secondary_startup, whose only two instructions BL to __invalidate_cpu_state and B to Linux secondary_startup. The former does privileged CP15 work before Linux's later SVC/HYP handling. On Cortex-A15 its selected continuation enables I-cache and branch prediction; it does not repair an arbitrary incoming MMU/cache/security state. Linux secondary_startup subsequently handles HYP-versus-other entry, establishes SVC/interrupt state, and consumes Linux secondary data. None of this is a Windows AP startup contract.

The exact unresolved boundary is the resident provider's implementation of selector 0x82000001 and its vector-registration/handoff semantics, followed by PMC/FC acceptance and AP arrival at physical 0x40000000. Its actual security state, privileged mode, endianness, MMU/cache/coherency/interrupt state and relevant architectural registers at handoff are not present in this Android Linux consumer image. The required runtime masks, logical CPU map, publication state and per-CPU Linux secondary data are also not established by static defaults. The existing capacity experiment remains enumeration-only. This evidence must not be promoted to actual AP execution, a Windows-owned AP handshake, or Windows CPU0-3 scheduling.
