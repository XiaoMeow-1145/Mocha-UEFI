# Three-vCPU GICv2 wake regression

The common R7 parking code executed an actual guest WFI, handled a GICv2 SGI with sender bits intact, and later branched to ARM and Thumb targets on virtual CPU1. The final suite passed three times (4 fresh guests per suite, 12/12). This is a processor and interrupt-controller test, not a Mocha boot or a change in the number of Windows CPUs.

From the Mocha project root, using the retained binutils and QEMU 8.2.2:

~~~sh
python3 -B triad-r7/cpu-wake-test/run.py
~~~

**What ran.** The [runner](<run.py#L42>) extracts only the 508-byte `.park` section from the [frozen ELF](<../../build/windows-triad-r7/cpu-handoff/resident.elf>), SHA-256 of the section `043bd70a825d914706e9d4636fa6ec2e597aca6e8633c2009229969f71dc5534`. It checks the ELF and reference binary hashes, the fixture ROM copy, and all 508 bytes in guest RAM. There is no Tegra entry adapter in the guest. The [fixture](<fixture.S>) uses an independent QEMU `virt` secure Group 0 GICv2, Cortex-A15, 3 vCPUs and 32 MiB RAM under TCG. On this machine the three CPUs start in the fixture; it does not release an AP. CPU2 is the expected sender; CPU0 drives test commands and supplies a deliberately different sender; CPU1 executes the unmodified [parking code](<../cpu-handoff/resident.S#L29>). The test invokes its internal entry **only in this fixture**, not the board's required outer entry.

**How wake is observed.** CPU1's page is at `0x41001000`. It commits ARM1 and stops at PC `0x410018d0`, immediately past the WFI at `0x410018cc`. The receipt records the page, CPU1 MPIDR affinity, interface 1, generation, and WFI address. A host FIFO sends a command to the guest UART, not an interrupt to the AP. Guest CPUs issue SGIs through the virtual distributor. The [trace checker](<run.py#L187>) requires ordered SGIR, HPPIR, controller ACK, IAR and **full-token EOIR** before advancing. QMP independently reads the PC and RAM; it does not write AP state or inject wakeups.

- Before qualification, CPU0 SGI5 (`0x005`) and CPU2 SGI6 (`0x806`) are acknowledged and completed but leave ARM1. Only CPU2 SGI5 (`0x805`) with a cold mailbox makes RDY1.
- After qualification, CPU0 SGI9 (`0x009`) with the wrong processor ID leaves the target untouched. Writing a valid target and ID without another interrupt also leaves the AP in WFI while the BSP processes another command. A later CPU2 SGI5 produces GONE, clears both 32-bit halves of the jump slot, preserves ID 1, and executes the selected target on CPU1 with r0 equal to its page. Separate cold guests record `A` (ARM) and `T` (Thumb). Each IAR/EOIR sequence is `005 806 805 009 805` (hex).
- The sender check is for **qualification**, not every OS wake. In another cold guest the final SGI came from CPU0 (`005 806 805 009 005`); a valid mailbox still transferred control. That is the [post-qualification branch](<../cpu-handoff/resident.S#L99>), not acceptance of an incorrect initial sender.
- Negative cold guest: filling the slot before qualification does not itself wake CPU1. When CPU2 then sends the correct token, the AP completes the interrupt and commits FAIL. The slot remains populated and no target executes (`005 806 805`).

**Limits and cleanup.** This does not establish Tegra chip/cluster identity, physical WFI, cache coherency, real interrupt routing, reset ownership, a Windows handoff or an MP Services provider. The [previous CPU owner audit](<../cpu-owner-audit/README.md>) and the observed one-CPU board result stand. No production or frozen code was changed. Each run uses a verified new mode-0700 directory under `/tmp`, no network device, no guest disk (QMP block inventory must be empty), no Windows and no old VM. The child is reaped on success or failure and the entire temp tree, including ROM, ELF, object, FIFO and traces, is removed and checked absent. Only regression sources and this note are retained.
