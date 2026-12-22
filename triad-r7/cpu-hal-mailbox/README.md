# Windows 15035 secondary entry and the isolated R7 parking page

**Given an already parked, wake-qualified AP, the unmodified R7 resident passes the physical address of its own parking page in r0 to the held Windows HAL entry.** In three isolated Cortex-A15 replays the entry then loaded the first startup-context word from the correct page. This does not start a physical core or establish how the board could get one into that state.

The [mailbox test](<check.py>) pins the field boot WIM, its kernel and HAL, and the isolated resident and symbol map. It verifies the kernel import and the HAL call sites leading from HalStartNextProcessor to the normal mailbox writer. It executes the writer and its linked copy, not the entire exported function. The writer copies 928 context bytes at page offset 0x18, stores the sign-extended kernel pointer and jump address, executes a system barrier, then publishes the GIC interface number. Its one-byte cold-copy selector write is checked separately from stack and mailbox writes.

**Seven mailbox controls.** Three valid targets (two ARM, one Thumb) run a synthetic landing instruction. A wrong interface number and a nonzero high word of the jump address leave the resident waiting. An out-of-range processor index and a missing physical mailbox return 0xc000000d without touching the page. Interface IDs 3, 1, 2 deliberately differ from CPU affinities 1, 2, 3.

**Three Windows first reads.** A [second fixture](<landing.py>) runs the real HAL template-copy and relocation instructions (316 bytes copied), supplying only the physical-address API response. The resident reaches its own final BX. A separate A15 emulator receives the same integer registers, flags, branch instruction and physical pages; it executes that BX, the real ARM-to-Thumb entry and the first context load. It stops **before** the first Windows CP15 write. With three distinct context payloads, the first word at each page + 0xdc was respectively 0x231609fc, 0x24170afd and 0x25180bfe. The read uses the physical page in r0, not the kernel virtual pointer stored at page + 0x10.

These are controlled, synthetic physical pages and CPU states. There is no real reset, cache-coherency test, interrupt delivery, complete HAL startup, address-space switch, Windows boot or scheduling. The [field firmware](<../cpu-handoff/README.md>) does not include the experimental resident and still exposes only CPU0. The next board prerequisite is an identified owner for cold AP startup in the exact Mocha boot chain, with evidence from each AP before adding any ACPI entries.

## What counts as a Windows startup acknowledgment

The boot processor clears a byte in the Windows processor table before publishing a mailbox (HAL RVA `0x315b2`). After a successful wake request it passes `table + 0x38 * processor_index + 0x0f` to the wait helper (`0x315d6`). This byte is not the jump slot in the parking page. The [bounded replay](<ack_wait.py>) uses Windows index 2 and GIC interface 1. All seven cases start the wait with the same consumed parking page: the jump slot is zero, the resident has written `GONE`, and the Windows entry has read its first context word.

| First nonzero confirmation available | What the wait helper observes | Status |
| --- | --- | --- |
| In the selected row before the first poll, or after 399 delay returns | Nonzero on poll 1 or 400 | Success |
| In that row after 400 or 9,999 delay returns | Nonzero on poll 401 or 10,000 | `0xc0000001` |
| After delay return 10,000, never set, or set only in another row | All 10,000 polls of the selected row read zero | `0xc0000001` |

The wait helper accepts a nonzero byte only with fewer than 400 completed delay calls. It can keep polling after the success window has closed. The [recorded outcomes](<ack-wait.json>) include each caller branch and poll count. The timer call is modeled and the byte changes are injected; these counts are not milliseconds.

**Where a positive byte can come from.** Static inspection of the same HAL shows a path from phase 4 of `HalInitializeProcessor`: after a successful callback, RVA `0x570c` calls the row scanner at `0x5ba0`. It reads the table pointer at `0x800365b0` and advances in `0x38`-byte rows. On the selector-below-3 path it compares the callback key with the identifier at row offset zero. For an eligible match, `0x5c6a` loads 1 and `0x5c6c` writes it to the matched row at `+0x0f`. The boot processor sees that write only if it is waiting on the same row. The wait-only replay modeled this write; no physical AP was observed reaching the producer. Neither a consumed mailbox nor a positive byte alone establishes Windows scheduling.

## Paired AP writer and BSP waiter

The [paired replay](<ack_pair.py>) runs two Cortex-A15 contexts against one shared processor table. The BSP first clears a stale confirmation. After that, only the Windows HAL scanner can set the confirmation byte; the BSP reads that same memory. The contexts take turns, so the test does not measure concurrent execution or cache coherence.

The initial records come from the [four-processor and compacted enumeration samples](<../cpu-hal-enumeration/receipt.json>). The fixture selects legacy GIC mode 1 and supplies the scan enable, row eligibility, processor-local values, and callback status and key. The AP slice starts at callback return. The BSP slice assumes the wake request succeeded. Neither slice maps a parking page.

| Control | Result |
| --- | --- |
| Four eligible rows, targeted individually | Keys 1, 2 and 3 each confirmed the corresponding slot on the first poll. |
| Row identifiers 0, 2, 3; BSP waits on slot 1 | Key 2 wrote slot 1 and succeeded. Key 3 wrote slot 2; the BSP read zero from slot 1 on all 10,000 polls. Key 1 matched no row. |
| Matching key with the enumerated byte at +0x0c still zero | A nonzero modeled location produced no confirmation. With the same key, a zero location did confirm. Disabling the scanner or returning a failed callback also prevented confirmation in their respective controls. |
| Write to the correct slot after 399 or 400 modeled delays | The BSP saw both writes. Poll 400 succeeded; poll 401 saw the byte but returned `0xc0000001`. These counts are not milliseconds. |

The [12 recorded cases](<ack-pair.json>) reproduced byte for byte in a separate process (SHA-256 `a0519b3a7bdc87b27f67841c2fecb9574e716d82c95e1615435dbfaa2addbb30`). They test which row Windows confirms, not how CPU1-3 start or whether they are scheduled on Mocha. The [board-side owner and handoff](<../cpu-owner-audit/README.md>) remain unobserved.

## December 9: which wake path is available?

The [field input check](<wake_field.py>) ties the [December 9 transfer](<../2026-12-09T132337+0800-audio-live-1-boot.json>) to the sent firmware bytes and the HAL extracted from its own WIM. The firmware's ACPI publisher runs on the host with a modeled allocator. Both ACPI roots lead to the same checksummed MADT and FADT. These are not tables read back from the tablet.

- **Enumeration comes first.** The MADT has one enabled GICC (UID 0, Parking Protocol v1) and no secondary GICC. The [replay](<wake_dispatch.py>) passes those exact bytes to the HAL's count and fill passes. With capacity set to the first-pass count, indices 1, 2 and 3 each return `0xc000000d` without reading a row or writing a mailbox. This is not a core-power measurement. See the [capacity limitation and four-row controls](<../cpu-hal-enumeration/README.md>).
- **Wake is a separate question.** The HAL copies the 268-byte FADT and tests its ARM boot flags at offset 129. The sent firmware's modeled FADT is revision 5.1 with flags `0x0000`. In this initialization path it does not request a PSCI version or enable PSCI CPU_ON. The flags describe what the firmware advertised, not what the hardware supports.
- **What if a secondary row existed?** The [13 controlled cases](<wake-dispatch.json>) supply a synthetic row, distinct Windows index, interface ID and MPIDR, and intercept firmware calls. With the unmodified FADT the primary helper returns `0xc00000bb`. An absent or failing platform callback does not reach the wait; a successful callback reaches the wait with the target row still unconfirmed. With synthetic PSCI declarations and modeled replies, a successful CPU_ON also reaches the wait; replies -4 and -5 permit fallback. The caller-only `0xc0000483` control skips fallback even with a callback installed. No actual provider, firmware call, AP entry or scheduling was observed.

The next missing input is evidence of who releases and hands off each AP in the matching Mocha boot chain. Neither advertising PSCI nor adding three GICCs supplies that evidence. The held four-core images remain offline.

## Built-in GICv2 wake callback

The December 9 image contains a GICv2 wake implementation in the base HAL. Its firmware generates a MADT with a GICv2 distributor and one enabled CPU interface for CPU0. The HAL's legacy MADT parser constructs a controller descriptor containing a wake callback. The offline test supplies resource allocation, a distributor mapping, controller selection and a hypothetical secondary CPU row. Which controller the tablet selected remains unobserved. [Field image and tables](<wake_field.py>) · [Controller replay](<gic_wake.py>)

In the replay the callback issued SGI 0 to interfaces 1, 2 and 3 individually. Changing the startup virtual and physical addresses left the request to interface 1 identical. After the distributor write, the callback returned zero and Windows reached the wait with the target row still unconfirmed. Removing the callback, denying the distributor mapping or denying the resource stopped the path before any SGI write. These seven cases reproduce from the sent image. [Recorded inputs and results](<gic-wake.json>)

The offline SYSTEM hive contains two external HAL-extension registrations. The INF matches and DLL descriptions identify them as PL080 DMA and PL310 cache. Establishing four-core operation still requires a boot stage that brings CPU1–3 into their parking contexts and a Windows scheduling result for each core. [Extension inventory](<ext_inventory.py>) · [Mocha boot-chain evidence](<../cpu-owner-audit/README.md>)

Run these checks from the Mocha project root.

~~~sh
/usr/bin/python3 -B triad-r7/cpu-hal-mailbox/check.py --verify
/usr/bin/python3 -B triad-r7/cpu-hal-mailbox/ack_wait.py --verify
/usr/bin/python3 -B triad-r7/cpu-hal-mailbox/ack_pair.py --verify
/usr/bin/python3 -B triad-r7/cpu-hal-mailbox/wake_dispatch.py --verify
/usr/bin/python3 -B triad-r7/cpu-hal-mailbox/gic_wake.py --verify
~~~

[Machine-readable receipt](<receipt.json>) | [Field boot options](<../cpu-boot-policy/README.md>) | [What the stock Linux caller does and does not verify](<../cpu-stock-vector/README.md>)
