# CPU boot options in the observed PE1 image

**The stored Windows boot options do not cap this boot at one processor.** The [physical record](<../2026-12-02-passive-pe1-run2.json#L17>) still shows one enabled GICC and one scheduled logical CPU. There is no reason to change the BCD or advertise four cores in ACPI on the strength of this result.

The [checker](<check.py>) starts at the digest of the image in the field record, recovers its GPT, and reads the EFI boot store plus the build 15035 WIM. It resolves the element IDs from the full and short option names in that WIM's ARM32 BCDEdit, not a list of IDs from a different Windows version. The default loader is the only display-order entry; there is no one-time boot sequence. Six objects are reachable through loader inheritance, out of eight in the store.

Neither the six reachable objects nor the entire store contains `onecpu`, `numproc`, `maxproc`, `maxgroup`, `groupaware`, `groupsize`, free-form load options, or a kernel/HAL image override. The loader's `winpe` and `detecthal` elements are present and true. Nine controls on in-memory copies check direct, inherited, false and unreachable options, plus malformed reference graphs. The check does not inspect the running kernel or infer what an unobserved boot might have used.

From the Mocha project root:

~~~sh
/usr/bin/python3 -B triad-r7/cpu-boot-policy/check.py --verify
~~~

[Machine-readable receipt](<receipt.json>) | [What the Windows startup mailbox accepts](<../cpu-hal-mailbox/README.md>) | [Board startup ownership](<../cpu-owner-audit/README.md>)
