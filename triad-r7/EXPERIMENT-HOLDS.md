# Field holds: Mocha CPU candidates

Do not boot these active AP-launch experiments on the tablet or deploy them to the original card. This advisory leaves the frozen image and its checksum unchanged.

| Experiment | Image SHA-256 (held; offline comparison only) |
| --- | --- |
| Triad R7 RAM PE1 | `d99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e` |
| R7 keyboard KB3 | `443166a374c471af0ff0f60fa7c9b061aa3e3308fe1197839c624fe1ddc365fb` |

The corrected AP witness reader no longer aliases adjacent records. However, the [publisher](../mocha_winacpi.c#L649) attempts to install and lock a CPU reset vector and the [launch path](../mocha_winacpi.c#L721) requests core power before checking the witnesses. A missing witness limits the number of entries published to Windows; it does not undo earlier hardware effects. There is no verified ownership/handoff contract for this operation for the matching vendor bootloader and entry state. A readback of a register or an in-memory model is not such a contract. See the [platform evidence](../cpu-r6/platform-contract/README.md).

To qualify a new four-core candidate, obtain the matched handoff and validate each AP before claiming it to Windows. Success on the actual tablet needs a consistent MADT and four distinct scheduled and checked workloads; a zero exit status on one core is insufficient. The side-by-side passive diagnostic is deliberately single-core and cannot pass that test. It uses the frozen PE payload for GPU node and speaker endpoint diagnosis, not a GPU runtime or audio repair. Neither an AP detector nor a PE packaging test is a hardware result.
