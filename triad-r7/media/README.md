# Mocha 15035 triad RAM PE

**Purpose:** an ARM32 Windows Recovery Environment for a separately qualified Mocha RAM-board wrapper. The delivered GPT is a file for assembly, not a flashable board image and not a hardware result. No VM, device, original TF card or guest has been run to qualify this GPT. Do not write it to a physical disk.

## Operate on the tablet

Leave headphones/headsets disconnected. When the menu appears, tap a **number**, then **Enter** on the original docked touch keyboard. Use its number row, not its older CPU/GPU macro buttons. No physical keyboard or command prompt is required. In a report, Enter shows the next seven lines; 0 then Enter leaves that report. Photograph the actual device screen before power-off: all logs and trust changes are in volatile X: only.

| Menu | What to photograph | What it does not prove |
| --- | --- | --- |
| 1 CPU cores | Native exit, active logical count, process/system masks, each CPU's before/after and checksum, final scheduled count. | A successful test of one Windows-active processor is not four cores online. MADT entries describe firmware, not scheduling. |
| 2 GPU PnP | Exact ACPI target, number of present exact nodes, status/started/problem, service, selected ID, allocated resources, final result and errors. | Exit 0 is a completed inventory, including no target. Even one started devnode with the expected allocation is not WDDM acceleration, successful rendering, or a frame readback. Exit 2 is incomplete/ambiguous; 3 is output failure. |
| 3 Speakers | Native SPK_RESULT and return code. If the exact board/endpoint is eligible, tap Play and answer only for sound actually heard from the tablet. The keyboard is hidden for the standalone speaker window. | No binding, endpoint, playback error, timeout, no witness, or only one audible signal does not qualify speakers. Presence of a devnode or running service is not audible output. |
| 4 Details | 1 CPU inventory (including MADT and optional DXGI); 2 fresh read-only speaker snapshot; 3 session/exit log; 4 native setup log; 0 back. | Missing DXGI can make combined inventory return 2; CPU cores is separate. SPKDIAG 20 is snapshot only, 21 partial, 22 refused, 23 timeout; none is a listening result. |

On speaker exit 13 the menu reports the first non-MATCH EPCHK index, step and HRESULT **from that playback attempt** (or reports that it was unavailable). It then takes a new read-only KS/MMDevice snapshot. HR=NA is a predicate failure, not a fabricated HRESULT. Match the original and new observations by their labels, not their order on the screen. A physical speaker result is possible only through the unmodified SPKCHECK route and the witness prompt.

Reports are created fresh per action in \MochaTriad\Logs on X:. The session retains native status and first refusals. If a pin, report, launch or wait fails, the program makes no new native-result claim. A driver load return is not a device binding. The restart discards the evidence. The stock PE lacks ks.inf, dxgi.dll, d3d11.dll and d3dcompiler_47.dll. There is no desktop transplant, generic/software renderer, forced draw, GPU binding or fabricated result.

## Origin and boundaries

- Start with frozen stock 15035 ARM32 recovery, single boot index 1. Add just the triad payload, replace the fixed shell action and protect the SYSTEM hive. Remove the stock recovery wizard tree to fit the reference ESP and avoid alternate recovery actions. All other stock member contents, access descriptors and file attributes are compared with stock, including inbox components already present. The explicit unattend disables network initialization. The payload contains no custom Wi-Fi driver, per-Wi-Fi signing leaf, helper, Wi-Fi service action, scan or join.
- The only driver loads are frozen MochaTouchVhf 0.2.1.0 and MochaAud 0.2.0.0. Both named INF and SYS are checked against the signed catalog; both SYS embedded signatures and the CAT signatures are verified against the exact release leaves without a clock override. Only those two public leaves can enter LocalMachine ROOT/TrustedPublisher, in RAM after guards. The audio leaf is the unchanged shared R6 signing identity required by the audio package. There is no third host/radio leaf or new original trust.
- Before changing state, the launcher requires X:\Windows on a RAM disk, the exact WindowsPE installation/version, SanPolicy=3 (offline all) and NoAutoMount=1. Startup is an X:-only fixed menu, not an unrestricted shell. The service actions are AudioEndpointBuilder and Audiosrv only. TEMP/TMP and reports remain on X:. The private R6 test-signing BCD is reused byte-for-byte; no test-signing, integrity or firmware policy is changed here.
- Input hashes, export/forwarder/Thumb resolutions, all release pins and signed catalog records are in [media.json](../../build/windows-triad-r7/media/pe1/media.json). [readback.json](../../build/windows-triad-r7/media/pe1/readback.json) is a separate host-only proof from inside the final GPT, not a run report. Matching R6 boot-critical files are listed there. A whole-image rebuild may have different WIM/FAT metadata timestamps; the loader rebuild is byte-for-byte checked.

## Build and verify

From the mocha-uefi directory with its existing pinned Windows image/tool caches, system Python 3, pefile/cryptography/hivex, osslsigncode, wimlib, mtools and local LLVM 18. No downloads or installs are needed in the existing workspace. Keep at least 1 GiB free on scratch and 600 MiB on the output filesystem. Normal publication requires both approved optional diagnostics; they cannot be silently dropped. The explicit diagnostic-only omission flags are for separate intermediate builds, not this release.

```sh
/usr/bin/python3 -B triad-r7/media/build.py --preflight
/usr/bin/python3 -B triad-r7/media/build.py --scratch /tmp --out build/windows-triad-r7/media/new-name
/usr/bin/python3 -B triad-r7/media/verify.py build/windows-triad-r7/media/pe1 --scratch /tmp
```

Only a fresh direct child of the dedicated output directory can be published. Host tools operate on regular files; no mounts or device paths are required. Publication follows readback of both GPT tables/outer sectors, full FAT roster and boot chain, embedded WIM consistency, exact additions/removals, retained WinRE streams/ACLs/attributes/hardlinks, the complete registry value map, signature identities, and a deterministic rebuild of the loader against the final WIM's own providers. Board-specific wrapper geometry, ACPI tables and final assembled-image verification are separate responsibilities.
