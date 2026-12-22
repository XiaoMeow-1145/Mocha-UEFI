# From the native speaker reader to menu 9

What does the released reader actually report if the board's playback pin rejects a generic PCM capability query but accepts a complete 48 kHz stereo format? On the fixed, connected test topology, the original signed driver gives **FALSE then TRUE**, with S_OK for both. The reader reports **20** because it obtained both answers, not because both answers were TRUE. This is a forecast for a particular graph, not a measurement on the tablet.

## Measured execution

[Reader replay](<check.py>) runs the [unchanged ARMNT program](<../audio-host-path/AUPATH.EXE>) from its PE entry, runs the actual worker, captures its WriteFile bytes, and checks its process exit. The normal calls on the same Software_IO input supply 64 bytes of generic PCM capability data and 104 bytes specifying 48 kHz, 16-bit stereo. Those bytes go to the [15035 MMDevAPI method and registered miniport format callback](<../audio-field-decision/README.md>); their results go back to the running reader. No predicted BOOL is substituted for these paths.

| Input to the reader | Actual stdout and exit |
| --- | --- |
| Original signed field driver or its exact unsigned control; stable NOTPRESENT endpoint | Short FALSE; full TRUE; 20. Both are valid S_OK answers. |
| Field-matched discovery candidate; same endpoint | Short TRUE; full TRUE; 20. On the short header MMDevAPI consulted the pin's advertised ranges after the callback deferred the decision. A separate fixture with ACTIVE state gave the same answers. The candidate is not in the field image. |
| Ordinary failed HRESULT on either query | The failed call reports NA, the other still runs, and the reader returns 21. |
| No upstream bridge or more than one incoming part | No format calls; the reader names the stopping condition and returns 21. |
| Endpoint state or board identity changes during the read | The format lines are discarded; 21 for an endpoint change, 22 for a board change. Independent board recheck lines can still appear after the endpoint change. |
| Wrong build or worker wait timeout | Refused (22) or timeout (23); neither supplies format evidence. |

The [12-case native receipt](<receipt.json>) includes each stdout transcript, request hashes, queries and exit. [Win32 services and identity](<platform_fixture.py>), the [public COM topology](<topology_fixture.py>), and PortCls request transport are modeled. An HRESULT error or changed state in those controls is an input, not an observed device fault. The optional ACTIVE state does not establish an active endpoint on hardware.

## Does the menu keep that answer?

[Menu integration](<check_menu.py>) verifies the published image hash against its [release receipt](<../../build/windows-triad-r7/ram-passive-audio-host-path-1/verification.json>) and matches the menu source and reader identities. It forwards **live stdout and the native exit code**, not text reconstructed from the receipt, to the host-compiled [production menu capture](<../audio-host-path-field/menu.h>) through a [Win32 I/O fixture](<menu_capture.c>). It compares the full captured bytes before the viewer opens, including the menu's separate exit footer.

All 12 native reports were retained unchanged plus that footer. All 12 mismatched-exit controls and all 8 single-missing-format-row controls for code 20 were withheld. A second selection reopened a committed report without launching or writing again; it could not expose a withheld one. The [menu receipt](<menu-receipt.json>) contains both the native and visible-report hashes per case. This does not execute the Windows menu binary or the display hardware.

From the Mocha project root, without booting Windows or using a device:

~~~sh
/usr/bin/python3 -B triad-r7/audio-host-path-replay/check.py --verify
/usr/bin/python3 -B triad-r7/audio-host-path-replay/check_menu.py --verify
~~~

For the separate Windows path-selection helper and why an empty cache cannot distinguish success from failure, see the [Builder replay](<../audio-builder-host-cache/README.md>). The [last physical observation](<../2026-12-03-passive-audio-presence.json>) remains NOTPRESENT, with no active board render endpoint. See the [field guide](<../PASSIVE-FIELD.md#下一次-ram-检查只选-9>) for the next read. No driver installation, endpoint state change, playback or listening test was performed here.
