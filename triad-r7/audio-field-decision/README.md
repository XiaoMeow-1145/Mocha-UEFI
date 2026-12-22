# Does the field miniport change the 15035 format decision?

Yes, for the 64-byte PCM capability query only in this experiment. With the **signed field SYS**, the 15035 `IKsFormatSupport` method returns S_OK/FALSE. With the [field-matched unsigned candidate](<../audio-field-proposal/README.md>), that same method returns S_OK/TRUE. The complete-format controls keep their previous answers.

| Input on render pin 0 | Signed field SYS and exact unsigned control | Unsigned candidate |
| --- | --- | --- |
| 64-byte AUDIO/PCM/WAVEFORMATEX capability header | SET returns STATUS_NO_MATCH; host returns S_OK/FALSE without reading ranges | SET returns STATUS_NOT_SUPPORTED; host reads the declared ranges (size then data), compares three GUIDs, returns S_OK/TRUE |
| Complete 104-byte 48 kHz, 16-bit stereo | SET succeeds; S_OK/TRUE | Same |
| Complete 104-byte 44.1 kHz, 16-bit stereo | SET returns STATUS_NO_MATCH; S_OK/FALSE | Same |

The [paired replay](<check.py>) executes the original ARM32 Windows host method and each linked driver callback in separate instruction contexts. When the host submits PROPOSEDATAFORMAT, the checker passes the exact emitted instance and value bytes to the callback actually registered by that SYS. The callback's computed NTSTATUS goes back to the host. The range response, when requested, contains the 88 bytes read from the **same image's** pin descriptor. No supported BOOL or proposal status is supplied as an expected input. The [nine-case receipt](<receipt.json>) retains the identities, property order, status translations and returned BOOLs. Recheck from the Mocha root:

~~~sh
/usr/bin/python3 -B triad-r7/audio-field-decision/check.py --verify
~~~

**Limit:** PortCls dispatch, the property transport and the range I/O are modeled. This is neither a Windows service run nor a trace collected on the tablet. Discovery of a *capability* does not make a header-only format playable. It does not assign the endpoint state, start a stream, or establish that sound reached either speaker. The [field photographs](<../2026-12-03-passive-audio-presence.json>) still show a board-owned endpoint with raw and public state 4 and no active render endpoint. The [separate route experiment](<../audio-path-decision/check.py>) tests what happens one step above the format decision on a specified topology.
