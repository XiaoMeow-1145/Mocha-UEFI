# ARM32 15035: why a render endpoint can report NOTPRESENT

**First discriminator:** on the already board-attributed render row, compare its public `IMMDevice::GetState` with its typed registry `DeviceState`. On this build, a successful GetState returning 4 does **not** tell you that 4 was ever written. Observe the two PCM host-cache properties on the same row as independent clues. Do not change any of these values.

The [previous physical snapshot](<../2026-12-03-passive-audio-trace.json>) had one board-owned render endpoint, public state NOTPRESENT, board instance `ACPI\MOCH0002\0` v0.2.0.0, and 12/12 matching KS declarations. The endpoint connector identified the board's adapter topology. That proves attribution, not a builder-discovered path to a usable **host pin**. There was no bound active endpoint and no playback. Neither the following static analysis nor the native test is a new tablet measurement.

## What the local GetState actually reads

The RVAs below are for the ARMNT 10.0.15035.0 DLLs only. In MMDevAPI, public method slot +0x18 on the local device tables at 0x1440/0x14a4 points to 0x19ea0 (Thumb address low bit omitted). It queries a backend interface; the ordinary local implementation at 0x1bcb0 is also inlined at 0x19efe. That getter starts with output 4. It asks the helper at 0x1bdc0 for a DWORD named `DeviceState` under:

`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\{endpoint-GUID}`

Only a successful read replaces 4. Key/value query failure or type mismatch takes the fallback and returns success from this local getter. The registry helper uses RegOpenKeyExW, RegQueryValueExW, and rejects the wrong type at 0x1bf38. It supplies a four-byte buffer; no explicit exact-length check after successful read was identified. The diagnostic deliberately rejects malformed sizes rather than interpreting them.

| Raw local DWORD, evaluated in order at 0x1a008 | Public state |
| --- | --- |
| Any bit in `0x60000000` set | 4 (NOTPRESENT) |
| Otherwise `0x10000000` set | 4 if the low nibble equals 4, else 2 (DISABLED) |
| Otherwise | Unchanged; 1/4/8 mean ACTIVE/NOTPRESENT/UNPLUGGED. Other values are not invented or normalized. |

These are numeric masks; their provenance is not established here. Also, on the distinct path where the internal interface query returns other than S_OK, 0x1a002 supplies 1/S_OK. A different backend method is dispatched if it is not the local getter. This is why the diagnostic compares its prediction with an actual GetState and records differences instead of assuming equivalence.

## What the builder actually asks

Microsoft's [Audio Endpoint Builder Algorithm](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/audio-endpoint-builder-algorithm) distinguishes discovering a bridge endpoint from finding a path to a host pin. The latter is a pin declaring SINK or BOTH communication and supporting a candidate audio type. The general description associates ACTIVE with a found path, UNPLUGGED with a detected disconnected jack, and NOTPRESENT with no such path and no jack detection. This does not make public state 4 a unique diagnosis on this binary.

- **UNPLUGGED:** the pinned AudioEndpointBuilder requests IKsJackDescription on IPart, calls GetJackDescription(0) at 0x1b26c, and reads the 32-bit IsConnected field at byte +0x18 (0x1b276). A successful description with IsConnected false reaches the state request for 8 at 0x1b376. Failure to get that description does not itself fabricate a disconnected jack. It separately tries IKsJackDescription2 and tests JackCapabilities bit 0 at 0x1b2d8; this is not the condition for the state-8 call. Do not treat an unsupported jack API as evidence of unplugging.
- **ACTIVE:** at 0x1b800 the builder loops over the exact uint16 WAVE tags 0x0001, 0x0092 and 0x0164. For each, 0x19abc constructs a 64-byte KSDATAFORMAT with audio major type, tag-derived subtype and WAVEFORMATEX specifier. The route method at 0x19be2 returns a parts list; index 0 is requested at 0x19c26, then IPart::GetLocalId, IPart::GetTopologyObject and IDeviceTopology::GetDeviceId are queried. All three candidate HRESULTs negative leads to 0x80070490 (ERROR_NOT_FOUND) at 0x1b888, exiting this routine **before** the ACTIVE call. This branch does not itself write literal 4. A successful candidate permits further work; it is not sufficient alone. Only after the intervening checks and with the disconnected flag clear does the same state-setting method receive 1 at 0x1c85a. No host stream was opened in this analysis.
- **PCM host clues:** for the tag 1 attempt the builder uses the PROPERTYKEYs below. They are cache fields, not device state, and a stored value is not a live path query.

| PCM PROPERTYKEY | Evidence and limitation |
| --- | --- |
| `{9a82a7db-3ebb-41b4-83ba-18b7311718fc},1` | Host IPart local ID, written as VT_UI4. Zero is valid. At 0x19d20 the read/compare uses the numeric payload **without testing vt** before deciding it is unchanged. S_OK/VT_EMPTY with a zero payload and a returned local ID of 0 can therefore skip the write. When it does write, it checks that HRESULT at 0x19dc2. |
| `{233164c8-1b2c-4c7d-bc68-b671687a2567},1` | Host topology device ID, written as VT_LPWSTR. The read path checks the type and compares the string. When it writes the string at 0x19f6a, it does **not** use that SetValue HRESULT before returning success on this path. |

A typed pair is consistent with prior successful PCM host discovery, especially on a fresh image without preseeded properties. It does not prove current connectivity, endpoint identity, a particular writer, activation or playback. Even the absence of *both* fields is not proof of route failure. A present topology string is reported only by type and length, never as an identity match.

## How to use the result

| Physical reading on the same guarded render row | What to check next |
| --- | --- |
| GetState 4, raw missing/unreadable/wrong type | Immediate candidate is the local getter's fallback. Preserve the specific open/query Win32 status. A missing value differs from access denied. Do not infer a stored 4 or overwrite a value. |
| GetState 4, raw DWORD 4 | A literal 4 exists at the time of the second read. With a typed pair, inspect processing **after** host discovery or revalidate the cached host. Without a pair, neither absence nor the KS declarations settle whether the builder could traverse to a host. |
| GetState 4, raw contains bits that map to 4 | The mapping can explain the public state without a literal 4. Preserve the full hex value; do not assign an unverified meaning to the high bits. |
| Raw/public disagree or a malformed size was returned | Keep HRESULT, Win32 status, type, length and the separate observations. The calls are not atomic; stock open mask 0x20119 differs from the diagnostic's narrower KEY_QUERY_VALUE. The device implementation and malformed value semantics can differ. Do not synthesize a state. |
| GetState 8 | The independent, targeted jack check is IKsJackDescription::GetJackDescription(0) on the adapter connector part associated with this endpoint; report exact HRESULT and IsConnected only when returned. This is separate from a driver descriptor claiming jack support. |

To revalidate a typed PCM pair in a **later**, read-only instrument: read the actual topology device ID again, require its adapter to pass board attribution, then ask that IDeviceTopology for GetPartById(localId). Compare the result with the expected host part/connector; GetPartById alone establishes existence, not signal reachability. This is not performed by the frozen reader. No media, drivers, services, registry or device changes are needed for these readings.

## Reproduce

[Static verifier](<verify.py>) uses the [existing index-1 WIM extractor](<../audio-provider-audit/verify.py>) and compares both extracted DLL hashes before checking fixed instructions/data. No Windows DLL is executed, modified or extracted to disk. From this directory:

```sh
/usr/bin/python3 -B verify.py
```

Verified: MMDevAPI SHA-256 `ee1d4210077c5c624668c3902fe2ab4e407c9e450ce88cc7f6a2e67097611257`; AudioEndpointBuilder SHA-256 `0bdcec6adf59e367db2fcd578c7db91e93972cde4493b86334c798c8a8e67f48`. The verifier passed on both; dependencies are pefile and Capstone (tested with 5.0.7).

[Reader](<presence.c>) and [header](<presence.h>): call `ap_report_presence(ep)` only after the existing guard has attributed this live **render** row to the board. It reads GetState, opens STGM_READ for the two PCM keys, releases the store, then attempts the exact typed raw lookup regardless of a store failure. It uses the local ARM32 ID shape only, no enumeration or fallback to other endpoints; GetId results are never used to establish owner. String length must be 1 through 511 UTF-16 code units. It does not display an arbitrary device ID, perform a topology-ID comparison, write any property, or activate a stream. The host test checks the same C source with mocks only:

```sh
cc -std=c11 -Wall -Wextra -Werror -O1 -fsanitize=address,undefined test_presence.c -o .test-presence-host
./.test-presence-host
```

[Native fixtures](<test_presence.c>) passed validation of truncated and malformed local IDs, 13 raw mappings, registry metadata and second-read failures/changes, independent COM read order, zero part ID, empty/wrong/overlength properties, and cleanup. The reader separately passed the repository's ARM32 clang-18 flags and target headers with `-Wall -Wextra -Werror -fsyntax-only`. These are host-side results; a fresh tablet reading remains necessary to distinguish the actual cases above.
