# MochaAud: speaker jack and render format contracts

The signed 0.2.0.0 driver advertises GET for both jack properties on the internal bridge pin, then rejects GET on that pin. The current [JackProperty](../../audio-windows/filters.cpp#L84) checks the pin before answering BASICSUPPORT. The [private linked driver](../../build/windows-triad-r7/audio-pin-fix-1/unsigned/MochaAud.sys) now rejects both requests on the bridge; its speaker replies are unchanged. This does **not** establish the cause of the physical `rc=13` or show that audio plays.

| Request, both jack IDs | Signed bridge (pin 0) | Fixed bridge (pin 0) | Speaker (pin 1), both drivers |
| --- | --- | --- | --- |
| BASICSUPPORT, 4 bytes | Success, flags `0x201` (BASICSUPPORT + GET) | `STATUS_INVALID_DEVICE_REQUEST`; no write | Success, flags `0x201` |
| GET, adequate space | `STATUS_INVALID_DEVICE_REQUEST`; no write | Unchanged | Success. ID 1: 36 bytes; ID 2: 16 bytes |

ID 1 on the speaker describes one connected integrated internal stereo speaker; ID 2 reports one jack with zero device-state and capability flags. The WDK describes [JACK_DESCRIPTION](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/ksproperty-jack-description) and [JACK_DESCRIPTION2](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/ksproperty-jack-description2) as pin-wise properties. The SysVAD [speaker table](https://github.com/microsoft/Windows-driver-samples/blob/main/audio/sysvad/EndpointsCommon/speakertoptable.h) and [handlers](https://github.com/microsoft/Windows-driver-samples/blob/main/audio/sysvad/EndpointsCommon/mintopo.cpp#L415-L431) likewise check that the pin has a jack before reporting support.

## Reproduce offline

From the `mocha-uefi` root, with Python 3, `pefile` and `unicorn`:

```sh
python3 -B triad-r7/audio-contract/replay.py                      # exit 0: reproduce signed behavior
python3 -B triad-r7/audio-contract/replay.py --require-consistent # exit 1: two false advertisements
python3 -B triad-r7/audio-contract/compare.py                     # exit 0: signed SYS and live source only
python3 -B triad-r7/audio-contract/compare.py --driver build/windows-triad-r7/audio-format-fix-1/unsigned/MochaAud.sys
python3 -B triad-r7/audio-contract/formats.py build/windows-triad-r7/audio-format-fix-1
python3 -B triad-r7/audio-contract/probe.py build/windows-triad-r7/audio-format-fix-1
python3 -B triad-r7/audio-contract/route_linked.py build/windows-triad-r7/audio-format-fix-1
```

The four commands targeting `audio-format-fix-1` are expected to exit 0. The linked jack [comparison](compare.py) reads the exact [MSVC link map](../../build/windows-triad-r7/audio-format-fix-1/MochaAud.map) and [build manifest](../../build/windows-triad-r7/audio-format-fix-1/build.json) above the unsigned directory; use `--map PATH --build-json PATH` if copied elsewhere. It checks both artifact hashes, the target, the hashes of the current filter source and endpoint header, and that the candidate is an unsigned native ARMNT PE32. It takes the candidate's topology address from the map, **not** the signed driver's RVA. It validates the PE pin descriptors (direction, communication, category, analog range), the bridge-to-speaker route, automation table, jack property GUID, IDs and flags. It follows each item's Thumb pointer in that image, cross-checking against the map's `JackProperty`.

The [frozen replay](replay.py) always reads the full signed SYS from the [release archive](../../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip), pinned to SHA-256 `69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d`. The previous jack-only private SYS was `c5cd097671bd02cbb6535330499ed254c58b31bda0c466559648bc4d1b5ee1d6`. In both images the topology descriptor was at RVA `0x8030` and its handlers at `0x2210`. Candidate hashes/addresses are **observations**, not constants in the comparison. The additional source control compiles the actual current `BasicSupport` and `JackProperty` bodies and pin declaration into raw Thumb with a [small ABI shim](callback-abi.h), Clang and LLD. `CLANG` and `LD_LLD` override the tools; local LLVM 18 paths are fallbacks. The [historical patch](pin-aware.patch) is no longer applied by the test.

**Coverage:** 120 shapes per implementation: two property IDs; six instances (full bridge/speaker, absent, three-byte PinId, out-of-range PinId, and a speaker PinId exactly four bytes long); six BASICSUPPORT capacities (0, 3, 4, 39, 40, 44) and four GET capacities (0, needed-1, needed, needed+4). The oracle checks NTSTATUS, returned ValueSize, exact output bytes including untouched space, and guards around the output. On success BASICSUPPORT returns the 4-byte flags or the full 40-byte description; supported size queries return `STATUS_BUFFER_OVERFLOW` with the required size, and short buffers return `STATUS_BUFFER_TOO_SMALL`. Exactly 48 results differ from the signed SYS: BASICSUPPORT on the bridge or invalid instances now rejects without changing ValueSize or data. Every speaker result and every GET agrees with the signed control.

Requests execute directly on Unicorn's ARM CPU. The check neither loads the driver into Windows nor exercises PortCls routing, endpoint activation or hardware. It writes only temporary compiler inputs/outputs under this test directory, not release, trust or media artifacts.

## Render format candidate

The [new unsigned driver](../../build/windows-triad-r7/audio-format-fix-1/unsigned/MochaAud.sys), SHA-256 `0f787c34766696451c4ad033de3990024ff99f62b137dd4b73b5775ded240464`, includes both changes. [ProposeFormat](../../audio-windows/filters.cpp#L111) exposes GET and SET only on the host render pin. GET returns the same 104-byte 48 kHz, stereo, 16-bit PCM format as intersection; SET accepts that format. Neither verb starts a stream. [Callback tests](formats.py) exercised 102 requests on the signed release and 142 on the candidate. [Filter tests](probe.py) passed 15 groups using the same linked filter object as the candidate. The [15035 import check](../../build/windows-triad-r7/audio-format-fix-1/target-15035.json) resolved all 45 driver imports. These are offline results, not installation, endpoint activation, DMA, or speaker output.

## OEM shared-mode default (private, unsigned)

The signed installation file does not specify the speaker's default shared-mode format. The [private candidate generator](oem_format.py) adds [PKEY_AudioEngine_OEMFormat](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/pkey-audioengine-oemformat) to the speaker-associated topology interface. Windows expects a serialized VT_BLOB: 8 bytes of type and length, then 40 bytes of WAVEFORMATEXTENSIBLE, not the 104-byte KS packet. The generator keeps the original installation file and the [field diagnostic image](../audio-field/README.md) unchanged. The output contains no catalog; it is not an installable signed update.

The [offline receipt](../../build/windows-triad-r7/audio-oem-format-1/verification.json) records an exact match between the payload read back from the private INF and the fixed driver's GET reply. The signed and fixed ARM handlers both accept that payload on the host pin and reject valid 44.1 kHz stereo, mono, and the internal pin. Three malformed serialized envelopes fail in the host decoder. Run `/usr/bin/python3 -B triad-r7/audio-contract/oem_format.py --verify` from the project root to reconstruct the declaration and repeat the eight ARM SET requests. An OEM default selects a shared-mode format; its absence in the signed INF does not explain the observed NOTPRESENT state or establish which hardware owns it.

## Cross-check against the route reader

The [integration test](route_linked.py) calls the linked ARM `WaveIntersection` in the signed SYS and the unsigned candidate. Both returned the same 104-byte 48 kHz stereo 16-bit PCM format. The host build of the [reader classifier](../ks-route/route.c) matched it and eight fields or edge-list properties serialized from each driver’s filter descriptors. A wrong rate was classified as different, and a truncated reply as unknown. The three physical-connection queries require PortCls at runtime; the test supplies no replies for them, so the aggregate is **incomplete (21)**. See the [cross-check receipt](../../build/windows-triad-r7/audio-format-fix-1/ks-route-crosscheck.json). Neither a working Windows route nor playback is inferred.

## What the linked adapter actually registers

The [registration replay](registration.py) calls the signed and private ARM `AddDevice` and then the `StartDevice` callback that each image supplies. The actual miniport objects answer their WDK interface queries and return their linked filter descriptors. On a successful run, the driver registers `Topology` and `Wave` on the same FDO, then asks PortCls to connect Wave pin 1 to Topology pin 0. Of the 16 scenarios per image, 15 inject a failure (including absent resources, allocation and port failures). On a rejected connection the driver requests removal of Wave and then Topology; with successful rollback callbacks the test finds no outstanding board, pool or port ownership.

Run `/usr/bin/python3 -B triad-r7/audio-contract/registration.py build/windows-triad-r7/audio-format-fix-1` for the retained candidate, or use the [full temporary build](../../audio-speaker/tests/runtime_progress.py#L211) for the current sources. PortCls, board and kernel callbacks are fixtures. This verifies what the driver passes, not what the real OS registered, which endpoint it created or whether a speaker played. The three live KS peer queries above remain unknown.

## Pin admission before buffer allocation

The [pin admission replay](<pin_admission.py#L28>) calls both miniports' linked methods in the signed release and private build. The host pin's global, filter and minimum instance counts are (1, 1, 0); the other three pins declare (0, 0, 0). Both a generic wildcard and a broader PCM range negotiate 48 kHz stereo 16-bit PCM. The host opens that returned format; capture, bridge and incompatible format requests do not create a stream. An injected stream-object allocation failure leaves the slot free for a retry.

Two separately constructed Wave miniport objects sharing one adapter cannot open two streams. Releasing the original stream interface while its notification interface is retained still keeps the slot busy; releasing the last interface permits a new stream, including legacy PCM. These calls use a modeled PortCls and kernel. They test the miniport's limit, not the actual PortCls instance count, Windows endpoint creation or audibility. The [full temporary build](<../../audio-speaker/tests/runtime_progress.py#L229>) includes this replay.

## WaveRT buffers after a stream opens

The [buffer replay](<wavert_buffers.py#L125>) opens a PCM stream on the signed and private ARM drivers and calls the linked WaveRT allocation and free methods. A 1,920-byte request (10 ms at 48 kHz stereo, 16-bit) remains 1,920 bytes; a 1,936-byte request with three notifications returns three 640-byte periods. Six valid cases check the size, notification stride, and MDL returned to the caller. Six malformed requests stop before the HAL. Six allocation failures, including an out-of-range DMA address and a failed MDL allocation, leave the same stream able to retry. Freeing an unrelated or already returned MDL does not release the live buffer; destroying a stream with a live allocation releases the MDL before the HAL common buffer.

Run `/usr/bin/python3 -B triad-r7/audio-contract/wavert_buffers.py build/windows-triad-r7/audio-format-fix-1` for the retained candidate, or the [full temporary build](<../../audio-speaker/tests/runtime_progress.py#L211>) for current sources. The kernel and HAL callbacks are modeled. The test does not set RUN or open a Windows endpoint. The [physical refusal](<../2026-12-02-passive-pe1-run2.json#L40>) occurred before playback; these results do not explain why no endpoint was ACTIVE.

## December 9 PortCls buffer requests

The [PortCls replay](<portcls_buffers.py>) extracts both `portcls.sys` and the signed 0.2.0.0 audio driver from the [December 9 field image](<../2026-12-09-audio-live-1-field.json>). It verifies the packed RAM image, embedded WIM, ARM 15035 index and both member hashes before executing the original RtAudio GET handler (RVA `0x20da0`). Its real virtual call continues into the signed miniport allocator; the existing-stream KS context, kernel/HAL allocation, user mapping and log recorder are modeled.

| Request, stereo 48 kHz PCM16 | Requested bytes | Bytes passed to miniport | Returned ring | Miniport period |
| --- | ---: | ---: | ---: | ---: |
| BUFFER_WITH_NOTIFICATION, 2 notifications | 1,920 | 1,920 | 1,920 | 960 |
| BUFFER_WITH_NOTIFICATION, 2 notifications | 3,840 | 3,840 | 3,840 | 1,920 |
| BUFFER, no notification count | 1,920 or 3,840 | 4,096 | 4,096 | 4,096 |

The property table requires 32/40-byte inputs for IDs 1/5 and a 12-byte output. The notification handler accepts only counts 1 and 2 and requires a whole audio frame. It rejects counts 0/3, zero bytes and a 1,919-byte request before calling the miniport. A 380-byte request reaches the miniport but is too small for two periods and returns `STATUS_INVALID_BUFFER_SIZE`. A 1,936-byte aligned request reaches it unchanged and is rounded down by the miniport to a 1,920-byte ring. The 12-case replay checks the actual arguments, return values, mappings and allocator cleanup.

Run from the Mocha project root:

~~~sh
/usr/bin/python3 -B -W error triad-r7/audio-contract/portcls_buffers.py
~~~

These are legal KS requests and their observed offline handling. The field record contains no audio-engine buffer request, so it does not establish which interface or size Windows selected, whether a stream reached RUN, or why the endpoint remained NOTPRESENT. In particular, this result alone cannot attribute the physical failure to a short ring.

## Binding checks and limits

- **Declarations:** published [pin IDs](../../audio-windows/endpoint.h#L9), [filter routes](../../audio-windows/filters.cpp#L131) and [port registration](../../audio-windows/adapter.cpp#L168) describe Wave1 OUT -> Topology0 IN on the same FDO; the remaining unconnected pin is Topology1 OUT/NONE with category `KSNODETYPE_SPEAKER`. Its path reaches the PCM host IN/SINK through the DAC. This matches the [PortCls direction](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/portcls/nf-portcls-pcregisterphysicalconnection) and the [Endpoint Builder algorithm](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/audio-endpoint-builder-algorithm). A correct static route does not demonstrate successful runtime registration or an ACTIVE endpoint.
- **Interface and property GUIDs:** the release INF decodes to the [published INF](../../audio-windows/MochaAud.inf#L41). `Wave`/`Topology` names agree with registration, and the Audio, Render, Realtime, Topology and KSProxy GUIDs agree with the [WDK interfaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/installing-device-interfaces-for-an-audio-adapter). The topology `EP\0` association is `{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},2`, the speaker category string `{dff21ce1-f70f-11d0-b917-00a0c9223196}`. This is a [category association](https://learn.microsoft.com/en-us/windows/win32/coreaudio/pkey-audioendpoint-association), not a pin number; using `EP\0` is not a pin-1 mismatch. PID 7 is the [event-driven DWORD](https://learn.microsoft.com/en-us/windows/win32/coreaudio/pkey-audioendpoint-supports-eventdriven-mode); the literal does not prove notifications work. These GUIDs/PIDs also match the [SDK endpoint header](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/mmdeviceapi.h) and [SysVAD interface INF](https://github.com/microsoft/Windows-driver-samples/blob/main/audio/sysvad/TabletAudioSample/ComponentizedAudioSample.inx).
- **Helper:** [speaker_on](../../av-pe-r6/audio-details/endpoint.c#L20) reads the endpoint FormFactor (same property set, PID 0), requires [VT_UI4 Speakers](https://learn.microsoft.com/en-us/windows/win32/coreaudio/pkey-audioendpoint-formfactor), then passes the connected device ID to [GetDevice](https://learn.microsoft.com/en-us/windows/win32/api/devicetopology/nf-devicetopology-iconnector-getdeviceidconnectedto). It reads `{78c34fc8-104a-4aca-9ea4-524d52996e57},256` ([instance ID key](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/functiondiscoverykeys_devpkey.h)) as a string from the **connected adapter** store, not the [endpoint ID](https://learn.microsoft.com/en-us/windows/win32/coreaudio/device-properties), and compares it case-insensitively to the verified board devnode. No swapped property key or plainly wrong COM target was identified. Public docs do not establish what value that adapter store actually returned on this PE. For an absent property, [GetValue](https://learn.microsoft.com/en-us/windows/win32/api/propsys/nf-propsys-ipropertystore-getvalue) returns `S_OK` with `VT_EMPTY`: the helper would log `FORM_TYPE` or `INSTANCE_TYPE`, not a failed READ. The peer-connector -> IPart -> IKsJackDescription path follows [Microsoft's example](https://learn.microsoft.com/en-us/windows/win32/api/devicetopology/nn-devicetopology-iksjackdescription).

**Physical discriminator:** the [second passive PE1 RAM run](../2026-12-02-passive-pe1-run2.json) used signed 0.2.0.0. Both audio services were already running. The checker stopped at `EPCHK index=0 step=NO_ACTIVE`, exit 13. A separate snapshot found 1 system-wide NOTPRESENT render endpoint, 0 ACTIVE, and the expected board KS interfaces present. It did not identify the owner of that one endpoint. No jack query or playback occurred. The remaining question is where the board route stops: Wave host format, the Wave-to-Topology connection, or Windows endpoint construction/state. Check route and device identity before drawing a conclusion or attributing the failure to either source change. The older Field02 exit 13 has no such discriminator and remains separate.
