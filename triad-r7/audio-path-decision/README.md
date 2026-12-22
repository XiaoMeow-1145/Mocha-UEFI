# 15035 render path: field signed, exact control, candidate

On the fixed, connected render topology below, only the candidate turns the normal 64-byte Endpoint Builder PCM query into a selected route. This is a **private path-method return**, not an endpoint state or a playback test. It depends on the stated COM topology inputs.

## Reproduce

From the `mocha-uefi` project root with the existing offline inputs and Python environment:

```sh
/usr/bin/python3 -B triad-r7/audio-path-decision/check.py --verify
```

Expected: `PASS: 18 stock route returns; 4 six-part lists, 14 NOT_FOUND/NULL. No device, endpoint state or playback.` Omitting `--verify` prints a new JSON measurement to stdout. Verification recalculates the results, checks the expected branches and list elements, cross-checks format results against the earlier measurement, then compares the whole new report with [receipt.json](receipt.json). Receipt SHA-256: `98c15a82e171946934d70d80999ed4c1dacf1927171d8fd4287eb0d5b3b468ad`.

Dependencies are the existing Python/Unicorn/pefile environment and read-only media, field artifacts and headers. No install, signing operation, DLL/driver patch, guest boot, device, TF card, VM or image update. No native capture tool is required.

## Results

`list` = `S_OK` and a non-null stock `IPartsList`; `none` = `0x80070490` (`ERROR_NOT_FOUND`) and a null output pointer. Each column is a distinct, hash-checked miniport.

| Valid input / fixture | Field signed | Exact unsigned control | Candidate | Format callback |
|---|---|---|---|---|
| Builder PCM, connected (64 bytes) | none | none | list | Once per image |
| Stereo PCM 48 kHz, connected (104 bytes) | list | list | list | Once per image |
| Stereo PCM 44.1 kHz, connected (104 bytes) | none | none | none | Once per image |
| Builder PCM, no Topology0/Wave1 peer | none | none | none | Never |
| Builder PCM, Wave enumerates only the bridge | none | none | none | Never |
| Builder PCM, Wave0 is not Software_IO | none | none | none | Never |

For every positive return the held MMDevAPI implementation assembles the final list. Its original `GetCount` and `GetPart(0..5)` yield **Wave0, Wave.DAC, Wave1, Topology0, Topology1, Endpoint0**. The fixture labels name the parts; the result pointer, count and order are read from the stock output list. On a negative return there is no empty list object: the out pointer is null.

On the connected short query, the signed/control callback returns `STATUS_NO_MATCH` (`0xc0000272`), the proposal becomes `0x80070491`, and `IsFormatSupported` returns `S_OK/FALSE`. The candidate callback returns `STATUS_NOT_SUPPORTED` (`0xc00000bb`), proposal `0x80070032`. Only this row performs the range size/data GET (96-byte list with one linked 88-byte range); the stock matcher then yields `S_OK/TRUE`. All three accept full 48 kHz directly and reject full 44.1 kHz directly. The 104-byte inputs are controls, not formats supplied by the observed Builder call site.

## Execution and ABI

- [evidence.py](evidence.py) executes the held Builder header stores and observes the original instruction sequence ending at `AudioEndpointBuilder+0x19be2`: private slot `+0x0c`, `r0=this`, `r1=64-byte PCM header`, `r2=64`, `r3=0`, fifth argument on the stack = `IPartsList **`. The Builder and MMDevAPI contain the same private IID `00bf79d8-20f2-4b3d-a648-d633308ccfe9`. The Builder service/loop is **not** run end to end; the replay calls the matching private slot directly.
- The signed field member, its byte-exact archived unsigned build control, and the field-based candidate use [the earlier field callback implementation](../audio-field-decision/check.py). Its `CoupledReplay` executes the registered SET handler from the **matching image** during the host call, on the same pin-0 proposal bytes. No stored BOOL or proposal result is supplied. The earlier receipt is consulted only as a cross-check after each run.
- [path_replay.py](path_replay.py) executes the held `MMDevAPI+0x148d0` path-method entry, including its `+0x11b34` walker and `+0x12cda` recursive call. The real predicate constructor copies the format with the held CRT. Predicate `+0x106b0` asks the segment list for part zero. `+0x10564` queries that part for `IConnector`, calls `GetType`, requires `Software_IO` (3), then calls `IPart::Activate(CLSCTX_INPROC_SERVER, IID_IKsFormatSupport, ...)`.
- `IKsFormatSupport::IsFormatSupported` is ARM32 slot `+0x0c`, entry `+0x22860`; `r0=interface`, `r1=constructor copy`, `r2=FormatSize`, `r3=&predicate.BOOL`. The copied-format pointer is object `+4`; the four-byte BOOL is `+8`. The predicate HRESULT at `+0x121f0` is not the selection test. The caller invokes a separate getter (`+0x256b0`), then `+0x12204` branches on that BOOL. Zero goes to `IsConnected` at `+0x12208` and can traverse a peer. Nonzero goes to path collection at `+0x127f8`, not a write of `DEVICE_STATE_ACTIVE`.
- Public slots are checked against the existing MinGW headers: `IConnector::GetType/GetDataFlow/IsConnected/GetConnectedTo` at `+0x0c/10/1c/20`; `IPart::GetTopologyObject/Activate` at `+0x30/34` (this header spells slot 12 `GetTopologyObjects`); `IDeviceTopology::GetSignalPath` at `+0x24` with `IPartsList **` on the stack; `IPartsList::GetCount/GetPart` at `+0x0c/10`. Held vtable targets, header hashes and case details are in the receipt. [check.py](check.py) checks route HRESULT, nullability, part order, connection calls, status, BOOL and taken branches independently of receipt equality.

## Topology inputs and limits

The matching map and linked descriptors are followed separately for all images (64-byte pin stride). Wave0 is KS IN/SINK/AUDIO, Wave1 OUT/NONE/AUDIO, Topology0 IN/NONE/AUDIO, Topology1 OUT/NONE/SPEAKER. Linked edges go Wave0 -> DAC -> Wave1 and Topology0 -> Topology1. The stock conversion/classifier block `+0x1f5f6..+0x1f612` (end exclusive) and its `+0x22fd4` helper take the KS values and a **modeled peer-presence** field. Stock connector getters read the resulting direction at `+0x88` and type at `+0x8c`. Wave0 is COM In / Software_IO; Topology0 and Wave1 with a bridge peer are Software_Fixed.

The endpoint facade, connector enumeration, peer replies, part activation and the per-filter `GetSignalPath` replies are **modeled**, not captured. The primary fixture supplies Endpoint0 <-> Topology1 and Topology0 <-> Wave1. The walker requests `from=Topology1,to=Topology0` and `from=Wave1,to=Wave0`, `bRejectMixedPaths=FALSE`. Supplied segment lists are `[Topology0,Topology1]` and `[Wave0,Wave.DAC,Wave1]` in render signal-flow order. On success the walker requests the topology segment again while returning. These input lists are distinct from the native six-part output list. This experiment does not establish what a live device would enumerate or which ordering its topology provider would return.

The no-peer control removes only the cross-filter link. The no-host control exposes only Wave1 through the Wave connector collection. The non-software control supplies a normal unconnected IN/NONE pin instead of the IN/SINK host; the real classifier returns Physical_Internal (1). These are alternate COM/KS fixtures, not edits to the binaries. Heap, locks, COM identities, PortCls dispatch and range replies are modeled; none represent live I/O.

**Evidence boundary:** the fixed MMDevAPI method accepts or rejects a route and, on success, returns its ordered parts. This does not show real PnP/physical-connection publication, Endpoint Builder registration, `IMMDevice::GetState`, stream negotiation/start, samples, or audible output.
