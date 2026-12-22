# Render endpoint ownership snapshot (EPOWNER)

[EPOWNER.EXE](EPOWNER.EXE) is a separate, unsigned, native ARM32 console candidate for the product baseline on RAM WinPE 10.0.15035. It is absent from the field-run baseline. The separate [audio trace image](../audio-field/README.md) now includes it as a manually selected read-only tool; it has not run on the tablet. It does not select an endpoint, test playback or decide whether a speaker works. It writes only its report to the existing standard output handle.

## What it can establish

The [physical observation](../2026-12-02-passive-pe1-run2.json) records enabled KS interfaces on the guarded MochaAud board, one system-wide not-present render endpoint, and no active endpoint. It contains **no endpoint-to-adapter identity**. No result from this new candidate has been observed on the tablet.

1. Verify the RAM PE environment. Reuse the unmodified [speaker board guard](../../av-pe-r6/audio-details/board.c): a unique present ACPI target, matching hardware ID, MEDIA/MochaAud, active driver version 0.2.0.0, started without a problem. Also require the returned instance to equal **ACPI\MOCH0002\0** (whole ID, ASCII case-insensitive). A failed guard or another instance stops collection *before* MMDevice enumeration. Query existing audio services; never start them.
2. Enumerate `IMMDeviceEnumerator::EnumAudioEndpoints(eRender, DEVICE_STATEMASK_ALL)`. Read each item's state; an unreadable, zero, mixed or unrecognized state is unknown, not active. Attempt both identity paths for each retrieved item regardless of state. The row index and optional opaque MMDevice ID are for reporting, never matching.
3. **Topology path:** obtain `IDeviceTopology` on the endpoint, require exactly one connector, and pass its [GetDeviceIdConnectedTo](https://learn.microsoft.com/en-us/windows/win32/api/devicetopology/nf-devicetopology-iconnector-getdeviceidconnectedto) result unchanged to `IMMDeviceEnumerator::GetDevice`. Read the connected device's `Device_InstanceId` property as a nonempty string from a read-only store.
4. **PnP parent path:** try the endpoint's own typed instance-ID property. Only accept it as the endpoint devnode after an exact Configuration Manager round trip and an **AudioEndpoint** setup-class check. Read its direct [DEVPKEY_Device_Parent](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devpkey-device-parent). Since Windows 8, a nonpresent devnode can retain its last parent's instance ID, or report the tree root if the parent no longer exists. This is a recorded association, not a live route. A root/software/intermediate node does not qualify; we do not walk arbitrary ancestors. The endpoint property or last parent may simply be unavailable on 15035.
5. **Both paths:** use [CM_LOCATE_DEVNODE_PHANTOM](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_locate_devnodew) for a read-only lookup accepting present or installed nonpresent devices. Require the canonical CM instance ID to round-trip exactly (ASCII case-insensitive) **and** the typed class GUID of the candidate adapter to be MEDIA. Compare the full canonical ID to the exact guard output. No substring, friendly name, endpoint-ID parsing, container ID, KS count, category GUID, default setting or jack metadata is used as identity.
6. A verified matching adapter gives `owner=board`. A verified *different* MEDIA adapter gives `owner=foreign`. If the two verified paths disagree, even about two different foreign adapters, or if neither path identifies an adapter, the owner is **unknown**. If only one path verifies an adapter, keep its conclusion and report why the other path could not identify one. Finally recheck the board guard; discard a collected snapshot if it changes.

The [Windows reader](win_reader.c) prints per-row state, owner, basis and either verified instance IDs or the failing step with an HRESULT, CM code, property type, or `NA`. For example, **a fixture**, not device output:

```text
EP index=0 state=not-present owner=unknown basis=NO_VERIFIED_ADAPTER
  topology step=ACTIVATE_TOPOLOGY HR=0x88890004
  pnp_parent step=CM_PARENT CR=0x00000025
system_render total=1 active=0 disabled=0 not-present=1 unplugged=0 unknown-state=0
render_owner board=0 foreign=0 unknown=1
```

**Bounds and exit codes.** 20 means a fully attributed inventory snapshot (also valid for a genuinely empty collection); 21 means incomplete, including an unknown state/owner, an unavailable collection, a collection larger than 256, or incomplete output. 22 means refused by the environment/board guard; 23 means 20-second worker timeout, no usable snapshot. Unavailable counts are `NA`, never zero. Strings outside the 199-character printable-ASCII PnP ID limit cannot establish identity. Overlong/unsupported display-only opaque endpoint IDs are shown as unavailable without changing ownership. This is a point-in-time inventory, not an atomic Windows transaction. None of these exit codes is a playback, listening or driver-cause verdict.

## Reproduce

From this directory (no VM, guest service, device or audio hardware):

```sh
python3 -B test.py --sanitize
python3 -B build.py
```

- [Native fixtures](test_owner.c) drive the same [scan and matching code](owner.c) through the [reader contract](owner.h). The [runner](test.py) reads the archived field counts, not a recreated log. It tests the same field shape with missing evidence and models positive ownership under other explicitly supplied evidence. It also checks verified foreign, conflicting sources, wrong class, missing/collapsed parent, canonical ID mismatch, malformed lengths, collection failures and guard refusal. Test evidence is modeled; it is **not** a second field observation.
- 26 fixture groups pass at native and 16-bit Windows character widths, including AddressSanitizer/UndefinedBehaviorSanitizer. An auxiliary source check covers 18 COM methods and the property/read flags; COM vtable calls cannot be audited solely from PE imports. This does not simulate Windows COM or prove the availability of any property on real hardware.
- The [builder](build.py) verifies the existing guard inputs and stock 15035 WinRE WIM hash; it extracts only six DLLs to a temporary directory, cross-compiles with the project Clang/LLD and MinGW headers, and checks every named import against the actual ARMNT exports and an explicit per-provider allowlist. No signing, packing, WIM update or VM is involved. The only retained build outputs are the candidate and its [build receipt](build.json). Static import resolution does not establish that Windows ran it or that an audio service was functional.
