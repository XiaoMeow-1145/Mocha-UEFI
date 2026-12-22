# Does the 15035 PCM candidate helper return a host part?

Later [physical menu-9 and field-ID comparison](<../audio-path-photo/README.md>): the COM part ID on the tablet is `0x00010000`. The zero in this fixture is not that field reading. With the nonzero ID, an initially empty local property requires a successful write; see the [paired controls](<../audio-path-photo/cache-receipt.json>).

**Yes for the candidate, not for the field-signed image or its exact unsigned control.** This is the return of the stock ARM32 AudioEndpointBuilder helper on the fixed connected render topology. It is not a device-state transition.

| Normal 64-byte Builder PCM query; both cache keys initially VT_EMPTY | Private MMDevAPI route | Builder helper HRESULT / output IPart | Property-store calls, in order |
| --- | --- | --- | --- |
| Field signed | 0x80070490 / NULL | 0x80070490 / NULL | None |
| Exact unsigned control | 0x80070490 / NULL | 0x80070490 / NULL | None |
| Candidate | S_OK / native six-part list | S_OK / Wave0 | Get local (empty); Get device (empty); Set device (VT_LPWSTR) |

On success the native list contains `Wave0, Wave.DAC, Wave1, Topology0, Topology1, Endpoint0` in that order. The helper requests index zero from that same list, gets local ID 0 and topology Wave from that part, and gets a **fixture** device ID from that topology. It transfers the resulting Wave0 IPart reference to the caller. On both failed normal routes it returns ERROR_NOT_FOUND, not a successful result with an empty list.

## What happens to the two PCM keys

- **Host local ID** (`{9a82a7db-3ebb-41b4-83ba-18b7311718fc},1`): GetValue at Builder +0x19d20 returns S_OK/VT_EMPTY with a zero union payload. At +0x19d28 the helper compares the payload with the returned local ID, **without testing vt**. Zero equals zero, so there is **no SetValue(VT_UI4, 0)** and the modeled key stays empty.
- **Host topology device ID** (`{233164c8-1b2c-4c7d-bc68-b671687a2567},1`): GetValue at +0x19dee returns S_OK/VT_EMPTY. This path **does** check vt, clears the variant, and calls SetValue(VT_LPWSTR) at +0x19f6a with the UTF-16 ID from GetDeviceId. The fixture is `fixture:audio/Wave`, not a recorded adapter ID. On a successful SetValue the in-memory store copies the string. The helper does not test that SetValue HRESULT or call Commit.

| Additional candidate fixture, same real 64-byte route | Attempted writes | Helper result | In-memory result |
| --- | --- | --- | --- |
| Empty; store refuses writes | Device LPWSTR: STG_E_ACCESSDENIED | S_OK / Wave0 | Both still VT_EMPTY |
| Existing local UI4=1; device empty; store refuses writes | Local UI4=0: STG_E_ACCESSDENIED | 0x80030005 / NULL | No device-key read or write |
| Existing UI4=0 and matching LPWSTR | None | S_OK / Wave0 | Both unchanged |
| Existing UI4=1 and a different LPWSTR | Local UI4=0, then current LPWSTR; both S_OK | S_OK / Wave0 | Both updated in memory |

These are ordinary store fixtures, not measurements of property permissions on the tablet. The local write at +0x19dc2 is checked; a negative HRESULT exits before the topology-key GetValue. The two existing-string cases execute the held CRT wcscmp. The full per-call types, values, HRESULTs, call sites, before/after contents, and helper returns are in the [receipt](<receipt.json>).

## What actually ran

1. [The Builder replay](<helper_replay.py>) executes ARM instructions from the first tag iteration at +0x1b800, through the BL at +0x1b81e, **all of** +0x19abc, and the real return to the outer caller at +0x1b822. Ordinary inputs are the private interface and property store from the modeled outer frame; the original instructions load tag 1, pass the IPart out-pointer and construct the 64-byte format on a zero-initialized stack. No other tag or later caller decision runs. In the seven complete-helper cases no post-route PC or HRESULT is synthesized.
2. [The COM bridge](<route_bridge.py>) passes the actual format bytes at +0x19be2 to [the held path replay](<../audio-path-decision/path_replay.py>) and matching field miniport callback. Builder and MMDevAPI have the same preferred base, so they use separate Unicorn instances; the bridge returns the actual HRESULT and a proxy for the **live** native list (or NULL), not a fabricated BOOL or parts array. For observation it calls stock GetCount and GetPart for all members and releases only those extra references. Builder's own GetPart(0) calls the native method again and its pointer must identify the same first part. Topology/part methods and releases are forwarded to the corresponding route-side identities; the Wave topology's GetDeviceId is an explicit fixture. The native list is released by Builder cleanup. The harness releases any transferred caller reference and checks both object and string ownership.
3. **Alternate successful route:** on all three images the ordinary 104-byte stereo/48 kHz format succeeds directly. These three rows run the stock setup up to +0x19be2, separately obtain that real full-format route and native list, and pass its outputs into the **post-call suffix** at +0x19be4. All three return S_OK/Wave0 and attempt only the topology-string write from an empty store. These are controls for the consumer of an accepted route; the Builder did **not** submit a 104-byte query.
4. [The verifier](<check.py>) checks exact helper returns, part identity and order, property keys/slots/arguments, success and failure write sequences, and reached instructions. It authenticates the [prior route receipt](<../audio-path-decision/receipt.json>) by SHA-256 and cross-checks the independently measured path outcomes; that receipt never supplies the new route result. See the [route fixture description](<../audio-path-decision/README.md>) and [static presence analysis](<../audio-presence/README.md>) for the underlying COM topology and surrounding service code.

## Reproduce

With the existing local offline media, field inputs, MinGW headers, pefile and Unicorn, from the project root:

```sh
/usr/bin/python3 -B triad-r7/audio-builder-host-cache/check.py --verify
```

Expected: `PASS: 7 complete helper returns and 3 independent 48-kHz suffix controls; cache calls and returned parts match.` Omit `--verify` to print a new measurement. [Receipt](<receipt.json>) SHA-256: `1fe18606a98d8200a2d1b2c4de76199662084246de567d4a1fd7e29c8fdea392`. The verifier reads hash-checked 15035 DLLs from WIM index 1 into memory and authenticates each field driver/map using the [existing field comparator](<../audio-field-decision/check.py>). No stock binary or pre-existing fixture is modified.

## Field limit

The [3 December physical observation](<../2026-12-03-passive-audio-presence.json>) reported raw DWORD 4, public state 4, both PCM properties VT_EMPTY, no active render endpoint. The route topology, physical peers, per-filter signal-path replies, PortCls dispatch, ID and store are modeled. A skipped zero-ID write and an unsuccessful string write can coexist with a successful helper return here; that does **not** establish that either event occurred on the tablet. The failed field-signed replay is consistent with the snapshot but cannot identify its cause. No live store, registry, driver installation, VM, device, boot or image change, state setter, stream open or playback is involved.
