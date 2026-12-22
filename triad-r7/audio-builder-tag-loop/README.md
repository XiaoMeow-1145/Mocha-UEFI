# Does another format rescue the field speaker route?

No, on the tested connected topology. Windows 15035 tries all three 64-byte discovery formats: PCM (`0x0001`), Dolby AC-3 over S/PDIF (`0x0092`), and WMA over S/PDIF (`0x0164`). The original signed Mocha driver returns no host for any of them. On the candidate, the PCM query yields Wave pin 0; the two later failures do not displace it. These are format tags, not evidence that this tablet has a physical S/PDIF output.

## Measured results

Each row starts one fresh miniport. The three calls share that Wave object, the outer Builder frame, and the modeled property store. “Host” means the playback part retained by Builder, not an active Windows endpoint.

| Image and fixture | PCM helper result | AC-3 / WMA helper results | After the third query |
| --- | --- | --- | --- |
| Field signed or its exact unsigned control; connected, empty cache (2 cases) | Not found | Both not found | No host; error cleanup |
| Candidate; connected, empty writable cache | Wave0 | Both not found | Wave0 passed to the next search |
| Any of the three images; no Wave1/Topology0 peer (3 cases) | Not found | Both not found | No host; no format call reached the miniport, even with a matching cache on the candidate |
| Candidate; connected, stale local ID in a read-only store | Required write denied | Both not found | No host; outer cleanup reports not found, not the earlier write error |
| Candidate; connected, empty read-only store | Wave0 | Both not found | Wave0 retained even though both cache values are empty |

The signed driver rejects the short PCM proposal with `STATUS_NO_MATCH`. The candidate returns `STATUS_NOT_SUPPORTED` for that query, which lets Windows check the linked pin range and find a match. Neither driver accepts the two other short proposals. A **complete** 48 kHz stereo format, used in the [separate playback control](<../audio-field-playback/README.md>), is not one of these three queries.

In 8 loops there were 24 tag attempts, 15 submissions to the registered miniport handler, and 2 retained hosts. New-stream calls, notifications, serial frames, and left/right samples stayed at zero in all 8. Passing discovery is not playback.

## What ran

- The [verifier](<check.py>) reads the audio-presence field image and both menu-9 images as regular files. From boot WIM index 1 it checks the four system DLLs byte-for-byte against desktop 15035 and the audio driver against the archived signed member. The emulator uses the DLL bytes extracted from the field image.
- The [outer caller replay](<loop.py>) runs all three native helper calls and keeps their references until the caller reaches error cleanup or passes its retained part to the next search. The [route bridge](<tag_routes.py>) forwards the actual format and reports separately when a query was rejected and when it was never issued. The topology, property store, and OS/driver I/O boundary are modeled. The normal PCM results are cross-checked against the [earlier single-call measurement](<../audio-builder-host-cache/README.md>).
- Six [separate caller controls](<downstream.py>) show that the next loopback and keyword-detector searches may return not found without halting construction. Their return values are supplied in these controls; they are not measurements of the connectors on Mocha. Neither the all-tags-failed exit nor a retained Wave0 sets `NOTPRESENT` or proves `ACTIVE`. The jack checks and eventual state update are separate; the replay did not run a state setter or the end-to-end service.

## Reproduce and compare with the board

From the `mocha-uefi` project root, with the existing read-only inputs and Python environment:

```sh
/usr/bin/python3 -B triad-r7/audio-builder-tag-loop/check.py --verify
```

The [complete measurement](<receipt.json>) has SHA-256 `da79df7080ff2c852de36a540be69632b62ff972bc5d2cb1680e844e3279e728`. No device, VM, policy change, signing operation, or image update is involved. The [3 December endpoint record](<../2026-12-03-passive-audio-presence.json>) showed `NOTPRESENT (4)` and zero active render endpoints. The [subsequent physical menu-9 observation](<../audio-path-photo/README.md>) reached the board input and reported short PCM FALSE, complete stereo TRUE. It also measured a different public part ID: `0x00010000`, not the zero used in this experiment. See the [paired cache controls](<../audio-path-photo/cache-receipt.json>) before interpreting an empty store. The candidate driver was not run on the device.
