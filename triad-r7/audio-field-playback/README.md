# Can the field driver play what the 15035 host discovers?

On the same connected topology model, the original signed 0.2.0.0 driver was **not selected**, but its registered Wave pin **did play** when the test addressed it directly with full 48 kHz stereo PCM. The discovery candidate was selected normally. Given the same complete format and sample buffer, the candidate and the signed control sent identical digital samples to each modeled amplifier. This distinguishes selection from rendering; it does not identify the cause of the tablet's NOTPRESENT state.

## Eight fresh devices

| Driver and fixture | 64-byte Builder helper | Independent 104-byte query | Observed NewStream calls |
| --- | --- | --- | ---: |
| Signed field, empty cache | NOT_FOUND, no part | Not issued | 0 |
| Exact unsigned control, empty cache | NOT_FOUND, no part | Not issued | 0 |
| Candidate, empty cache | S_OK, Wave0 | 48 kHz: S_OK/TRUE | 1 |
| Candidate, empty cache | S_OK, Wave0 | 44.1 kHz: S_OK/FALSE | 0 |
| Candidate, no bridge peer, matching cache | NOT_FOUND, no part; no format callback | Not issued | 0 |
| Candidate, required local-ID write denied | STG_E_ACCESSDENIED, no part | Not issued | 0 |
| Candidate, unchecked topology-string write denied | S_OK, Wave0; both keys still empty | 48 kHz: S_OK/TRUE | 1 |
| Signed field, direct pin control | Helper not run | 48 kHz: S_OK/TRUE | 1 |

NOT_FOUND is 0x80070490. On the connected fixture, the signed and exact unsigned field drivers reject the short proposal with STATUS_NO_MATCH. The candidate returns STATUS_NOT_SUPPORTED for that discovery request. The stock MMDevAPI fallback reads the pin's 88-byte range and accepts the short query for **discovery only**. No case opened a stream with the short format. In all five no-stream cases, independent counters also recorded no DMA bytes, serial frames, amp samples or WaveRT notifications.

## What was measured

1. [The host bridge](<host_bridge.py>) runs the first PCM helper from the stock ARM32 15035 AudioEndpointBuilder and the MMDevAPI format and route methods. It dispatches each proposal to the registered property handler of a miniport started in that very test. The COM graph, property store and association from an opaque topology device ID to the registered Wave subdevice are fixtures. No actual Windows endpoint manager or audio service ran.
2. On return of the host part, [the test consumer](<check.py>) resolves its topology and local ID to that same Wave object, issues a separate full-format query, and calls the playback test only on S_OK/TRUE. This is an explicit test handoff, not a claim that the Windows helper opened a stream. Only the labeled signed direct control omits discovery.
3. [The WaveRT session](<playback.py>) observes the arguments at the driver's NewStream entry and matches the **object, pin and exact format bytes** to the query. It uses the returned 49,152-byte buffer for a known stereo pattern, then observes the actual driver's state transitions, IRQs, DPCs and notifications against [the digital peripheral model](<field_machine.py>). Checks cover ring wraps, channel ordering, the 50 ms pause and stopping. Clocking, nominal amplifier responses and DMA are modeled; DSP instructions, analog output and acoustic quality are not.

Each of the three positive cases produced 29,052 APBIF frames and 29,044 I2S stereo frames. The remaining eight frames were in the paused FIFO before STOP. Each enabled amplifier saw 26,401 samples at serial indices 2641 through 29041; the left (0x34, slot 1) and right (0x37, slot 2) sample sequences were individually verified against the buffer. Each run recorded 7 IRQs, 7 DPCs and 7 WaveRT notifications. The verifier compared the full APB bytes, serial pairs and indexed samples on each channel across the three runs, not just their counts or hashes. Per-channel digests and the full negative cases are in the [measurement](<receipt.json>).

## Recheck and field boundary

From the Mocha project root, using the existing offline media and [field-matched build pair](<../audio-field-proposal/README.md>):

~~~sh
/usr/bin/python3 -B triad-r7/audio-field-playback/check.py --verify
~~~

The integrated verifier passed in a fresh process against the saved measurement (SHA-256: 5653c7b7933bbf9950d687291c8d5c0fb337a07589946dc54ffaaa3a25ee0370). No Windows guest or tablet was booted, no candidate was signed or installed, and no RAM image was changed. The [last board observation](<../2026-12-03-passive-audio-presence.json>) remains NOTPRESENT (4). The [existing menu 9 instructions](<../PASSIVE-FIELD.md#下一次-ram-检查只选-9>) still apply: that image contains the original signed driver and reads the two format answers without playing. Neither those answers nor this replay can substitute for an active board-owned endpoint and a physical left/right listening test.
