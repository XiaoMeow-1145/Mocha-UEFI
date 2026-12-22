# Read the board playback path and the two format answers

[ARM32 console reader](<AUPATH.EXE>) · [reproducible build receipt](<build.json>) · [original field state](<../2026-12-03-passive-audio-presence.json>)

The question is whether the running 15035 stack exposes a path **from this board's speaker to its playback pin**, and what that pin says to two different PCM queries. The 12 successful KS declaration checks and the absent PCM cache entries in the previous reports do not answer it. This reader uses public DeviceTopology and IKsFormatSupport calls. It does not request an audio client, open a playback pin, change a property or service, or play a test tone.

The [native reader](<reader.c>) requires ARM32 build 15035 RAM WinPE, the expected board devnode, running audio services, and exactly one system render endpoint. That endpoint must have board-verified topology and state NOTPRESENT or ACTIVE. It follows the peer of its single connector to a speaker output. For each part it resolves the opaque topology ID via the enumerator and verifies the exact MEDIA device instance again. A local part ID alone is not an identity. The [upstream walk](<walk.c>) follows a single incoming part or crosses an input bridge to its connected output peer, stops on ambiguity, a repeated part, a missing owner/edge, or the 12-part limit, and samples only an input audio Software_IO connector. This deliberately narrow walk is not a replacement for the Windows path-selection algorithm. Unknown, untraversable and disconnected are not interchangeable.

On the same IKsFormatSupport object it sends **both** requests and prints the HRESULT separately from the returned BOOL. The two byte strings match those passed to the actual field miniport in the [paired replay](<../audio-field-decision/README.md>). A failed HRESULT or an unexpected BOOL is printed as supported=NA, never as FALSE.

| Fresh report | Interpretation / next question |
| --- | --- |
| No format pair; named step and HRESULT, disconnected edge, ambiguous path, or limit | This invocation did not establish both answers. Locate the last verified part and the failing operation. An API error is not proof the hardware link is absent. |
| 64-byte FALSE, 104-byte TRUE, both S_OK | The measured host exposes a concrete 48 kHz stereo format but rejects the generic PCM capability. This is the signature seen with the original signed driver offline. It is not by itself the cause of NOTPRESENT. |
| Both TRUE, both S_OK | The queried host accepts both. With an inactive endpoint, look after host-format selection rather than changing its PCM ranges based on this result. |
| 104-byte FALSE with S_OK | The specific test format was not accepted at this host. Compare that pin/route and the active driver with the field-matched control before testing playback. |

Return 20 (FORMAT_PAIR_SAMPLED) means both BOOLs were read, **including FALSE**. Return 21 is incomplete, 22 refused, 23 timed out. If the endpoint state or board changes during the sample, the reader discards it. It writes only to stdout. A launcher may retain the resulting text in RAM. Even two TRUEs and a stable ACTIVE state are not an acoustic result; only board-bound playback and distinct left/right sound can meet that criterion.

## Reproduce without Windows or a device

From the Mocha root:

~~~sh
/usr/bin/python3 -B triad-r7/audio-host-path/build.py
~~~

Two clean builds produced the same 15,872-byte ARMNT/Thumb console image, SHA-256  c36bf0708e4b3434227f721e3d55dbce891471d9ff207e3718c4808eac639ffb. The control reproduces the original endpoint-owner EXE. The 47 named imports are checked against the six held 15035 providers. Both packets are located in the linked read-only section and compared with the driver receipt. The [29 host fixtures](<test_walk.c>) exercise the exact C traversal policy, not the Windows COM runtime. There has been no on-board run of this reader in these results.
