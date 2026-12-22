# Build 15035: executing the host-pin format decision

**Changing only the proposal response changed the 64-byte PCM probe from S_OK/FALSE to S_OK/TRUE.** With NO_MATCH the ordinary ARM32 method returned FALSE before asking for ranges. With NOT_SUPPORTED it requested the ranges and accepted the actual linked Wave pin 0 range. All nine cases executed in Unicorn and returned normally. This establishes the user-mode decision under specified KS replies; it does not establish what happened on the physical board.

## Results

All calls used pin 0. P = PROPOSEDATAFORMAT SET (ID 14); S/D = DATARANGES GET (ID 3; size pass/data pass); X = DATAINTERSECTION GET (ID 4; size pass). Every X received an independent NO_MATCH fixture; a range miss alone does **not** prove that the method must return FALSE.

| Format / range fixture | Proposal: Win32 / HRESULT | Actual property order | Range helper HRESULT / BOOL | Method HRESULT / BOOL |
|---|---|---|---|---|
| 64 B PCM, linked | 1169 / 0x80070491 | P | not called | S_OK / FALSE |
| Same 64 B PCM, same linked range | 50 / 0x80070032 | P S D | S_OK / TRUE | S_OK / TRUE |
| 64 B, range GET unavailable | 50 / 0x80070032 | P S X | 0x80070032 / FALSE | S_OK / FALSE |
| 64 B, valid empty list | 50 / 0x80070032 | P S D X | S_OK / FALSE | S_OK / FALSE |
| 64 B, IEEE float range only | 50 / 0x80070032 | P S D X | S_OK / FALSE | S_OK / FALSE |
| 64 B, float range then linked PCM range | 50 / 0x80070032 | P S D | S_OK / TRUE | S_OK / TRUE |
| 104 B, complete 48 kHz stereo 16-bit PCM, proposal accepted | 0 / S_OK | P | not called | S_OK / TRUE |
| Same complete format, linked range | 50 / 0x80070032 | P S D | S_OK / TRUE | S_OK / TRUE |
| 104 B, 44.1 kHz stereo 16-bit PCM, linked 48 kHz range | 50 / 0x80070032 | P S D X | S_OK / FALSE | S_OK / FALSE |

The [machine-readable receipt](<receipt.json>) provides the exact range bytes and SHA-256s, every call's NTSTATUS, Win32 result, capacities, returned bytes, measured I/O HRESULT, and the matcher and method results. The two matching 64-byte cases differ only in the proposal response. On the candidate path there were three real 16-byte comparisons, then the header-only TRUE store at RVA 0x22af8. Both complete formats reaching the range helper took the separate numeric check at 0x22b34; the 64-byte header did not.

## Executed and modeled

- **Executed:** [The replay](<replay.py>) starts at the actual IKsFormatSupport vtable slot (RVA 0x1690 + 12, Thumb pointer 0x22861). The method runs from 0x22860 through return. Its proposal constructor (0x22c30), Win32 wrappers (0x1fdcc and 0x20978), status branches, DATARANGES retrieval (0x22958), range matcher (0x229f8), and subsequent intersection request on the negative controls all execute as ordinary held instructions. The imported memcmp resolves to the held CRT implementation (RVA 0xcd30), not Python. The import bindings are changed in emulator memory; no method instructions or compare results are replaced.
- **Probe and translation:** [The input helper](<inputs.py>) executes the held Endpoint Builder header stores (RVA 0x19b5a through 0x19b92, stopping at 0x19b96) with its first held wave tag (1) and a zero-initialized frame. This produces a 64-byte AUDIO / PCM / WAVEFORMATEX header, SHA-256 40d602e8bd86388867b9185653937563cee41009c668027bde1a8ca74db0ddee. This is a fragment, not an invocation of the whole builder. A separate call to the held RtlNtStatusToDosError with a synthetic thread block translated 0xc0000272 to 1169, 0xc00000bb to 50 and 0x80000005 to 234. The CPU-executed Win32 wrapper formed the proposal HRESULT from GetLastError; it was not injected at the branch.
- **Range:** The replay follows each pinned link map's WaveFilter symbol through its first pin descriptor and range-pointer array in the [control driver](<../../build/windows-triad-r7/audio-host-proposal-1/control/unsigned/MochaAud.sys>) and [candidate driver](<../../build/windows-triad-r7/audio-host-proposal-1/candidate/unsigned/MochaAud.sys>). The two 88-byte ranges are byte-identical, SHA-256 3da7b2b0fd4c9153547d33cf06f3668404db63f1b0df6c55e574297b4c605aba: AUDIO/PCM/WAVEFORMATEX, max 2 channels, 16..16 bits, 48000..48000 Hz. The successful size GET returns Win32 234 and the required bytes, which the real wrapper treats as S_OK for this zero-capacity query; the fill GET returns the bytes. Lists are 96 B (one range), 8 B (empty) or 184 B (two). The valid wrong-range control substitutes IEEE_FLOAT and 32..32 bits; it is not a wildcard. The unavailable RANGE property instead fails the size GET with NOT_SUPPORTED, returning no bytes.
- **Modeled only:** A minimal pin/KS object and handle; single-thread enter/leave; range-buffer allocation/free; synchronous DeviceIoControl replies and GetLastError. The second property pass returns the modeled list envelope with the specified range bytes. The 104-byte caller inputs are constructed WAVEFORMATEXTENSIBLE controls. No host or guest device call occurs. PortCls, miniport callback/stream admission, route discovery, subsequent Endpoint Builder work, endpoint persistence, and speaker output are not exercised by this replay.

## Reproduce offline

From the mocha-uefi root with the existing held [Enterprise source WIM](<../../.deps/windows-media/15035-arm32/sources/install.wim>), local wimlib 1.14.4 and matched build pair present:


```sh
/usr/bin/python3 -B triad-r7/audio-host-decision/replay.py
set -o pipefail
/usr/bin/python3 -B triad-r7/audio-host-decision/replay.py --json | cmp - triad-r7/audio-host-decision/receipt.json
```

Tested with Python 3.12.3, Unicorn 2.1.4 and pefile 2023.2.7. Only the four ordinary DLL members of Enterprise image 1 are read to memory. Their PE type, file versions and byte hashes are checked before execution, including MMDevAPI SHA-256 ee1d4210077c5c624668c3902fe2ab4e407c9e450ce88cc7f6a2e67097611257. No full guest, field media, signing, network, policy or device access is required. The board's reported literal DeviceState 4 and lack of sound remain observations; this test neither causes nor resolves them.
