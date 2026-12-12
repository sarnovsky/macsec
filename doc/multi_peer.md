# MACsec and MKA: one group, multiple remote stations

Apply the timed rekey files to the project root **after the multi-peer update**.
The public packet and control entry points are unchanged. Structures changed:
rebuild every module, any port using the headers and external diagnostic views
from the same definitions. Do not mix objects or reuse a stored binary context.

## Configuration

Set `MACSEC_MAX_PEERS` in `macsec_config.h` or define it for every translation
unit. The default is **1**. The allowed range is **1..16** remote stations
per context. For A, B and C, compile **each** device with at least
`-DMACSEC_MAX_PEERS=2`. Potential and live entries share the limit. No dynamic
allocation is used by the stack. The host test harness allocates test endpoints.

Use unique SCIs (station MAC + two-byte port, normally 1), one shared CKN/CAK
and enable replay protection. MKA requires delivery of EAPOL to all members
(destination `01:80:c2:00:00:03`, EtherType `0x888e`). Check the switch:
ordinary unicast data connectivity alone is insufficient. Verify that every
participant sees all other stations in its Live Peer List. MACsec data uses
`0x88e5` and an explicit SCI. This is a shared trust group; the peer limit
is a local resource limit, not a way to exclude a holder of the CAK.

The normal dual-role builds elect the lowest priority, then the
lexicographically lowest SCI. For example, use priorities 90, 100 and 110.
Use distinct priorities for automatic failover tests. In group builds
client-only endpoints advertise priority 255 and are ineligible; there must
be an eligible server. A server-only endpoint must have the winning priority.
For failover, build the backup with both roles enabled. A single-peer build
retains the original role conflict checks.

## Behavior

- One TXSC and one active TX PN per station, regardless of destination.
  The current and retiring SAK are shared. GCM and the RX keys are not
  duplicated per sender. The four ANs have independent replay state per SCI.
  Even identical PNs from two different senders are independent.
- Authenticated MKPDUs populate the peer table. Each entry has its own MI,
  MN, timeout, priority, SAK Use flags and LPN. Inspect `ctx.mka.peers[i]`
  (formerly `ctx.mka.peer`); slots can have holes. Count live entries with
  `macsec_mka_peer_count(&ctx.mka, MACSEC_TRUE)`. With `MACSEC_FALSE` the count
  includes potential peers. Check `local_key_server` or, for a remote winner,
  `key_server_index < MACSEC_MAX_PEERS`. The latter indexes the peer table.
- Group membership changes trigger a fresh SAK at the elected server.
  Only that server's Distributed SAK is accepted. The server repeats
  distribution until all live members report RX readiness for that KI and AN.
  Clients wait for the elected server's TX indication before switching TX.
  A pending RX generation can receive authenticated data before that indication.
  The old key normally retires after all live TX and RX confirmations. A newer
  membership change can supersede an unfinished generation. Same-AN
  replacement requires removing the previous key in that slot first.
- The server checks TX and per-SCI RX lifetime and the maximum authenticated
  LPN for the matching KI/AN, including the applicable Old slot. The production
  threshold remains `0xC0000000u`. The tests use a reduced threshold in
  selected host builds. The elected Key Server also checks SAK age; see below.
- Peer timeout disables that RXSC. A returning station with the same SCI and
  new MI reuses its slot. A retained key keeps its replay history. The
  one-peer build can resume an unchanged session after a timeout with fresh
  SAK Use confirmation. Losing one peer does not close the entire group when
  eligible remaining members can continue. Losing every live peer closes TX.

| Return code | Meaning |
| --- | --- |
| `MACSEC_ERR_PEER_TABLE_FULL` (-11) | No free entry for a new station. No eviction. |
| `MACSEC_ERR_UNKNOWN_SCI` (-12) | No authorized RXSC for the received SCI and installed AN. |
| `MACSEC_ERR_PEER_CONFLICT` (-13) | Conflicting peer binding or duplicate/local static SCI. |

Drop rejected input frames. Do not reset the context on these return codes.
Authentication failures and duplicate frames retain their existing error codes.

## Timed rekey

`MACSEC_REKEY_TIMEOUT` is the maximum TX key age **in seconds before a
rekey request**. The default `(10u * 60u)` is ten minutes. Set it to `0`
to disable the time trigger and retain PN and membership driven rekey.
Positive values range from 1 to 2147483 seconds so the interval in ms fits
below half the range of the 32-bit clock. Use integer constants and rebuild
all modules with the same options. The client-only build and a timeout of
zero omit the timestamp and time checks.

Keep calling `macsec_tick(ctx, now_ms)` even when there is no user traffic.
Use the same monotonic millisecond clock for ticks and control TX completion.
An unsigned difference handles clock wrap. The first limit reached (PN or
elapsed time) requests one new group key. Only the elected server does this.
A timer starts on local TX activation, including after a PN-triggered change.
RX-only installation, retries, traffic, peer confirmation and resumption
of the same retained key do not restart the timer. A pending control TX,
no live peers or an unfinished overlap defers the request until a later
eligible tick. Expiration starts negotiation; it is not a hard data cutoff.
Static SAK mode does not rotate keys.

For a short test, build the Key Server with `MACSEC_REKEY_TIMEOUT=30`
and leave the PN threshold at its default. For example, in
`examples/linux_tap` run `make linux_tap -j BUILD_DIR=build-timed MACSEC_REKEY_TIMEOUT=30`.
When testing against a Linux wpa_supplicant client, check that its
`Number of Keys Received` counter increases even without sending data.
The Key Server must be running this stack for the local policy to apply.

## Static SAK and TAP examples

Zero-initialize `macsec_config_t`. In MKA mode the static fields are unused.
In static mode set the allowed **remote** SCIs in network byte order before
calling `macsec_init`. For station A with peers B and C:

```c
/* cfg already has mode, local MAC, port, key and PN configuration. */
cfg.static_peer_count = 2u;
cfg.static_peer_sci[0] = (macsec_frame_sci_t){{2, 0, 0, 0, 0, 2, 0, 1}};
cfg.static_peer_sci[1] = (macsec_frame_sci_t){{2, 0, 0, 0, 0, 3, 0, 1}};
```

With a limit of 1, an empty static list binds to the first successfully
authenticated sender. With a larger limit an empty list is rejected.
Never reuse the same SAK, transmitting SCI and PN after a restart. Static
mode has no MKA rollover or automatic membership changes.

Build the TAP demo in its example directory, using a fresh build directory:

```sh
# examples/linux_tap
make linux_tap -j BUILD_DIR=build-group MACSEC_MAX_PEERS=2
sudo ./build-group/macsec_linux_tap eth0 tap0 linux_tap.conf
```

```bat
rem examples\windows_tap
mingw32-make windows_tap -j BUILD_DIR=build-group MACSEC_MAX_PEERS=2
.\build-group\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" windows_tap.conf
```

For a static lab test, replace the configuration filename with one argument:
`STATIC_SAK=<hex-key>,0200000000020001,0200000000030001`. Each SCI is exactly
16 hexadecimal characters. Use the actual peer SCIs, not the inner frame
source addresses. Keep the existing MKA configuration format for PSK mode.

## Validation

From the repository root on Linux, run:

```sh
python3 tests/role_matrix/run.py
```

This compiles the unit matrix, role-specific builds and a host LAN model with
real MKPDUs and protected Ethernet frames. See [the captured results](multi_peer_tests.txt).
Coverage includes CAK16 and CAK32, 2/3/4/17 stations, static SCI lists,
group broadcast, independent replay, non-server LPN, delayed confirmations,
timed rekey, clock wrap, restarts, slot reuse, overflow and server failover. The harness
uses test randomness and simulated time. It does not require network privileges.

Measured with GCC 14.2.0, x86-64 Linux, `-Os`, ROM AES tables, both roles,
self-test and debug disabled. The text column sums GNU size output for the
three modified core objects (macsec, mka, frame_crypto); it is not firmware
Flash usage. Stack is the compiler's local estimate for macsec_mka_input,
not a call-chain high-water mark.

| Remote limit | sizeof(macsec_ctx_t) | Core object text | Input stack |
| --- | ---: | ---: | ---: |
| Multi-peer before timed rekey (1) | 2440 B | 18310 B | 384 B |
| 1 (timer disabled) | 2440 B | 18319 B | 384 B |
| 1 | 2440 B | 18420 B | 384 B |
| 2 | 2632 B | 20114 B | 400 B |
| 3 | 2816 B | 20027 B | 400 B |
| 16 | 5208 B | 20056 B | 400 B |

The optional timestamp is one uint32_t per context, not per peer. Alignment
can hide it or increase the structure size by more than four bytes. In a
client-only build with one peer, timeout values 0 and 600 both gave a
2440-byte context and 16571 bytes of core object text on this host.

The 512-byte MIC scratch copy was removed: CMAC reads the caller's frame
during the synchronous call. Keep the input buffer stable until the call
returns. Check the target linker map and task stack on STM32. The Linux TAP
demo was compiled; the Windows configuration parser was exercised on Linux.
The new group mode has not been tested on physical devices, Windows/Npcap
or against an external wpa_supplicant implementation.

For the first hardware test, start A and B, add C, then remove and reconnect
C without rebooting A or B. Verify the remaining pair still exchanges data,
check fresh KIs after each change and check independent RX counters. Finally
disconnect the elected server, wait three hello intervals plus negotiation
time and verify that the remaining dual-role stations elect a replacement.
