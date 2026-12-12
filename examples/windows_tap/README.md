# Windows TAP + Npcap - MACsec/MKA

Windows counterpart to `examples/linux_tap`. The application runs the project's
MACsec/MKA core in userspace. TAP-Windows6 exchanges Ethernet frames with the
Windows network stack, while Npcap sends and receives frames on physical Ethernet.
A Linux peer can use native kernel MACsec with `wpa_supplicant`.

Extract this package into the **project root**, next to `macsec.c`.

| Path | Purpose |
|---|---|
| `examples/windows_tap/main.c` | Main loop, MKA timing, state/rekey reporting and statistics |
| `examples/windows_tap/tap.c`, `tap.h` | Asynchronous TAP-Windows6 reads and writes |
| `examples/windows_tap/npcap.c`, `npcap.h` | Physical Ethernet, capture filter and frame transmission |
| `examples/windows_tap/adapters.c`, `win_io.h` | Windows adapter selection by name or GUID |
| `examples/windows_tap/config.c`, `config.h` | Configuration loading |
| `examples/windows_tap/control.c`, `control.h` | MKA timing and transmit confirmation |
| `examples/windows_tap/Makefile` | MinGW-w64 and GNU make build; supports CMD and PowerShell |
| `examples/windows_tap/windows_tap.conf` | Test CAK32 profile, Windows priority 110 |
| `examples/windows_tap/mka16.conf` | Test CAK16 profile, Windows priority 110 |
| `examples/windows_tap/linux_peer.conf` | Matching wpa_supplicant profile, priority 90 |
| `examples/windows_tap/tests/config_test.c` | Configuration parser tests |
| `examples/windows_tap/tests/control_test.c` | Static mode, MKA timer and transmit failure tests |
| `port/windows/port.c` | Windows RNG (`BCryptGenRandom`), logging and panic handling |

The package adds the Windows example and port without replacing the core,
embedded port, existing tests or `linux_tap`. Drivers and Npcap DLLs are installed
separately.

## 1. Network setup

The following addresses are examples. Choose addresses appropriate for your
network; the application does not assign IP addresses.

| PC | Physical Ethernet | Protected interface |
|---|---|---|
| Windows | `10.0.0.20/24` | `MACsec-TAP`: `10.1.0.20/24` |
| Linux | `10.0.0.30/24` | `macsec0`: `10.1.0.30/24` |

Start with a direct Ethernet cable. MKA uses the link-local multicast address
`01:80:C2:00:00:03`; some switches do not forward these frames. This example
does not transport MACsec over a routed IP network or an OpenVPN TUN tunnel.

Physical-interface IP addresses can remain configured. Use `10.1.0.x` for the
protected test, and assign that subnet only to protected interfaces. Do not set a
default gateway or DNS server on the Windows TAP adapter. The application does
not change IP addresses, routes or protocol bindings.

## 2. Prerequisites

- TAP-Windows6, normally shown as **TAP-Windows Adapter V9** in Windows.
  It can be installed with OpenVPN.
- Npcap runtime. Wireshark's Windows installer can install Npcap.
- Npcap SDK 1.17 in `C:\deps\npcap-sdk`; verify that
  `C:\deps\npcap-sdk\Include\pcap.h` exists.
- MinGW-w64 GCC and `mingw32-make` in PATH. The example has been built for x64.

OpenVPN SDK and driver sources are not required. No additional cryptographic
library is required. The program loads `wpcap.dll` from the system `Npcap`
directory. WinPcap compatibility mode and DLL copies next to the executable are
not required. The build uses SDK headers, not the SDK's import `.lib` files.

Create a **dedicated MACsec TAP adapter** in an elevated PowerShell:

```powershell
& "$env:ProgramFiles\OpenVPN\bin\tapctl.exe" create --hwid "root\tap0901" --name "MACsec-TAP"
Get-NetAdapter -IncludeHidden | Format-Table Name, InterfaceDescription, MacAddress, Status
```

Run `create` once. Reuse an existing dedicated adapter rather than creating it
again. `--hwid` explicitly selects TAP-Windows6 because other driver types may
be the default in newer `tapctl` versions. Do not select an adapter used by an
active OpenVPN connection. If `tapctl.exe` is missing, install the TAP/tools
component of OpenVPN. Wintun and OpenVPN DCO adapters cannot be used here.

## 3. Build on Windows

From PowerShell or CMD in the project root:

```powershell
cd examples\windows_tap
gcc -dumpmachine
mingw32-make windows_tap -j
```

For an x64 toolchain, `gcc -dumpmachine` should report a target such as
`x86_64-w64-mingw32`. The output is `build\macsec_windows_tap.exe`.
Administrator privileges are not needed to build.

To specify the SDK location:

```powershell
mingw32-make windows_tap -j NPCAP_SDK=C:/deps/npcap-sdk
```

Use forward slashes in paths passed to make. Quote a path containing spaces as
one argument, for example `"NPCAP_SDK=C:/My SDK/npcap-sdk"`. If GNU make is named
`make` on your system, use that name instead. On Windows the Makefile uses
`cmd.exe`; a Bash/MSYS shell is not required.

For more detailed logging:

```powershell
mingw32-make clean
mingw32-make windows_tap -j MACSEC_DEBUG_LEVEL=2
```

After changing build macros, run `clean` or use a different `BUILD_DIR`.
GNU make does not automatically detect changed command-line macro values.

## 4. Linux: native MACsec + MKA

If a working `wpa_supplicant` setup already exists, keep it and verify that CAK
and CKN match. `windows_tap.conf` uses the test CAK32 and CKN from the supplied
`linux_tap.conf`. CAK length does not by itself determine the negotiated data
SAK length.

For a new test, copy `linux_peer.conf` to Linux and run it on physical Ethernet.
Replace `enp2s0` if your interface has a different name:

```bash
sudo modprobe macsec
sudo wpa_supplicant -Dmacsec_linux -i enp2s0 -c ./linux_peer.conf -dd
```

Run only one MKA instance on that physical interface. Stop a previous test
instance of `wpa_supplicant` or `macsec_linux_tap` if it is still using it.

After MKA establishes the connection, find the protected interface:

```bash
ip -d link show type macsec
```

The native interface is normally named `macsec0`. Use the actual name if it
differs. Even if renamed to `tap0`, a native MACsec interface is a kernel MACsec
device, not a TAP handled by the project's Linux application.

In another terminal:

```bash
sudo ip link set dev macsec0 mtu 1468 up
sudo ip addr replace 10.1.0.30/24 dev macsec0
```

## 5. Windows: start the application and configure IP

In an **elevated PowerShell**, still in `examples\windows_tap`:

```powershell
.\build\macsec_windows_tap.exe --list
.\build\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" windows_tap.conf
```

Replace `Ethernet` with the physical adapter's actual name. Either adapter can
also be selected by its `{GUID}` from the listing. Adapter names containing
spaces and non-ASCII characters are supported. `--list` shows Windows adapters
and the capture devices actually exposed by Npcap.

The application opens TAP, sets its media state to connected and starts MKA.
Leave it running. In a **second elevated PowerShell**, configure the adapter
on first use:

```powershell
New-NetIPAddress -InterfaceAlias "MACsec-TAP" -IPAddress 10.1.0.20 -PrefixLength 24
Set-NetIPInterface -InterfaceAlias "MACsec-TAP" -AddressFamily IPv4 -NlMtuBytes 1468
Set-NetIPInterface -InterfaceAlias "MACsec-TAP" -AddressFamily IPv6 -NlMtuBytes 1468
```

Do not repeat `New-NetIPAddress` if the address already exists. Omit the IPv6
command if the IPv6 binding is disabled on TAP. MTU 1468 reserves 32 bytes for
MACsec with an explicit SCI and a 16-byte ICV on a link with an ordinary
1500-byte Ethernet MTU. Set the protected MTU at both ends.

Verify the setup:

```powershell
Get-NetIPAddress -InterfaceAlias "MACsec-TAP" -AddressFamily IPv4
Get-NetIPInterface -InterfaceAlias "MACsec-TAP" | Format-Table AddressFamily, NlMtu, ConnectionState
Get-NetRoute -DestinationPrefix 10.1.0.0/24
ping -S 10.1.0.20 10.1.0.30
```

The route to `10.1.0.0/24` should use `MACsec-TAP`. Applications in this protected
test use the `10.1.0.x` addresses, not physical-interface addresses.

## 6. Traffic test and shutdown

For example, start an iperf3 server on Linux:

```bash
iperf3 -s -B 10.1.0.30
```

On Windows, with `iperf3.exe` in PATH:

```powershell
iperf3.exe -c 10.1.0.30 -B 10.1.0.20 --bidir -t 30
```

Press `Ctrl+C` in the MACsec application window to stop. The application cancels
and completes pending TAP I/O, closes the adapters and clears the core context.
The TAP adapter remains installed with its IP configuration, but disconnected.
Restart the application with the same command. Restarting the peer is not
normally required.

## 7. Roles and rekey

- Windows priority `110`, Linux `90`: Linux is the Key Server.
- Windows priority `90`, Linux `110`: the Windows application is the Key Server.

Change `mka_priority` in the relevant configurations and restart the affected
application. CAK and CKN must match exactly. Both roles are built by default.
Use `MACSEC_MKA_SERVER_SUPPORT=0` or `MACSEC_MKA_CLIENT_SUPPORT=0` to omit a role,
as in the embedded build. Priorities must elect a role supported by that build.
Disabling both roles is invalid.

Example console messages:

```text
STATE: WAIT_MKA -> SECURED
SAK ACTIVE: KN=1 AN=0, Windows=client, TX PN=1
SAK CONFIRMED by all live peers: KN=1 AN=0
REKEY: KN=2 AN=1, Windows=client, TX PN=1
SAK CONFIRMED by all live peers: KN=2 AN=1
```

`REKEY` reports activation of another key from the same MKA Key Server.
A new server/session identity is reported separately as `SAK REPLACED`.
Message order and PN values depend on frame timing. Data, MKA, error and rekey
counters are printed every 10 seconds. SAK and CAK values are not logged.

On Linux, inspect the state with:

```bash
sudo wpa_cli -p /run/wpa_supplicant-macsec -i enp2s0 status
sudo ip macsec show macsec0
```

The control socket path must match the running supplicant configuration.
For a new key, the received/distributed key count increases, the KN/key ID
changes, the AN usually changes, and the new SA's PN starts low. The initial
key installation is not itself a rekey.

**Accelerated test with Windows as Key Server:**

```powershell
mingw32-make windows_tap -j BUILD_DIR=build-rekey MACSEC_REKEY_PN_THRESHOLD=4096
.\build-rekey\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" windows_tap.conf
```

Set Windows priority to `90` and Linux priority to `110` for this test.
In the supplied core, `MACSEC_REKEY_PN_THRESHOLD` is an **absolute PN value**,
not the number of packets remaining before rollover. Rekey starts at the
threshold; completion depends on the MKA exchange, so this does not switch keys
at exactly every 4096 packets. The `build-rekey` build is for testing. A normal
build uses the threshold from `macsec_config.h`. In the client role, the peer
Key Server decides when to distribute a new key.

When this stack is elected Key Server, it also initiates rekey after ten
minutes of active TX key lifetime, even without data traffic. To test a
30-second interval, build in a fresh directory:

```bat
mingw32-make windows_tap -j BUILD_DIR=build-timed MACSEC_REKEY_TIMEOUT=30
.\build-timed\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" windows_tap.conf
```

Set `MACSEC_REKEY_TIMEOUT=0` to disable only the time trigger. The first
limit reached requests rekey. See [timed rekey](../../doc/multi_peer.md#timed-rekey).

## 8. CAK16 and static SAK

For CAK16:

```powershell
.\build\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" mka16.conf
```

On Linux, set `mka_cak` in `linux_peer.conf` to the same 16-byte value used by
`mka16.conf`, then restart wpa_supplicant. The default `windows_tap.conf` is the
CAK32 profile. All supplied keys are public **test values**.

Static mode uses the same command-line syntax as `linux_tap`:

```powershell
.\build\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" STATIC_SAK=00112233445566778899aabbccddeeff
```

It supports 16/32-byte SAKs, port 1, AN 0, initial TX PN 1 and strict replay
protection. MKA does not run in this mode. Configure the static SAs manually on
native Linux and do not run wpa_supplicant on that interface for the same test.
Example with a 16-byte SAK:

```bash
# Replace this with the Local MAC / SCI shown by the Windows application.
WIN_MAC=00:ff:12:34:56:78
SAK=00112233445566778899aabbccddeeff
KEY_ID=00000000000000000000000000000001

# Assumes macsec0 does not exist and enp2s0 is the correct physical interface.
sudo ip link add link enp2s0 name macsec0 type macsec port 1 encrypt on send_sci on protect on validate strict replay on window 0
sudo ip macsec add macsec0 tx sa 0 pn 1 on key "$KEY_ID" "$SAK"
sudo ip macsec add macsec0 rx port 1 address "$WIN_MAC"
sudo ip macsec add macsec0 rx port 1 address "$WIN_MAC" sa 0 pn 1 on key "$KEY_ID" "$SAK"
sudo ip link set dev macsec0 mtu 1468 up
sudo ip addr replace 10.1.0.30/24 dev macsec0
```

After this manually configured test, remove the interface with
`sudo ip link delete macsec0`. Static demo mode does not preserve PN across
runs. Use a fresh SAK on both ends for the next session: repeating the same
SAK + SCI + PN is unsafe for AES-GCM, and disabling replay protection does not
solve it. In MKA mode, the protocol and Windows cryptographic RNG provide new
session keys.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| `pcap.h` not found | `NPCAP_SDK` path and headers in `Include` |
| Npcap load error | Npcap installation, application/runtime architecture; `sc.exe query npcap` |
| Cannot open TAP | Correct name/GUID, TAP-Windows6 driver, no OpenVPN owner, administrator privileges |
| MKA RX stays at 0 | Physical adapter selection, cable, running Linux peer, passage of EtherType `0x888e` |
| MKA RX increases but state is not `SECURED` | Exact CAK/CKN bytes, priorities and supported roles |
| `SECURED` but ping fails | Protected-interface address/prefix, route and peer firewall |
| Small ping works but larger traffic fails | Protected MTU 1468 on Windows and Linux; both enabled IP families |
| `foreign source MAC` | TAP must not be used as a bridge/ICS interface or carry other hosts |
| `TAP delivered/dropped` reports drops | Queue toward Windows is full; reduce traffic and inspect statistics |
| Authentication/replay errors after restarting static mode | Old SAK/PN state; start a new test session with a fresh key |
| Ping latency rises sharply during iperf3 | Compare idle and loaded latency; see the performance notes below |

To record application output in PowerShell:

```powershell
.\build\macsec_windows_tap.exe "Ethernet" "MACsec-TAP" windows_tap.conf 2>&1 | Tee-Object windows-macsec.log
```

In Wireshark on **physical Ethernet**, use
`eth.type == 0x888e || eth.type == 0x88e5`.
MKA uses EAPOL; MACsec data uses EtherType `0x88e5`. On TAP, ordinary ARP/IP
frames are visible before encryption and after decryption. Physical capture
uses promiscuous mode because protected traffic is addressed to the TAP MAC,
which can differ from the physical NIC MAC. Some adapters, virtual switches or
network policies restrict additional source MAC addresses. Start with ordinary
wired Ethernet that allows this traffic.

## 10. I/O architecture and performance

One application thread owns the MACsec/MKA core and handles both directions.

| Component | Operation |
|---|---|
| TAP input | Overlapped `ReadFile`, with one outstanding read |
| Physical input | Nonblocking `pcap_next_ex`; Npcap supplies an event handle |
| Encryption and decryption | `macsec_output` / `macsec_input` in the main thread |
| Physical output | One `pcap_sendpacket` call per frame in the main thread |
| TAP output | Overlapped `WriteFile`, one outstanding write and a bounded 64-frame queue |
| Idle wait | `WaitForMultipleObjects` on stop, capture and pending TAP events |

This is event-driven Windows I/O, similar in purpose to a POSIX poll/select
loop. The idle wait timeout is 50 ms so MKA timers can be serviced. An event
can wake it earlier; it is not a mandatory pause after each frame. When a
processing budget is exhausted, the loop uses a zero timeout and continues.
Each direction has a budget of at most 64 frames per pass; the application does
not wait for a batch to fill. Npcap requests maximum responsiveness, a 1 ms read
timeout and a minimum copy size of one byte, and uses a 1 MiB capture buffer.
Nonblocking capture does not make the transmit call asynchronous.

MKA transmission success/failure is reported back through the core's public
API. Queued TAP writes own copies of their frames; pending buffers are not
overwritten. Locally transmitted frames are excluded through Npcap and a
source-MAC filter. Plaintext data is dropped while waiting for MKA rather than
forwarded to physical Ethernet.

Software processing or driver I/O can limit throughput before the Ethernet
link reaches its nominal rate. Both directions compete for the same application
thread during `--bidir`. If producers outrun a processing stage, frames can
queue and ping latency can grow. An idle RTT around 1-3 ms followed by roughly
900 ms under load is consistent with queueing, but does not identify which
queue or operation is responsible.

For performance diagnosis:

1. Record ping latency with iperf3 stopped.
2. Run separate normal, reverse (`-R`) and bidirectional (`--bidir`) tests.
3. Monitor the protected interface consistently, for example `nload macsec0`.
   On Linux, incoming traffic is Windows-to-Linux; outgoing is Linux-to-Windows.
   Small traffic in the opposite direction can be TCP acknowledgements during
   a one-way test.
4. Inspect per-core CPU usage and application drop/error counters. One busy
   core can be obscured by a low machine-wide CPU percentage.
5. To locate the bottleneck, measure time in crypto, `pcap_sendpacket`, TAP I/O
   and each loop iteration, together with queue occupancy. Collect aggregate
   timing statistics rather than printing every frame.

Reducing the 50 ms idle timeout alone is not an established fix for latency
under load. Packet batching, scheduling changes or crypto optimizations should
follow measurements. This documentation update does not change I/O behavior.

## 11. Validation

The original package was checked with:

- MinGW-w64 GCC 14 cross-compilation for Windows x64 and Npcap SDK 1.17, using
  `-Wall -Wextra -Werror`, in full, server-only and client-only configurations.
- Executable dependency inspection: Windows system DLLs, with no MinGW runtime
  DLL distribution requirement. Npcap is loaded at runtime.
- Configuration tests on Linux with AddressSanitizer/UBSan, without the leak
  detector, which was unavailable in the test environment.
- Control handling tests with the real core and a simulated transport: static
  mode does not send MKA, the hello timer runs, and failed transmission does
  not block subsequent messages.
- The existing `tests/role_matrix/run.py`: 12 unit-test combinations, three role
  builds, CAK16/CAK32, data transfers, repeated rekey, timeout, restart and
  rejection of incompatible roles.

Subsequent user testing confirmed Windows/Linux MKA interoperability and ping
in both directions. Elevated ping latency during iperf3 is under investigation;
throughput and latency under load have not been validated as satisfactory.
The default build targets one peer. For more stations, use a fresh build
directory and set `MACSEC_MAX_PEERS` to the number of remote stations.
See [multi-peer configuration](../../doc/multi_peer.md) for group tests
and static SCI lists. The demo expects physical Ethernet without an outer
VLAN tag and an ordinary Ethernet MTU. It is a userspace application, not a new NDIS
driver or a Windows system MACsec implementation.

Run the configuration and control tests on Windows with:

```powershell
mingw32-make config-test
mingw32-make control-test
```

On Linux without a Windows SDK:

```bash
make config-test control-test CC=gcc BUILD_DIR=build-host
```

This revision changes the README only. Executable source and configuration
files are identical to the preceding package; the documentation change does
not require recompilation.

Reference documentation:

- [Npcap API](https://npcap.com/guide/npcap-api.html)
- [Npcap SDK](https://npcap.com/#download)
- [TAP-Windows6 public IOCTL interface](https://github.com/OpenVPN/tap-windows6/blob/master/src/tap-windows.h)
- [TAP-Windows6 IOCTL handling](https://github.com/OpenVPN/tap-windows6/blob/master/src/device.c)
- [Windows Set-NetIPInterface](https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipinterface)
- [Windows WaitForMultipleObjects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)
