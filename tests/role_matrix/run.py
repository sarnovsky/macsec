#!/usr/bin/env python3
"""Linux host tests: isolated full/server/client builds exchanging real frames.

Run from any directory: python3 tests/role_matrix/run.py
Requires Python 3, make, GCC-compatible cc and binutils nm. No Python packages.
All build products stay in a temporary directory. Embedded build flags are not
changed. Deterministic RNG and PN injection are restricted to this host test.
"""
import ctypes as ct
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CC = shlex.split(os.environ.get("CC", "cc"))
SOURCES = ["macsec_common.c", "frame_crypto.c", "macsec.c", "mka.c",
           "mka_crypto.c", "math/aes.c", "math/cmac.c", "math/gcm.c"]
PROFILES = {"full": (1, 1), "server": (1, 0), "client": (0, 1)}
NOT_READY, UNSUPPORTED, REPLAY, BUSY = -9, -6, -5, -10
SECURED, SERVER, KN, AN, PN, CONFIRMED, OLD, ERROR = range(8)
LIVE, TOTAL, RX_INSTALLED, TX_INSTALLED, PEER_LPN, CTX_SIZE = range(8, 14)
TABLE_FULL, UNKNOWN_SCI, CONFLICT = -11, -12, -13
BUFFER = ct.c_ubyte * 2048


def run(args, **kwargs):
    result = subprocess.run([str(a) for a in args], cwd=ROOT, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if result.returncode:
        raise RuntimeError("Command failed: " + shlex.join(map(str, args)) + "\n" + result.stdout)
    return result.stdout


def flags(profile):
    server, client = PROFILES[profile]
    return [f"-DMACSEC_MKA_SERVER_SUPPORT={server}", f"-DMACSEC_MKA_CLIENT_SUPPORT={client}"]


def unit_matrix(build):
    for name in PROFILES:
        for peers, rom, fewer in ((1, 0, 0), (1, 0, 1), (1, 1, 0), (1, 1, 1), (2, 1, 0)):
            dest = build / f"unit-{name}-{peers}-{rom}-{fewer}"
            s, c = PROFILES[name]
            run(["make", "-C", "examples/unit_tests", "-j4", f"CC={shlex.join(CC)}",
                 f"BUILD_DIR={dest}", f"MACSEC_MAX_PEERS={peers}", f"MACSEC_MKA_SERVER_SUPPORT={s}",
                 f"MACSEC_MKA_CLIENT_SUPPORT={c}", f"MATH_AES_ROM_TABLES={rom}",
                 f"MATH_AES_FEWER_TABLES={fewer}", "MACSEC_DEBUG_LEVEL=1",
                 "CFLAGS=-std=c99 -Wall -Wextra -Werror -O2 -MMD -MP"])
            output = run([dest / "macsec_tests"])
            if "ALL TESTS OK" not in output:
                raise AssertionError(output)
            print(f"PASS unit {name} peers={peers}: ROM={rom} FEWER={fewer}", flush=True)


def compile_profiles(build):
    libraries = {}
    base = CC + ["-std=c99", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT),
                 "-DMACSEC_SELF_TEST=0", "-DMACSEC_DEBUG_LEVEL=0", "-DMATH_AES_ROM_TABLES"]

    def endpoint(profile, label, options):
        library = build / (label + ".so")
        run(base + flags(profile) + ["-O2", "-fPIC", "-shared", "-fvisibility=hidden"] +
            options + SOURCES + ["port/embedded/port.c", "tests/role_matrix/endpoint.c",
                                 "-o", library])
        return Library(library)

    for name in PROFILES:
        # O0 inspection proves that preprocessor removal, not optimization or
        # linker garbage collection, removes the disabled private engines.
        symbols = ""
        for source in ("mka.c", "mka_crypto.c", "math/aes.c", "macsec.c"):
            obj = build / (name + "-" + source.replace("/", "-") + ".o")
            run(base + flags(name) + ["-O0", "-c", source, "-o", obj])
            symbols += run(["nm", "--defined-only", obj])
        present = {line.split()[-1] for line in symbols.splitlines() if line.split()}
        server_symbols = {"macsec_mka_start_rekey", "macsec_mka_key_server_ensure_sak",
                          "macsec_mka_write_distributed_sak", "macsec_check_mka_sak_lifetime",
                          "macsec_mka_aes_kw_wrap"}
        client_symbols = {"math_aes_setdeckey", "math_aes_decrypt", "REVERSE_S_BOX",
                          "REVERSE_TABLES_0", "macsec_mka_aes_kw_unwrap"}
        if name == "client":
            assert not (present & server_symbols), present & server_symbols
        else:
            assert server_symbols <= present, server_symbols - present
        if name == "server":
            assert not (present & client_symbols), present & client_symbols
        else:
            assert client_symbols <= present, client_symbols - present
        libraries[name] = endpoint(name, name, ["-DMACSEC_REKEY_PN_THRESHOLD=4096u"])
        print(f"PASS production {name}: build and disabled-symbol checks", flush=True)
    libraries["default"] = endpoint("full", "default", [])
    for label, profile, timeout, peers in (("pn-only", "full", 0, 1),
                                           ("timed", "server", 5, 1),
                                           ("timed-2", "full", 5, 2)):
        libraries[label] = endpoint(profile, label, [f"-DMACSEC_MAX_PEERS={peers}",
                                    f"-DMACSEC_REKEY_TIMEOUT={timeout}",
                                    "-DMACSEC_REKEY_PN_THRESHOLD=4096u"])
    # In a client-only build neither the field nor timer logic may survive
    # preprocessing, irrespective of the selected timeout.
    for source in ("macsec.c", "mka.c"):
        opts = base + flags("client") + ["-E", "-P", source]
        assert run(opts + ["-DMACSEC_REKEY_TIMEOUT=0"]) == run(opts + ["-DMACSEC_REKEY_TIMEOUT=5"])
    print("PASS client-only build: identical preprocessed sources with timer on/off", flush=True)
    for timeout in (-1, 0, 1, 2147483, 2147484):
        result = subprocess.run(CC + ["-I", str(ROOT), "-x", "c", "-fsyntax-only", "-",
                                      f"-DMACSEC_REKEY_TIMEOUT={timeout}"],
                                input='#include "macsec_config.h"\n', text=True, capture_output=True)
        if 0 <= timeout <= 2147483:
            assert result.returncode == 0, result.stderr
        else:
            assert result.returncode and "MACSEC_REKEY_TIMEOUT" in result.stderr
    for count in (2, 3, 16):
        for name in (PROFILES if count == 2 else ("full",)):
            label = f"{name}-{count}"
            libraries[label] = endpoint(name, label,
                                         [f"-DMACSEC_MAX_PEERS={count}", "-DMACSEC_REKEY_PN_THRESHOLD=4096u"])
    for count in (0, 17):
        result = subprocess.run(CC + ["-I", str(ROOT), "-x", "c", "-fsyntax-only", "-",
                                      f"-DMACSEC_MAX_PEERS={count}"],
                                input='#include "macsec_config.h"\n', text=True, capture_output=True)
        assert result.returncode and "MACSEC_MAX_PEERS" in result.stderr
    for s, c in ((0, 0), (2, 1), (1, -1)):
        result = subprocess.run(CC + ["-I", str(ROOT), "-x", "c", "-fsyntax-only", "-",
                            f"-DMACSEC_MKA_SERVER_SUPPORT={s}", f"-DMACSEC_MKA_CLIENT_SUPPORT={c}"],
                            input='#include "macsec_config.h"\n', text=True, capture_output=True)
        assert result.returncode != 0 and "error:" in result.stderr, (s, c, result.stderr)
    print("PASS invalid configuration rejection", flush=True)
    return libraries


class Library:
    def __init__(self, path):
        self.lib = ct.CDLL(str(path))
        ptr, uint, size = ct.c_void_p, ct.c_uint32, ct.c_size_t
        signatures = {
            "create": (ptr, [uint, uint, uint]), "destroy": (None, [ptr]),
            "static": (ct.c_int, [ptr, uint, ptr, uint]),
            "begin": (ct.c_int, [ptr, ptr, size]), "complete": (ct.c_int, [ptr, uint]),
            "tick": (ct.c_int, [ptr, uint]), "control": (ct.c_int, [ptr, ptr, size, uint]),
            "receive": (ct.c_int, [ptr, ptr, size, ptr, size]),
            "output": (ct.c_int, [ptr, ptr, size, ptr, size]),
            "value": (uint, [ptr, uint]), "set_pn": (None, [ptr, uint]),
            "key": (ct.c_int, [ptr, ptr]), "rekey": (ct.c_int, [ptr]),
            "mi": (ct.c_int, [ptr, ptr, uint]), "next_an": (None, [ptr, uint]),
            "repeat": (None, [ptr]), "sign": (ct.c_int, [ptr, ptr, size]),
            "wrap": (ct.c_int, [ptr, ptr, size, ptr]),
            "sa_snapshot": (ct.c_int, [ptr, ptr]),
            "stale_retirement": (ct.c_int, [ptr, ptr, size]),
        }
        for name, (result, args) in signatures.items():
            func = getattr(self.lib, "role_" + name)
            func.restype, func.argtypes = result, args
            setattr(self, name, func)


class Endpoint:
    def __init__(self, lib, identity, priority, cak_len):
        self.lib, self.identity = lib, identity
        self.ctx = lib.create(identity, priority, cak_len)
        assert self.ctx, "endpoint init failed"

    def close(self):
        self.lib.destroy(self.ctx)
        self.ctx = None

    def value(self, field):
        return self.lib.value(self.ctx, field)

    def receive(self, data):
        output = BUFFER()
        result = self.lib.receive(self.ctx, data, len(data), output, len(output))
        return result, bytes(output[:max(result, 0)])

    def key(self):
        output = BUFFER()
        size = self.lib.key(self.ctx, output)
        return bytes(output[:size])

    def mi(self, slot=0):
        output = BUFFER()
        size = self.lib.mi(self.ctx, output, slot)
        return bytes(output[:size])

    def sa_snapshot(self):
        output = BUFFER()
        size = self.lib.sa_snapshot(self.ctx, output)
        return bytes(output[:size])

    def protect(self, destination):
        dst = bytes([2, 0, 0, 0, 0, destination]) if destination else b"\xff" * 6
        plain = dst + bytes([2, 0, 0, 0, 0, self.identity, 8, 0]) + bytes(range(82))
        output = BUFFER()
        length = self.lib.output(self.ctx, plain, len(plain), output, len(output))
        assert length > len(plain), length
        return plain, bytes(output[:length])

    def traffic(self, peer):
        plain, packet = self.protect(peer.identity)
        result, decoded = peer.receive(packet)
        assert result == len(plain) and decoded == plain, (result, len(plain))
        assert peer.receive(packet)[0] == REPLAY
        return packet


class Pair:
    def __init__(self, server_lib, client_lib, cak_len, priorities=(10, 100)):
        self.a = Endpoint(server_lib, 1, priorities[0], cak_len)
        self.b = Endpoint(client_lib, 2, priorities[1], cak_len)
        self.now = 1

    def close(self):
        self.a.close()
        self.b.close()

    def pump(self, steps=60, accept_conflict=False, inspect=None, accept_busy=False):
        conflicts = 0
        for _ in range(steps):
            self.now += 100
            for endpoint in (self.a, self.b):
                assert endpoint.lib.tick(endpoint.ctx, self.now) == 0
            for sender, receiver in ((self.a, self.b), (self.b, self.a)):
                output = BUFFER()
                length = sender.lib.control(sender.ctx, output, len(output), self.now)
                if length == NOT_READY:
                    continue
                assert length > 0, length
                packet = bytes(output[:length])
                if inspect:
                    inspect(sender, receiver, packet)
                ret, _ = receiver.receive(packet)
                if accept_conflict and ret == UNSUPPORTED:
                    conflicts += 1
                elif accept_busy and ret == BUSY:
                    pass
                else:
                    assert ret == 0, ret
            assert not self.a.value(ERROR) and not self.b.value(ERROR)
        return conflicts

    def ready(self):
        assert self.a.value(SECURED) and self.b.value(SECURED)
        assert self.a.value(SERVER) and not self.b.value(SERVER)
        assert self.a.value(CONFIRMED) and self.b.value(CONFIRMED)
        assert self.a.value(KN) == self.b.value(KN)
        assert self.a.key() == self.b.key()
        assert self.a.value(OLD) == 0 and self.b.value(OLD) == 0
        self.a.traffic(self.b)
        self.b.traffic(self.a)


def interop(libraries):
    for names in (("full", "full"), ("server", "client"), ("server", "full"), ("full", "client")):
        for cak_len in (16, 32):
            pair = Pair(libraries[names[0]], libraries[names[1]], cak_len)
            try:
                pair.pump()
                pair.ready()
                # Repeated real rekeys, including AN reuse after all four ANs.
                for sequence in range(6):
                    old_kn, old_an, old_key = pair.a.value(KN), pair.a.value(AN), pair.a.key()
                    sender = pair.a if sequence % 2 == 0 else pair.b
                    receiver = pair.b if sender is pair.a else pair.a
                    sender.lib.set_pn(sender.ctx, 4096)
                    sender.traffic(receiver)
                    pair.pump()
                    pair.ready()
                    assert pair.a.value(KN) == old_kn + 1
                    assert pair.a.value(AN) != old_an and pair.a.key() != old_key
                    assert pair.a.value(PN) < 4096 and pair.b.value(PN) < 4096
                # Same peer/key after a quiet timeout: never reset data counters.
                old_kn, old_key = pair.a.value(KN), pair.a.key()
                old_pn = (pair.a.value(PN), pair.b.value(PN))
                replay = pair.a.traffic(pair.b)
                pair.now += 7000
                for endpoint in (pair.a, pair.b):
                    assert endpoint.lib.tick(endpoint.ctx, pair.now) == 0
                    assert not endpoint.value(SECURED)
                pair.pump()
                pair.ready()
                assert pair.a.value(KN) == old_kn and pair.a.key() == old_key
                assert pair.a.value(PN) >= old_pn[0] and pair.b.value(PN) >= old_pn[1]
                assert pair.b.receive(replay)[0] == REPLAY
                # A new client MI requires a genuinely new SAK from the server.
                old_key = pair.a.key()
                pair.b.close()
                pair.b = Endpoint(libraries[names[1]], 2, 100, cak_len)
                pair.pump()
                pair.ready()
                assert pair.a.key() != old_key
                if names[1] == "client":
                    assert pair.b.lib.rekey(pair.b.ctx) == UNSUPPORTED
                print(f"PASS interop {names[0]}/{names[1]} CAK={cak_len}: data, 6 rekeys, timeout, restart", flush=True)
            finally:
                pair.close()
    for names in (("server", "server"), ("client", "client")):
        pair = Pair(libraries[names[0]], libraries[names[1]], 16)
        try:
            assert pair.pump(accept_conflict=True) > 0
            assert not pair.a.value(SECURED) and not pair.b.value(SECURED)
            print(f"PASS incompatible roles {names[0]}/{names[1]}: rejected, no secure port", flush=True)
        finally:
            pair.close()


def eapol_end(packet):
    """End of the MKPDU, including its ICV but not any Ethernet trailer."""
    end = 18 + int.from_bytes(packet[16:18], "big")
    assert 18 + 16 <= end <= len(packet)
    return end


def bad_icv(packet):
    damaged = bytearray(packet)
    damaged[eapol_end(packet) - 1] ^= 1
    return bytes(damaged)


def params(packet):
    """Independent MKPDU parameter offsets, excluding Basic and ICV."""
    pos = 18
    basic = ((packet[pos + 2] & 15) << 8) | packet[pos + 3]
    pos += 4 + ((basic + 3) & ~3)
    end = eapol_end(packet) - 16
    while pos < end:
        length = ((packet[pos + 2] & 15) << 8) | packet[pos + 3]
        assert pos + 4 + length <= end
        yield packet[pos], pos
        pos += 4 + ((length + 3) & ~3)
    assert pos == end


def control(endpoint, now):
    output = BUFFER()
    size = endpoint.lib.control(endpoint.ctx, output, len(output), now)
    assert size > 0, size
    return bytes(output[:size])


def signed(endpoint, packet):
    output = BUFFER.from_buffer_copy(bytes(packet).ljust(2048, b"\0"))
    assert endpoint.lib.sign(endpoint.ctx, output, eapol_end(packet)) == 0
    return bytes(output[:len(packet)])


def lpn_only_rekey(libraries):
    """The Key Server sees MKPDUs but no data at or near the threshold."""
    for server, client, limit in (("default", "default", 0xc0000000),
                                  ("server", "client", 4096)):
        for cak_len in (16, 32):
            pair = Pair(libraries[server], libraries[client], cak_len)
            try:
                pair.pump()
                pair.ready()
                peer = pair.b
                reports = []

                def inspect(sender, receiver, packet):
                    if sender is peer:
                        for typ, pos in params(packet):
                            if typ == 3:
                                # Latest KN/LLPN and Old KN/OLPN, decoded on the wire.
                                reports.append(tuple(int.from_bytes(packet[pos+i:pos+i+4], "big")
                                                     for i in (16, 20, 36, 40)))

                def skip_data(pn):
                    peer.lib.set_pn(peer.ctx, pn)
                    _, packet = peer.protect(3)  # Deliberately never delivered to the server.
                    assert int.from_bytes(packet[16:20], "big") == pn

                kn, key = pair.a.value(KN), pair.a.key()
                skip_data(limit - 1)
                pair.pump(steps=50, inspect=inspect)
                assert reports[-1][:2] == (kn, limit - 1), reports
                assert peer.value(PN) == limit and pair.a.key() == key
                skip_data(limit)
                pair.pump(steps=80, inspect=inspect)
                assert any(r[:2] == (kn, limit) for r in reports), reports
                assert (kn + 1, 1, kn, limit) in reports, reports
                assert pair.a.value(KN) == kn + 1 and pair.a.key() != key
                assert peer.value(PN) == 1
                pair.ready()

                # The last legal PN must not wrap or disappear from SAK Use.
                reports.clear()
                skip_data(0xffffffff)
                assert peer.value(PN) == 0 and not peer.value(SECURED)
                pair.pump(steps=80, inspect=inspect)
                assert any(r[:2] == (kn + 1, 0xffffffff) for r in reports), reports
                assert pair.a.value(KN) == kn + 2
                pair.ready()
                print(f"PASS LLPN-only rekey CAK={cak_len} threshold={limit:#x}, "
                      "old PN retained, exhausted TX recovered", flush=True)
            finally:
                pair.close()


def old_slot_rekey(libraries):
    """A peer may report the current key in Old after CP RETIRE."""
    for cak_len in (16, 32):
        pair = Pair(libraries["server"], libraries["client"], cak_len)
        try:
            pair.pump()
            pair.ready()
            kn = pair.a.value(KN)
            for case in ("bad_icv", "mi", "kn", "an", "inactive", "other_latest",
                         "unused_llpn", "below", "at_limit"):
                pair.b.lib.repeat(pair.b.ctx)
                frame = bytearray(control(pair.b, pair.now))
                pos = next(p for t, p in params(frame) if t == 3)
                # Move all of Latest (including its flags and AN) into Old.
                frame[pos+1] >>= 4
                frame[pos+24:pos+44] = frame[pos+4:pos+24]
                frame[pos+4:pos+24] = bytes(19) + bytes([1])
                lpn = 4095 if case in ("below", "unused_llpn") else 4096
                frame[pos+40:pos+44] = lpn.to_bytes(4, "big")
                if case == "mi":
                    frame[pos+24] ^= 1
                elif case == "kn":
                    frame[pos+39] ^= 1
                elif case == "an":
                    frame[pos+1] ^= 4
                elif case == "inactive":
                    frame[pos+1] &= ~3
                elif case == "other_latest":
                    frame[pos+1] |= 0x10  # LRX selects a different KI.
                    frame[pos+4:pos+20] = frame[pos+24:pos+40]
                    frame[pos+19] ^= 1
                elif case == "unused_llpn":
                    frame[pos+20:pos+24] = bytes([255]) * 4
                packet = signed(pair.b, frame)
                if case == "bad_icv":
                    packet = bad_icv(packet)
                assert pair.a.receive(packet)[0] == (-7 if case == "bad_icv" else 0)
                assert pair.a.lib.tick(pair.a.ctx, pair.now) == 0
                assert pair.a.value(KN) == kn + (case == "at_limit"), case
            pair.pump()
            pair.ready()
            assert pair.a.value(KN) == kn + 1
            print(f"PASS OLPN-only rekey CAK={cak_len}: ICV, KI, AN, slot and threshold", flush=True)
        finally:
            pair.close()


def server_restart(libraries):
    for names in (("full", "full"), ("server", "client"), ("server", "full"), ("full", "client")):
        for cak_len in (16, 32):
            for timeout, new_an in ((True, 0), (False, 0), (True, 1)):
                pair = Pair(libraries[names[0]], libraries[names[1]], cak_len)
                try:
                    pair.pump()
                    pair.ready()
                    old_key, old_mi = pair.b.key(), pair.a.mi()
                    assert pair.b.mi(1) == old_mi
                    old_packet = pair.a.traffic(pair.b)
                    if timeout:
                        pair.now += 7000
                        assert pair.b.lib.tick(pair.b.ctx, pair.now) == 0
                        assert not pair.b.value(SECURED)
                    pair.a.close()
                    pair.a = Endpoint(libraries[names[0]], 1, 10, cak_len)
                    pair.a.lib.next_an(pair.a.ctx, new_an)
                    new_mi = pair.a.mi()
                    assert old_mi != new_mi
                    # Match the capture: the new server first hears a
                    # periodic client hello, then lists it as potential.
                    pair.now += 2100
                    assert pair.b.lib.tick(pair.b.ctx, pair.now) == 0
                    assert pair.a.lib.tick(pair.a.ctx, pair.now) == 0
                    assert pair.a.receive(control(pair.b, pair.now))[0] == 0
                    observations = [0, 0]

                    def inspect(sender, receiver, packet):
                        if sender is not pair.b:
                            return
                        for typ, pos in params(packet):
                            if typ != 3:
                                continue
                            if pair.b.key() == old_key:
                                # A new peer MI must not rename the retained key.
                                assert packet[pos + 4:pos + 16] == old_mi
                                observations[0] += 1
                            elif packet[pos + 1] & 3:
                                assert packet[pos + 24:pos + 36] == old_mi
                                observations[1] += 1

                    pair.pump(inspect=inspect)
                    pair.ready()
                    assert observations[0] > 0
                    if new_an == 1:
                        assert observations[1] > 0
                    assert pair.b.key() != old_key and pair.b.mi(1) == new_mi
                    assert pair.b.value(AN) == new_an
                    assert pair.b.receive(old_packet)[0] < 0
                    snapshot = pair.b.sa_snapshot()
                    assert pair.b.lib.stale_retirement(pair.b.ctx, old_key, len(old_key)) == 0
                    assert pair.b.sa_snapshot() == snapshot and pair.b.value(SECURED)
                    # Several restarts must not leave a stale retiring slot.
                    for _ in range(3):
                        pair.a.close()
                        pair.a = Endpoint(libraries[names[0]], 1, 10, cak_len)
                        pair.pump()
                        pair.ready()
                    print(f"PASS server restart {names[0]}/{names[1]} CAK={cak_len} timeout={timeout} AN={new_an}", flush=True)
                finally:
                    pair.close()


def restart_during_rekey(libraries):
    for client_profile in ("full", "client"):
        for cak_len in (16, 32):
            pair = Pair(libraries["server"], libraries[client_profile], cak_len)
            try:
                pair.pump()
                pair.ready()
                assert pair.a.lib.rekey(pair.a.ctx) == 0
                assert pair.b.receive(control(pair.a, pair.now))[0] == 0
                assert pair.b.value(OLD) != 0
                # Restart before the client's new SAK confirmation is sent.
                pair.a.close()
                pair.a = Endpoint(libraries["server"], 1, 10, cak_len)
                pair.pump(accept_busy=True)
                pair.ready()
                assert pair.b.mi(1) == pair.a.mi()
                print(f"PASS server restart during rekey server/{client_profile} CAK={cak_len}", flush=True)
            finally:
                pair.close()


def duplicate_key_safety(libraries):
    for client_profile in ("full", "client"):
        for cak_len in (16, 32):
            pair = Pair(libraries["server"], libraries[client_profile], cak_len)
            try:
                pair.pump()
                pair.ready()
                for _ in range(4):
                    pair.a.traffic(pair.b)
                    pair.b.traffic(pair.a)
                snapshot = pair.b.sa_snapshot()
                for _ in range(3):
                    pair.a.lib.repeat(pair.a.ctx)
                    packet = control(pair.a, pair.now)
                    assert pair.b.receive(packet)[0] == 0
                    assert pair.b.sa_snapshot() == snapshot
                for mutation in ("mi", "kn", "an", "key", "bad_icv"):
                    pair.a.lib.repeat(pair.a.ctx)
                    packet = bytearray(control(pair.a, pair.now))
                    pos = next(pos for typ, pos in params(packet) if typ == 4)
                    if mutation == "mi":
                        packet[30] ^= 0x80
                    elif mutation == "kn":
                        packet[pos + 7] ^= 0x80
                    elif mutation == "an":
                        packet[pos + 1] ^= 0x40
                    elif mutation == "key":
                        output = BUFFER()
                        key = bytes(b ^ 0xff for b in pair.a.key())
                        size = pair.a.lib.wrap(pair.a.ctx, key, len(key), output)
                        assert size == 24
                        packet[pos + 8:pos + 32] = bytes(output[:size])
                    if mutation == "bad_icv":
                        packet = bad_icv(packet)
                    else:
                        packet = signed(pair.a, packet)
                    result = pair.b.receive(bytes(packet))[0]
                    assert result == (-7 if mutation == "bad_icv" else REPLAY), (mutation, result)
                    assert pair.b.sa_snapshot() == snapshot
                    assert pair.b.value(SECURED) and not pair.b.value(ERROR)
                pair.pump()
                pair.ready()
                # SAK Use alone from a new server MI must not reopen an
                # old-key port, whether it cites the old or the new MI.
                pair.a.lib.repeat(pair.a.ctx)
                packet = bytearray(control(pair.a, pair.now))
                pos = next(pos for typ, pos in params(packet) if typ == 4)
                length = ((packet[pos + 2] & 15) << 8) | packet[pos + 3]
                removed = 4 + ((length + 3) & ~3)
                packet[16:18] = (eapol_end(packet) - 18 - removed).to_bytes(2, "big")
                del packet[pos:pos + removed]
                packet[30] ^= 0x40
                pos = next(pos for typ, pos in params(packet) if typ == 3)
                snapshot, old_mi = pair.b.sa_snapshot(), pair.b.mi(1)
                for alias in (False, True):
                    packet[42:46] = (int.from_bytes(packet[42:46], "big") + 1).to_bytes(4, "big")
                    if alias:
                        packet[pos + 4:pos + 16] = packet[30:42]
                    assert pair.b.receive(signed(pair.a, packet))[0] == 0
                    assert not pair.b.value(SECURED) and not pair.b.value(ERROR)
                    assert pair.b.mi(1) == old_mi
                    assert pair.b.sa_snapshot() == snapshot
                pair.a.close()
                pair.a = Endpoint(libraries["server"], 1, 10, cak_len)
                pair.pump()
                pair.ready()
                print(f"PASS duplicate/key-identity safety server/{client_profile} CAK={cak_len}: PN and replay state retained", flush=True)
            finally:
                pair.close()


class Group:
    """One LAN: deliver the same MKPDU to every other attached station."""
    def __init__(self, libraries, limit, cak_len):
        self.libs, self.limit, self.cak_len = libraries, limit, cak_len
        self.nodes = []
        self.now = 1

    def add(self, identity, priority=100, profile="full"):
        node = Endpoint(self.libs[f"{profile}-{self.limit}"], identity, priority, self.cak_len)
        self.nodes.append(node)
        return node

    def remove(self, node):
        self.nodes.remove(node)
        node.close()

    def close(self):
        for node in self.nodes:
            node.close()

    def pump(self, steps=60, drop=None):
        for _ in range(steps):
            self.now += 100
            for node in self.nodes:
                assert node.lib.tick(node.ctx, self.now) == 0, (self.now, node.identity)
            for sender in self.nodes:
                buf = BUFFER()
                size = sender.lib.control(sender.ctx, buf, len(buf), self.now)
                if size == NOT_READY:
                    continue
                assert 0 < size <= 512, (self.now, sender.identity, size)
                packet = bytes(buf[:size])
                for peer in self.nodes:
                    if peer is sender or (drop and drop(sender, peer, packet)):
                        continue
                    result = peer.receive(packet)[0]
                    assert result == 0, (self.now, sender.identity, peer.identity, result,
                                         list(params(packet)))
            assert not any(n.value(ERROR) for n in self.nodes)

    def ready(self, server):
        for n in self.nodes:
            state = [n.value(f) for f in (LIVE, TOTAL, SERVER, SECURED, CONFIRMED, OLD)]
            count = len(self.nodes) - 1
            assert state == [count, count, n is server, 1, 1, 0], (self.now, n.identity, state)
            assert n.mi(1) == server.mi() and n.key() == server.key()
            assert n.value(KN) == server.value(KN) and n.value(AN) == server.value(AN)
        for sender in self.nodes:
            plain, protected = sender.protect(0)
            for peer in self.nodes:
                if peer is not sender:
                    result, decoded = peer.receive(protected)
                    assert decoded == plain, (sender.identity, peer.identity, result)
                    assert peer.receive(protected)[0] == REPLAY

def group_interop(libs):
    for cak in (16, 32):
        for count, server_only in ((2, False), (2, True), (3, False), (16, False)):
            group = Group(libs, count, cak)
            try:
                # The lowest SCI wins equal priorities, independent of input order.
                nodes = [group.add(i, 100, "client" if server_only else "full")
                         for i in range(count + 1, 1, -1)]
                a = group.add(1, 90 if server_only else 100, "server" if server_only else "full")
                group.pump()
                group.ready(a)
                # The largest list spans 256 bytes (the high length nibble matters).
                a.lib.repeat(a.ctx)
                pkt = control(a, group.now)
                pos = next(i for kind, i in params(pkt) if kind == 1)
                assert int.from_bytes(pkt[pos+2:pos+4], "big") & 4095 == count * 16
                assert {pkt[x:x+12] for x in range(pos+4, pos+4+16*count, 16)} == {n.mi() for n in nodes}
                # Induce rekey solely by a non-server's advertised LPN.
                old = a.key()
                n = nodes[0]
                n.lib.set_pn(n.ctx, 4097)
                group.pump(80)
                group.ready(a)
                assert a.key() != old
                if count < 16:
                    # Hold back one RX confirmation. No early TX, no loss
                    # of the old key, even though all other peers responded.
                    old = a.key()
                    assert a.lib.rekey(a.ctx) == 0
                    group.pump(25, lambda s, r, _: s is n and r is a)
                    assert all(p.key() == old and p.value(RX_INSTALLED) and
                               not p.value(TX_INSTALLED) for p in group.nodes)
                    n.traffic(a)
                    a.traffic(n)
                    group.pump()
                    group.ready(a)
                    assert a.key() != old
                    for _ in range(4):
                        assert a.lib.rekey(a.ctx) == 0
                        group.pump()
                        group.ready(a)
                print(f"PASS group CAK={cak} nodes={count+1} single-role={server_only}: "
                      f"election, broadcast, replay, LPN, rekey (ctx={a.value(CTX_SIZE)} B)", flush=True)
            finally:
                group.close()


def group_membership(libs):
    for cak in (16, 32):
        group = Group(libs, 2, cak)
        try:
            a, b = group.add(1), group.add(2)
            group.pump()
            group.ready(a)
            initial_key = a.key()
            c = group.add(3)
            # B only learns C's identity after receiving A's new key.
            group.pump(15, lambda s, r, _: s is c and r is b)
            group.pump()
            group.ready(a)
            assert a.key() != initial_key
            # A different authenticated station cannot displace a live peer.
            extra = Endpoint(libs["full-2"], 4, 1, cak)
            try:
                assert extra.lib.tick(extra.ctx, group.now) == 0
                packet = bytearray(control(extra, group.now))
                snapshot = a.sa_snapshot()
                assert a.receive(bad_icv(packet))[0] == -7
                assert a.receive(bytes(packet))[0] == TABLE_FULL
                packet[30:42] = b.mi()
                assert a.receive(signed(extra, packet))[0] == CONFLICT
                # Check that all TLV boundaries are validated before updating a peer.
                a.lib.repeat(a.ctx)
                fake = bytearray(control(a, group.now))
                fake[6:12] = fake[22:28] = bytes([2, 0, 0, 0, 0, b.identity])
                fake[30:42] = b.mi()
                fake[42:46] = (100000).to_bytes(4, "big")
                # Use an independently authenticated malformed list without
                # consuming B's message number or disturbing other peers.
                pos = next(i for kind, i in params(fake) if kind == 1)
                fake[pos+3] -= 1
                assert a.receive(signed(b, fake))[0] == -2
                assert a.sa_snapshot() == snapshot
                _, forged = b.protect(1)
                forged = forged[:20] + bytes([2, 0, 0, 0, 0, 4]) + forged[26:]
                assert a.receive(forged)[0] == UNKNOWN_SCI
                assert a.sa_snapshot() == snapshot
                group.pump()
            finally:
                extra.close()
            group.ready(a)
            old, previous_mi = a.key(), c.mi()
            group.remove(c)
            c = group.add(3)
            group.pump()
            group.ready(a)
            assert c.mi() != previous_mi and a.key() != old
            # Lose a member, reuse the expired slot and restart the
            # server while the next distribution is in progress.
            old = a.key()
            group.remove(c)
            group.pump(100)
            group.ready(a)
            assert a.key() != old
            d = group.add(4)
            group.pump()
            group.ready(a)
            assert a.lib.rekey(a.ctx) == 0
            group.pump(1)
            group.remove(a)
            a = group.add(1)
            group.pump(90)
            group.ready(a)
            old = a.key()
            group.remove(a)
            group.pump(100)
            group.ready(b)
            assert b.key() != old
            a = group.add(1)
            group.pump(90)
            group.ready(a)
            assert d.value(SECURED)
            print(f"PASS membership CAK={cak}: late join, capacity, conflict, timeout, "
                  "slot reuse, client/server restart, failover and return", flush=True)
        finally:
            group.close()


def group_delayed_tx(libs):
    group = Group(libs, 2, 16)
    try:
        a, b, c = [group.add(i) for i in (1, 2, 3)]
        # First data overtakes the server's TX indication on the way to C.
        group.pump(10, lambda s, r, _: s is a and r is c and a.value(TX_INSTALLED))
        assert a.value(TX_INSTALLED) and c.value(RX_INSTALLED) and not c.value(TX_INSTALLED)
        a.traffic(c)
        group.pump()
        group.ready(a)
        key = a.key()
        assert a.lib.rekey(a.ctx) == 0
        frame = BUFFER()
        size = a.lib.begin(a.ctx, frame, len(frame))
        assert size > 0
        pending = bytes(frame[:size])
        # The link may already have delivered this generation to B.
        assert b.receive(pending)[0] == 0
        candidate = b.value(KN)
        group.remove(c)
        c = group.add(3)
        assert c.lib.tick(c.ctx, group.now) == 0
        assert a.receive(control(c, group.now))[0] == 0
        assert a.lib.complete(a.ctx, group.now) == 0
        assert a.key() == key and not a.value(ERROR)
        group.pump(100)
        group.ready(a)
        assert a.value(KN) > candidate and a.key() != key
        # A non-winning station can sign MKPDUs but cannot replace the key.
        a.lib.repeat(a.ctx)
        packet = bytearray(control(a, group.now))
        packet[6:12] = packet[22:28] = bytes([2, 0, 0, 0, 0, 2])
        packet[30:42] = b.mi()
        packet[42:46] = (100000).to_bytes(4, "big")
        pos = next(i for kind, i in params(packet) if kind == 4)
        packet[pos+4:pos+8] = (500).to_bytes(4, "big")
        new_key = bytes(x ^ 0xff for x in a.key())
        assert a.lib.wrap(a.ctx, new_key, 16, frame) == 24
        packet[pos+8:pos+32] = bytes(frame[:24])
        snapshot = c.sa_snapshot()
        assert c.receive(signed(b, packet))[0] == 0
        assert c.mi(1) == a.mi() and c.sa_snapshot() == snapshot
        assert c.value(KN) == a.value(KN)
        print("PASS delayed control completion during restart, non-winner distribution ignored", flush=True)
    finally:
        group.close()

    group = Group(libs, 2, 32)
    try:
        a = group.add(1, 90, "server")
        b, c = [group.add(i, 110, "client") for i in (2, 3)]
        group.pump()
        group.ready(a)
        group.remove(a)
        group.pump(100)
        assert not any(n.value(SERVER) or n.value(SECURED) for n in (b, c))
        a = group.add(1, 90, "server")
        group.pump()
        group.ready(a)
        print("PASS clients wait for a capable Key Server and recover on return", flush=True)
    finally:
        group.close()


def static_rx(libs):
    for limit in (1, 2):
        lib = libs["default" if limit == 1 else "full-2"]
        a, b, c, d = nodes = [Endpoint(lib, i, 100, 16) for i in range(1, 5)]
        try:
            def setup(n, ids):
                return lib.static(n.ctx, n.identity, bytes(ids), len(ids))
            assert setup(a, [1]) == CONFLICT
            assert setup(a, [2] * (limit + 1)) == TABLE_FULL
            for n in nodes[1:]:
                assert setup(n, [1]) == 0
            if limit == 1:
                assert setup(a, []) == 0
                _, forged = d.protect(1)
                assert a.receive(forged[:-1] + bytes([forged[-1] ^ 1]))[0] == -7
                b.traffic(a)
                assert a.receive(forged)[0] == UNKNOWN_SCI
            else:
                assert setup(a, []) == -1
                assert setup(a, [2, 2]) == CONFLICT
                assert setup(a, [2, 3]) == 0
                p1, f1 = b.protect(1)
                p2, f2 = c.protect(1)
                assert f1[16:20] == f2[16:20] == b"\0\0\0\1"
                snapshot = a.sa_snapshot()
                assert a.receive(d.protect(1)[1])[0] == UNKNOWN_SCI
                assert a.sa_snapshot() == snapshot
                lib.set_pn(b.ctx, 1000)
                b.traffic(a)
                assert a.receive(f1)[0] == REPLAY
                assert a.receive(f2) == (len(p2), p2)
                assert a.receive(f2)[0] == REPLAY
                c.traffic(a)
                a.traffic(b)
            print(f"PASS static MAX_PEERS={limit}: SCI admission, authentication, separate replay", flush=True)
        finally:
            for n in nodes:
                n.close()


def timed_rekey(libs):
    """Drive the production tick and actual MKPDUs; no sleeps or injected clock fields."""
    for label, seconds, cak_len in (("default", 600, 16), ("timed", 5, 32)):
        pair = Pair(libs[label], libs["client"], cak_len)
        try:
            if label == "timed":
                pair.now = 2**32 - 1500  # tick wraps inside the first SAK lifetime
            a, b = pair.a, pair.b
            for _ in range(30):
                pair.pump(1)
                if a.value(TX_INSTALLED):
                    break
            assert a.value(TX_INSTALLED) and a.value(SERVER)
            for cycle in range(2):
                kn, key = a.value(KN), a.key()
                pair.pump(seconds * 10 - 1)
                pair.now += 99
                assert a.lib.tick(a.ctx, pair.now) == 0
                assert a.value(KN) == kn and a.key() == key and a.value(CONFIRMED)
                if cycle == 1 and label == "timed":
                    a.lib.set_pn(a.ctx, 4096)  # PN and time expire on the same tick
                pair.now += 1
                assert a.lib.tick(a.ctx, pair.now) == 0
                packet = control(a, pair.now)
                assert sum(typ == 4 for typ, _ in params(packet)) == 1
                assert b.receive(packet)[0] == 0
                assert a.value(KN) == kn + 1 and a.key() != key
            pair.pump(10)
            pair.ready()
            print(f"PASS timed rekey: {label}, {seconds}s, two exact idle deadlines, CAK={cak_len}", flush=True)
        finally:
            pair.close()

    # An elected client with timed support must follow the server's policy.
    pair = Pair(libs["pn-only"], libs["default"], 16)
    try:
        pair.pump(10)
        pair.ready()
        kn = pair.a.value(KN)
        pair.pump(6100)
        assert pair.a.value(KN) == pair.b.value(KN) == kn
        pair.a.lib.set_pn(pair.a.ctx, 4096)
        pair.pump(10)
        pair.ready()
        assert pair.a.value(KN) == kn + 1
        print("PASS timeout=0: no idle rekey, PN trigger retained, client follows server", flush=True)
    finally:
        pair.close()

    # A PN-driven rotation restarts the time budget. Hold the outgoing
    # distribution in the driver to distinguish TX completion from build time.
    pair = Pair(libs["timed"], libs["full"], 16)
    try:
        a, b = pair.a, pair.b
        pair.pump(20)
        pair.ready()
        kn = a.value(KN)
        a.lib.set_pn(a.ctx, 4096)
        assert a.lib.tick(a.ctx, pair.now) == 0
        buf = BUFFER()
        size = a.lib.begin(a.ctx, buf, len(buf))
        assert size > 0
        pair.now += 500
        assert b.lib.tick(b.ctx, pair.now) == 0
        assert a.lib.complete(a.ctx, pair.now) == 0
        assert b.receive(bytes(buf[:size])) == (0, b"")
        pair.pump(49)
        assert a.value(KN) == kn + 1
        pair.pump(1)
        assert a.value(KN) == kn + 2
        pair.pump(10)
        pair.ready()
        print("PASS PN rekey resets the timer on delayed TX activation", flush=True)
    finally:
        pair.close()

    group = Group(libs, 2, 32)
    try:
        a, b, c = [group.add(i, i * 10, "timed") for i in (1, 2, 3)]
        group.pump(10)
        group.ready(a)
        kn, old = a.value(KN), a.key()
        # Stall one RX confirmation, without expiring the peer. The five
        # seconds start when TX changes, not on RX installation.
        group.pump(35)  # let the normal hellos through before the rekey
        group.pump(15, lambda s, r, _: s is c and r is a)
        assert a.value(KN) == kn + 1 and a.value(RX_INSTALLED) and a.key() == old
        for _ in range(30):
            group.pump(1)
            if a.key() != old:
                break
        assert a.key() != old and a.value(KN) == kn + 1 and a.value(LIVE) == 2
        group.pump(49)
        group.ready(a)
        assert a.value(KN) == kn + 1
        group.pump(1)
        assert a.value(KN) == kn + 2
        group.pump(10)
        group.ready(a)
        print("PASS timed group rekey: RX-only delay, TX switch, next deadline", flush=True)

        # C has installed the next RX key but misses the server's TX hello.
        # The old RX key must stay installed even after the timer expires.
        kn = a.value(KN)

        def hold_tx_notice(sender, receiver, packet):
            return (sender is a and receiver is c and a.value(KN) != kn
                    and a.value(TX_INSTALLED))

        for _ in range(60):
            group.pump(1, hold_tx_notice)
            if a.value(KN) != kn and a.value(TX_INSTALLED):
                break
        assert a.value(KN) == kn + 1 and a.value(OLD)
        group.pump(51, hold_tx_notice)
        assert a.value(KN) == kn + 1 and a.value(OLD) and a.value(LIVE) == 2
        c.traffic(a)
        a.lib.repeat(a.ctx)  # retransmit immediately, before the peer times out
        group.pump(10)
        group.ready(a)
        assert a.value(KN) == kn + 2
        print("PASS expired timer deferred through overlap, then retried once", flush=True)
    finally:
        group.close()


def main():
    with tempfile.TemporaryDirectory(prefix="macsec-role-matrix-") as directory:
        build = Path(directory)
        unit_matrix(build)
        libraries = compile_profiles(build)
        timed_rekey(libraries)
        interop(libraries)
        lpn_only_rekey(libraries)
        old_slot_rekey(libraries)
        server_restart(libraries)
        restart_during_rekey(libraries)
        duplicate_key_safety(libraries)
        static_rx(libraries)
        group_interop(libraries)
        group_membership(libraries)
        group_delayed_tx(libraries)
    print("ALL ROLE MATRIX TESTS PASSED")


if __name__ == "__main__":
    main()
