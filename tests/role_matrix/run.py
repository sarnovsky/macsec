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
        for rom in (0, 1):
            for fewer in (0, 1):
                dest = build / f"unit-{name}-{rom}-{fewer}"
                s, c = PROFILES[name]
                run(["make", "-C", "examples/unit_tests", "-j4", f"CC={shlex.join(CC)}",
                     f"BUILD_DIR={dest}", f"MACSEC_MKA_SERVER_SUPPORT={s}",
                     f"MACSEC_MKA_CLIENT_SUPPORT={c}", f"MATH_AES_ROM_TABLES={rom}",
                     f"MATH_AES_FEWER_TABLES={fewer}", "MACSEC_DEBUG_LEVEL=1",
                     "CFLAGS=-std=c99 -Wall -Wextra -Werror -O2 -MMD -MP"])
                output = run([dest / "macsec_tests"])
                if "ALL TESTS OK" not in output:
                    raise AssertionError(output)
                print(f"PASS unit {name}: ROM={rom} FEWER={fewer}", flush=True)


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
                          "macsec_mka_write_distributed_sak", "macsec_check_mka_pn_lifetime",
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
        plain = bytes([2, 0, 0, 0, 0, destination, 2, 0, 0, 0, 0, self.identity, 8, 0]) + bytes(range(82))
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


def params(packet):
    """Independent MKPDU parameter offsets, excluding Basic and ICV."""
    pos = 18
    basic = ((packet[pos + 2] & 15) << 8) | packet[pos + 3]
    pos += 4 + ((basic + 3) & ~3)
    end = 18 + int.from_bytes(packet[16:18], "big") - 16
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
    assert endpoint.lib.sign(endpoint.ctx, output, len(packet)) == 0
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
                    packet = packet[:-1] + bytes([packet[-1] ^ 1])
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
                        packet[-1] ^= 1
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
                del packet[pos:pos + 4 + ((length + 3) & ~3)]
                packet[16:18] = (len(packet) - 18).to_bytes(2, "big")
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


def main():
    with tempfile.TemporaryDirectory(prefix="macsec-role-matrix-") as directory:
        build = Path(directory)
        unit_matrix(build)
        libraries = compile_profiles(build)
        interop(libraries)
        lpn_only_rekey(libraries)
        old_slot_rekey(libraries)
        server_restart(libraries)
        restart_during_rekey(libraries)
        duplicate_key_safety(libraries)
    print("ALL ROLE MATRIX TESTS PASSED")


if __name__ == "__main__":
    main()
