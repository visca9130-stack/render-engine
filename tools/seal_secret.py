"""Seals a value for a GitHub Actions secret (libsodium sealed box), with no extra packages.

Usage: python -I tools/seal_secret.py <repo public key, base64> <file holding the secret value>
Prints the base64 encrypted_value for PUT /repos/{owner}/{repo}/actions/secrets/{name}.
Run with --selftest to check the maths against published test vectors.
"""
import base64
import hashlib
import os
import sys

M = 0xFFFFFFFF
P = 2**255 - 19


def x25519(k: bytes, u: bytes) -> bytes:
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    n = int.from_bytes(kb, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P; aa = a * a % P
        b = (x2 - z2) % P; bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P
        da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def _rotl(v, c):
    return ((v << c) & M) | (v >> (32 - c))


def _rounds(x):
    def qr(a, b, c, d):
        x[b] ^= _rotl((x[a] + x[d]) & M, 7)
        x[c] ^= _rotl((x[b] + x[a]) & M, 9)
        x[d] ^= _rotl((x[c] + x[b]) & M, 13)
        x[a] ^= _rotl((x[d] + x[c]) & M, 18)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
        qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)


def _state(key: bytes, inp: bytes):
    k = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    n = [int.from_bytes(inp[i:i + 4], "little") for i in range(0, 16, 4)]
    return [0x61707865, k[0], k[1], k[2], k[3], 0x3320646E, n[0], n[1],
            n[2], n[3], 0x79622D32, k[4], k[5], k[6], k[7], 0x6B206574]


def hsalsa20(key: bytes, n16: bytes) -> bytes:
    x = _state(key, n16)
    _rounds(x)
    return b"".join(x[i].to_bytes(4, "little") for i in (0, 5, 10, 15, 6, 7, 8, 9))


def salsa20_stream(key: bytes, n8: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        init = _state(key, n8 + ctr.to_bytes(8, "little"))
        x = list(init)
        _rounds(x)
        out += b"".join(((x[i] + init[i]) & M).to_bytes(4, "little") for i in range(16))
        ctr += 1
    return bytes(out[:length])


def poly1305(msg: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def secretbox(msg: bytes, nonce: bytes, key: bytes) -> bytes:
    sub = hsalsa20(key, nonce[:16])
    stream = salsa20_stream(sub, nonce[16:], 32 + len(msg))
    ct = bytes(a ^ b for a, b in zip(msg, stream[32:]))
    return poly1305(ct, stream[:32]) + ct


def sealed_box(msg: bytes, pk: bytes) -> bytes:
    esk = os.urandom(32)
    epk = x25519(esk, (9).to_bytes(32, "little"))
    k = hsalsa20(x25519(esk, pk), bytes(16))
    nonce = hashlib.blake2b(epk + pk, digest_size=24).digest()
    return epk + secretbox(msg, nonce, k)


def selftest():
    h = bytes.fromhex
    # RFC 7748 section 6.1 (Alice and Bob)
    a_sk = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_pk = h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared = x25519(a_sk, b_pk)
    assert shared.hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", "x25519"
    assert x25519(a_sk, (9).to_bytes(32, "little")).hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "x25519 base"
    # NaCl tests/core1.c: firstkey = HSalsa20(shared, 0)
    assert hsalsa20(shared, bytes(16)).hex() == \
        "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389", "hsalsa20"
    # RFC 8439 section 2.5.2
    tag = poly1305(b"Cryptographic Forum Research Group",
                   h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
    assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9", "poly1305"
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        sys.exit(0)
    selftest_quiet = selftest  # always check before sealing
    selftest_quiet()
    pk = base64.b64decode(sys.argv[1])
    value = open(sys.argv[2], "rb").read()
    print(base64.b64encode(sealed_box(value, pk)).decode())
