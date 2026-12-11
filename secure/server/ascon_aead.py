"""
Pure-Python Ascon-AEAD128 (same algorithm as ascon-c 'asconaead128': Ascon-128a core,
16-byte key, 16-byte nonce, 16-byte tag). Used by the update server and the PC
self-test client. Bit-exact with the C code running on the ESP32 (verified by
test_ascon_vs_c.py against the reference C implementation).
"""
M = 0xFFFFFFFFFFFFFFFF
IV = 1 | (12 << 16) | (8 << 20) | (128 << 24) | (16 << 40)
RC12 = (0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b)
RC8 = RC12[4:]
KEY_BYTES = NONCE_BYTES = TAG_BYTES = 16


def _perm(x0, x1, x2, x3, x4, rcs):
    for c in rcs:
        x2 ^= c
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = x0 ^ ((x1 ^ M) & x2)
        t1 = x1 ^ ((x2 ^ M) & x3)
        t2 = x2 ^ ((x3 ^ M) & x4)
        t3 = x3 ^ ((x4 ^ M) & x0)
        t4 = x4 ^ ((x0 ^ M) & x1)
        t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 ^= M
        x0 = t0 ^ (((t0 >> 19) | (t0 << 45)) & M) ^ (((t0 >> 28) | (t0 << 36)) & M)
        x1 = t1 ^ (((t1 >> 61) | (t1 << 3)) & M) ^ (((t1 >> 39) | (t1 << 25)) & M)
        x2 = t2 ^ (((t2 >> 1) | (t2 << 63)) & M) ^ (((t2 >> 6) | (t2 << 58)) & M)
        x3 = t3 ^ (((t3 >> 10) | (t3 << 54)) & M) ^ (((t3 >> 17) | (t3 << 47)) & M)
        x4 = t4 ^ (((t4 >> 7) | (t4 << 57)) & M) ^ (((t4 >> 41) | (t4 << 23)) & M)
    return x0, x1, x2, x3, x4


def _ld(b):
    return int.from_bytes(b, "little")


def _init(key, nonce, ad):
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("Ascon-AEAD128 needs a 16-byte key and a 16-byte nonce")
    k0, k1, n0, n1 = _ld(key[:8]), _ld(key[8:]), _ld(nonce[:8]), _ld(nonce[8:])
    x0, x1, x2, x3, x4 = _perm(IV, k0, k1, n0, n1, RC12)
    x3 ^= k0; x4 ^= k1
    n = len(ad)
    if n:
        o = 0
        while n - o >= 16:
            x0 ^= _ld(ad[o:o + 8]); x1 ^= _ld(ad[o + 8:o + 16])
            x0, x1, x2, x3, x4 = _perm(x0, x1, x2, x3, x4, RC8)
            o += 16
        r = n - o
        if r >= 8:
            x0 ^= _ld(ad[o:o + 8]); x1 ^= _ld(ad[o + 8:n]) ^ (1 << (8 * (r - 8)))
        else:
            x0 ^= _ld(ad[o:n]) ^ (1 << (8 * r))
        x0, x1, x2, x3, x4 = _perm(x0, x1, x2, x3, x4, RC8)
    x4 ^= 1 << 63
    return k0, k1, x0, x1, x2, x3, x4


def _final(k0, k1, x0, x1, x2, x3, x4):
    x2 ^= k0; x3 ^= k1
    x0, x1, x2, x3, x4 = _perm(x0, x1, x2, x3, x4, RC12)
    x3 ^= k0; x4 ^= k1
    return x3.to_bytes(8, "little") + x4.to_bytes(8, "little")


def encrypt(key, nonce, ad, plaintext):
    """Return ciphertext || 16-byte tag."""
    k0, k1, x0, x1, x2, x3, x4 = _init(key, nonce, ad)
    out = bytearray()
    n = len(plaintext)
    o = 0
    while n - o >= 16:
        x0 ^= _ld(plaintext[o:o + 8]); x1 ^= _ld(plaintext[o + 8:o + 16])
        out += x0.to_bytes(8, "little") + x1.to_bytes(8, "little")
        x0, x1, x2, x3, x4 = _perm(x0, x1, x2, x3, x4, RC8)
        o += 16
    r = n - o
    if r >= 8:
        x0 ^= _ld(plaintext[o:o + 8]); x1 ^= _ld(plaintext[o + 8:n])
        out += x0.to_bytes(8, "little") + x1.to_bytes(8, "little")[:r - 8]
        x1 ^= 1 << (8 * (r - 8))
    else:
        x0 ^= _ld(plaintext[o:n])
        out += x0.to_bytes(8, "little")[:r]
        x0 ^= 1 << (8 * r)
    return bytes(out) + _final(k0, k1, x0, x1, x2, x3, x4)


class InvalidTag(Exception):
    pass


def decrypt(key, nonce, ad, ct_and_tag):
    """Return plaintext, raise InvalidTag if authentication fails."""
    if len(ct_and_tag) < 16:
        raise InvalidTag("too short")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    k0, k1, x0, x1, x2, x3, x4 = _init(key, nonce, ad)
    out = bytearray()
    n = len(ct)
    o = 0
    while n - o >= 16:
        c0, c1 = _ld(ct[o:o + 8]), _ld(ct[o + 8:o + 16])
        out += (x0 ^ c0).to_bytes(8, "little") + (x1 ^ c1).to_bytes(8, "little")
        x0, x1 = c0, c1
        x0, x1, x2, x3, x4 = _perm(x0, x1, x2, x3, x4, RC8)
        o += 16
    r = n - o
    if r >= 8:
        c0, c1 = _ld(ct[o:o + 8]), _ld(ct[o + 8:n])
        out += (x0 ^ c0).to_bytes(8, "little") + (x1 ^ c1).to_bytes(8, "little")[:r - 8]
        x0 = c0
        x1 = (x1 & ~((1 << (8 * (r - 8))) - 1) & M) | c1
        x1 ^= 1 << (8 * (r - 8))
    else:
        c0 = _ld(ct[o:n])
        out += (x0 ^ c0).to_bytes(8, "little")[:r]
        x0 = (x0 & ~((1 << (8 * r)) - 1) & M) | c0
        x0 ^= 1 << (8 * r)
    calc = _final(k0, k1, x0, x1, x2, x3, x4)
    d = 0
    for a, b in zip(calc, tag):
        d |= a ^ b
    if d:
        raise InvalidTag("Ascon tag mismatch")
    return bytes(out)
