"""What pair-setup needs besides SRP: HKDF-SHA512, ChaCha20-Poly1305 and
Ed25519 signing. a-Shell's Python ships `cryptography`; when it is missing
(or fails) the same functions are done in pure Python (RFC 8439, RFC 8032),
slower but plenty for one pairing. `BACKEND` says which one is in use."""

import hashlib
import hmac
import struct

try:  # a-Shell's Python includes cryptography (OpenSSL's bindings)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization
    BACKEND = "cryptography"
except Exception:  # pragma: no cover - exercised by the tests through the pure functions
    Ed25519PrivateKey = ChaCha20Poly1305 = serialization = None
    BACKEND = "pure Python"


def hkdf_sha512(ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


# --- ChaCha20-Poly1305 (RFC 8439), pure Python --------------------------------

_M32 = 0xFFFFFFFF


def _chacha_block(key, counter, nonce):
    def rotl(v, n):
        return ((v << n) & _M32) | (v >> (32 - n))

    state = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) \
        + [counter] + list(struct.unpack("<3I", nonce))
    x = state[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & _M32; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & _M32; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & _M32; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & _M32; x[b] = rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + state[i]) & _M32 for i in range(16)])


def _chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        acc = (acc + int.from_bytes(chunk + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_tag(key, nonce, aad, ct):
    otk = _chacha_block(key, 0, nonce)[:32]
    pad = lambda b: b"\0" * (-len(b) % 16)
    mac = aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct))
    return _poly1305(otk, mac)


def pure_chacha_encrypt(key, nonce, plain, aad=b""):
    ct = _chacha_xor(key, 1, nonce, plain)
    return ct + _aead_tag(key, nonce, aad, ct)


def pure_chacha_decrypt(key, nonce, sealed, aad=b""):
    if len(sealed) < 16:
        raise ValueError("sealed data too short")
    ct, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(tag, _aead_tag(key, nonce, aad, ct)):
        raise ValueError("authentication failed")
    return _chacha_xor(key, 1, nonce, ct)


def chacha_encrypt(key, nonce, plain, aad=b""):
    if ChaCha20Poly1305 is not None:
        return ChaCha20Poly1305(key).encrypt(nonce, plain, aad)
    return pure_chacha_encrypt(key, nonce, plain, aad)


def chacha_decrypt(key, nonce, sealed, aad=b""):
    if ChaCha20Poly1305 is not None:
        try:
            return ChaCha20Poly1305(key).decrypt(nonce, sealed, aad)
        except Exception as e:
            raise ValueError("authentication failed") from e
    return pure_chacha_decrypt(key, nonce, sealed, aad)


# --- Ed25519 (RFC 8032), pure Python ------------------------------------------

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P:
        x = x * _I % _P
    if (x * x - xx) % _P:
        raise ValueError("not on the curve")
    if x & 1 != sign:
        x = _P - x
    return x


_GY = 4 * pow(5, _P - 2, _P) % _P
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % _P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _compress(p):
    zi = pow(p[2], _P - 2, _P)
    x, y = p[0] * zi % _P, p[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def pure_ed25519_public(seed):
    a, _ = _expand(seed)
    return _compress(_mul(a, _G))


def pure_ed25519_sign(seed, msg):
    a, prefix = _expand(seed)
    public = _compress(_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    big_r = _compress(_mul(r, _G))
    h = int.from_bytes(hashlib.sha512(big_r + public + msg).digest(), "little") % _L
    return big_r + ((r + h * a) % _L).to_bytes(32, "little")


def ed25519_public(seed):
    if Ed25519PrivateKey is not None:
        key = Ed25519PrivateKey.from_private_bytes(seed)
        return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pure_ed25519_public(seed)


def ed25519_sign(seed, msg):
    if Ed25519PrivateKey is not None:
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    return pure_ed25519_sign(seed, msg)
