"""SRP-6a server for Apple pair-setup: the 3072-bit RFC 5054 group, SHA-512,
user "Pair-Setup". Conventions as src/srp.rs (device-proven): k = H(N | PAD(g)),
u = H(PAD(A) | PAD(B)), K = H(S), M1 = H(H(N) xor H(g) | H(I) | s | A | B | K)
with g and the numbers as minimal bytes, M2 = H(A | M1 | K)."""

import hashlib
import hmac
import os

N = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)
G = 5
LEN = 384


def _h(*parts):
    h = hashlib.sha512()
    for p in parts:
        h.update(p)
    return h.digest()


def _bytes(v):
    return v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")


def _pad(v):
    return v.to_bytes(LEN, "big")


def x_with_user(salt, user, password):
    return int.from_bytes(_h(salt, _h(user, b":", password)), "big")


class Session:
    def __init__(self, key, client_proof, server_proof):
        self.key = key
        self.client_proof = client_proof
        self.server_proof = server_proof


class Server:
    def __init__(self, user, salt, x):
        self.user = user
        self.salt = salt
        self.v = pow(G, x, N)
        k = int.from_bytes(_h(_bytes(N), _pad(G)), "big")
        while True:
            self.b = int.from_bytes(os.urandom(32), "big")
            self.big_b = (k * self.v + pow(G, self.b, N)) % N
            # Apple's side expects B to fill the whole group width.
            if len(_bytes(self.big_b)) == LEN:
                break

    def public(self):
        return _bytes(self.big_b)

    def process(self, client_public):
        a = int.from_bytes(client_public, "big")
        if a % N == 0:
            raise ValueError("invalid SRP client public value")
        u = int.from_bytes(_h(_pad(a), _pad(self.big_b)), "big")
        s = pow(a * pow(self.v, u, N) % N, self.b, N)
        key = _h(_bytes(s))
        xor = bytes(p ^ q for p, q in zip(_h(_bytes(N)), _h(_bytes(G))))
        m1 = _h(xor, _h(self.user), self.salt, _bytes(a), _bytes(self.big_b), key)
        m2 = _h(_bytes(a), m1, key)
        return Session(key, m1, m2)


class Client:
    """The device's side, for the tests only."""

    def __init__(self, a=None):
        self.a = a if a is not None else int.from_bytes(os.urandom(32), "big")
        self.big_a = pow(G, self.a, N)

    def public(self):
        return _pad(self.big_a)

    def process(self, user, salt, server_public, x):
        big_b = int.from_bytes(server_public, "big")
        k = int.from_bytes(_h(_bytes(N), _pad(G)), "big")
        u = int.from_bytes(_h(_pad(self.big_a), _pad(big_b)), "big")
        base = (big_b + N - k * pow(G, x, N) % N) % N
        s = pow(base, self.a + u * x, N)
        key = _h(_bytes(s))
        xor = bytes(p ^ q for p, q in zip(_h(_bytes(N)), _h(_bytes(G))))
        m1 = _h(xor, _h(user), salt, _bytes(self.big_a), server_public, key)
        return Session(key, m1, _h(_bytes(self.big_a), m1, key))


def same(a, b):
    return hmac.compare_digest(bytes(a), bytes(b))
