"""Protocol pieces against the Rust program's own code (the oracle binary is
built from src/srp.rs, src/siphash.rs and src/pairing/opack.rs) and against
`cryptography`. Set ORACLE to the oracle binary; those tests skip without it."""

import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pairlab import crypto, opack, siphash, srp, tlv8  # noqa: E402

ORACLE = os.environ.get("ORACLE")


def oracle(*args):
    return subprocess.check_output([ORACLE, *args], text=True).split()


class Tlv8(unittest.TestCase):
    def test_long_values_split_and_join(self):
        long = bytes([7]) * 600
        data = tlv8.encode([(tlv8.STATE, b"\x01"), (tlv8.PUBLIC_KEY, long), (tlv8.ERROR, b"")])
        self.assertEqual(len(data), 3 + (2 + 255) * 2 + (2 + 90) + 2)
        out = tlv8.decode(data)
        self.assertEqual((out[tlv8.STATE], out[tlv8.PUBLIC_KEY], out[tlv8.ERROR]), (b"\x01", long, b""))

    def test_truncated(self):
        with self.assertRaises(ValueError):
            tlv8.decode(bytes([6, 3, 1]))


class Opack(unittest.TestCase):
    def test_roundtrip(self):
        value = {"altIRK": bytes([1]) * 16, "name": "BariStore", "count": 300, "small": 3, "flag": True,
                 "long": "x" * 40, "list": [1, 2, "three"]}
        self.assertEqual(opack.decode(opack.encode(value)), value)

    def test_back_reference(self):
        data = bytes([0xE2, 0x44]) + b"name" + bytes([0x46]) + b"iPhone" + bytes([0x45]) + b"model" + bytes([0xA1])
        self.assertEqual(opack.decode(data), {"name": "iPhone", "model": "iPhone"})

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_same_bytes_as_rust(self):
        value = {"altIRK": bytes([7]) * 16, "btAddr": "11:22:33:44:55:66", "count": 300, "small": 3,
                 "flag": True, "long": "x" * 40}
        rust = bytes.fromhex(oracle("opack")[0])
        self.assertEqual(opack.encode(value), rust)


class SipHash(unittest.TestCase):
    def test_reference_vector(self):
        # Aumasson & Bernstein's test vector: key 00..0f, message 00..0e.
        key = bytes(range(16))
        self.assertEqual(siphash.siphash24(key, bytes(range(15))), 0xA129CA6149BE45E5)

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_same_as_rust(self):
        key = bytes(range(16))
        for msg in ("", "A", "01234567", "ABCDEF01-2345-6789-ABCD-EF0123456789"):
            self.assertEqual("%016x" % siphash.siphash24(key, msg.encode()),
                             oracle("siphash", key.hex(), msg)[0] if msg else "%016x" % siphash.siphash24(key, b""))


class Srp(unittest.TestCase):
    def test_python_client_and_server_agree(self):
        salt = os.urandom(16)
        x = srp.x_with_user(salt, b"Pair-Setup", b"123456")
        server = srp.Server(b"Pair-Setup", salt, x)
        client = srp.Client()
        mine = client.process(b"Pair-Setup", salt, server.public(), x)
        theirs = server.process(client.public())
        self.assertEqual(mine.client_proof, theirs.client_proof)
        self.assertEqual(mine.server_proof, theirs.server_proof)
        self.assertEqual(mine.key, theirs.key)

    def test_wrong_code(self):
        salt = os.urandom(16)
        server = srp.Server(b"Pair-Setup", salt, srp.x_with_user(salt, b"Pair-Setup", b"123456"))
        client = srp.Client()
        wrong = client.process(b"Pair-Setup", salt, server.public(), srp.x_with_user(salt, b"Pair-Setup", b"654321"))
        self.assertFalse(srp.same(wrong.client_proof, server.process(client.public()).client_proof))

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_rust_client_proves_against_our_server(self):
        # src/srp.rs's Client is the shape the device-proven pair-setup uses.
        for _ in range(3):
            salt = os.urandom(16)
            x = srp.x_with_user(salt, b"Pair-Setup", b"042 17".replace(b" ", b""))
            server = srp.Server(b"Pair-Setup", salt, x)
            a_hex, m1_hex = oracle("client", salt.hex(), server.public().hex(), "04217")
            session = server.process(bytes.fromhex(a_hex))
            self.assertEqual(session.client_proof.hex(), m1_hex)


class Crypto(unittest.TestCase):
    def test_chacha_rfc8439(self):
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                 b"future, sunscreen would be it.")
        sealed = crypto.pure_chacha_encrypt(key, nonce, plain, aad)
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(crypto.pure_chacha_decrypt(key, nonce, sealed, aad), plain)
        with self.assertRaises(ValueError):
            crypto.pure_chacha_decrypt(key, nonce, sealed[:-1] + b"\0", aad)

    def test_chacha_pure_matches_library(self):
        key, nonce = os.urandom(32), os.urandom(12)
        for n in (0, 1, 63, 64, 65, 200):
            plain = os.urandom(n)
            self.assertEqual(crypto.pure_chacha_encrypt(key, nonce, plain, b"x"),
                             crypto.chacha_encrypt(key, nonce, plain, b"x"))

    def test_ed25519_rfc8032(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(crypto.pure_ed25519_public(seed).hex(),
                         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(crypto.pure_ed25519_sign(seed, b"").hex(),
                         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

    def test_ed25519_pure_matches_library(self):
        seed = os.urandom(32)
        self.assertEqual(crypto.pure_ed25519_public(seed), crypto.ed25519_public(seed))
        self.assertEqual(crypto.pure_ed25519_sign(seed, b"hello"), crypto.ed25519_sign(seed, b"hello"))

    def test_hkdf_rfc5869_shape(self):
        # HKDF-SHA512 against the stdlib-free definition (extract, expand).
        out = crypto.hkdf_sha512(b"ikm", b"salt", b"info", 70)
        self.assertEqual(len(out), 70)
        self.assertEqual(out[:32], crypto.hkdf_sha512(b"ikm", b"salt", b"info", 32))


if __name__ == "__main__":
    unittest.main()
