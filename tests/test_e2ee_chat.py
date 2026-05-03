"""
Tests for the E2EE Chat — crypto primitives, Double Ratchet, X3DH session.
"""

from __future__ import annotations

import os
import unittest
import pytest

from cryptography.exceptions import InvalidTag

from src.crypto import (
    generate_dh_keypair,
    generate_identity_keypair,
    dh,
    hkdf,
    hkdf_chain,
    encrypt,
    decrypt,
    sign,
    verify,
    pub_to_bytes,
    pub_from_bytes,
    ed_pub_to_bytes,
    ed_pub_from_bytes,
)
from src.ratchet import (
    RatchetState,
    Header,
    init_alice,
    init_bob,
    ratchet_encrypt,
    ratchet_decrypt,
)
from src.session import (
    Identity,
    PublicBundle,
    ChatSession,
    x3dh_sender,
    x3dh_receiver,
)


# ─────────────────────────────────────────────────────────────────────────────
# Crypto primitives
# ─────────────────────────────────────────────────────────────────────────────

class TestDH(unittest.TestCase):

    def test_keypair_generated(self):
        priv, pub = generate_dh_keypair()
        self.assertIsNotNone(priv)
        self.assertIsNotNone(pub)

    def test_dh_shared_secret_matches(self):
        priv_a, pub_a = generate_dh_keypair()
        priv_b, pub_b = generate_dh_keypair()
        self.assertEqual(dh(priv_a, pub_b), dh(priv_b, pub_a))

    def test_dh_output_is_32_bytes(self):
        priv_a, pub_a = generate_dh_keypair()
        priv_b, pub_b = generate_dh_keypair()
        self.assertEqual(len(dh(priv_a, pub_b)), 32)

    def test_different_pairs_different_secrets(self):
        priv_a, pub_a = generate_dh_keypair()
        priv_b, pub_b = generate_dh_keypair()
        priv_c, pub_c = generate_dh_keypair()
        self.assertNotEqual(dh(priv_a, pub_b), dh(priv_a, pub_c))

    def test_pub_serialisation_roundtrip(self):
        _, pub = generate_dh_keypair()
        raw = pub_to_bytes(pub)
        self.assertEqual(len(raw), 32)
        recovered = pub_from_bytes(raw)
        self.assertEqual(pub_to_bytes(recovered), raw)


class TestHKDF(unittest.TestCase):

    def test_output_length(self):
        out = hkdf(b"input", length=32)
        self.assertEqual(len(out), 32)

    def test_different_inputs_different_outputs(self):
        a = hkdf(b"input_a", length=32)
        b = hkdf(b"input_b", length=32)
        self.assertNotEqual(a, b)

    def test_same_inputs_same_output(self):
        a = hkdf(b"same", length=32, info=b"test")
        b = hkdf(b"same", length=32, info=b"test")
        self.assertEqual(a, b)

    def test_different_info_different_output(self):
        a = hkdf(b"key", length=32, info=b"info1")
        b = hkdf(b"key", length=32, info=b"info2")
        self.assertNotEqual(a, b)

    def test_chain_produces_two_32_byte_keys(self):
        ck, mk = hkdf_chain(b"a" * 32)
        self.assertEqual(len(ck), 32)
        self.assertEqual(len(mk), 32)

    def test_chain_outputs_differ(self):
        ck, mk = hkdf_chain(b"a" * 32)
        self.assertNotEqual(ck, mk)

    def test_chain_advances(self):
        ck1, _ = hkdf_chain(b"a" * 32)
        ck2, _ = hkdf_chain(b"a" * 32)
        self.assertEqual(ck1, ck2)  # deterministic
        ck3, _ = hkdf_chain(ck1)
        self.assertNotEqual(ck1, ck3)  # different after advance


class TestAEAD(unittest.TestCase):

    def setUp(self):
        self.key = os.urandom(32)

    def test_encrypt_decrypt_roundtrip(self):
        ct = encrypt(self.key, b"hello world")
        pt = decrypt(self.key, ct)
        self.assertEqual(pt, b"hello world")

    def test_encrypted_differs_from_plaintext(self):
        ct = encrypt(self.key, b"hello")
        self.assertNotEqual(ct, b"hello")

    def test_nonce_is_random(self):
        ct1 = encrypt(self.key, b"same")
        ct2 = encrypt(self.key, b"same")
        self.assertNotEqual(ct1, ct2)

    def test_associated_data_validated(self):
        ct = encrypt(self.key, b"msg", associated_data=b"aad")
        with self.assertRaises(InvalidTag):
            decrypt(self.key, ct, associated_data=b"wrong_aad")

    def test_wrong_key_raises(self):
        ct = encrypt(self.key, b"secret")
        wrong_key = os.urandom(32)
        with self.assertRaises(InvalidTag):
            decrypt(wrong_key, ct)

    def test_tampered_ciphertext_raises(self):
        ct = encrypt(self.key, b"secret")
        tampered = ct[:-1] + bytes([ct[-1] ^ 0xFF])
        with self.assertRaises(InvalidTag):
            decrypt(self.key, tampered)

    def test_invalid_key_length_raises(self):
        with self.assertRaises(ValueError):
            encrypt(b"short", b"msg")

    def test_empty_plaintext(self):
        ct = encrypt(self.key, b"")
        pt = decrypt(self.key, ct)
        self.assertEqual(pt, b"")

    def test_long_plaintext(self):
        msg = os.urandom(10000)
        ct = encrypt(self.key, msg)
        pt = decrypt(self.key, ct)
        self.assertEqual(pt, msg)


class TestSignatures(unittest.TestCase):

    def setUp(self):
        self.priv, self.pub = generate_identity_keypair()

    def test_sign_verify(self):
        msg = b"authenticate this"
        sig = sign(self.priv, msg)
        self.assertTrue(verify(self.pub, msg, sig))

    def test_wrong_message_fails(self):
        sig = sign(self.priv, b"correct")
        self.assertFalse(verify(self.pub, b"tampered", sig))

    def test_wrong_key_fails(self):
        _, other_pub = generate_identity_keypair()
        sig = sign(self.priv, b"msg")
        self.assertFalse(verify(other_pub, b"msg", sig))

    def test_signature_is_64_bytes(self):
        sig = sign(self.priv, b"msg")
        self.assertEqual(len(sig), 64)

    def test_ed_pub_serialisation(self):
        raw = ed_pub_to_bytes(self.pub)
        self.assertEqual(len(raw), 32)
        recovered = ed_pub_from_bytes(raw)
        self.assertEqual(ed_pub_to_bytes(recovered), raw)


# ─────────────────────────────────────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────────────────────────────────────

class TestHeader(unittest.TestCase):

    def test_roundtrip(self):
        dh_pub = os.urandom(32)
        h = Header(dh_public=dh_pub, pn=5, n=10)
        encoded = h.encode()
        decoded = Header.decode(encoded)
        self.assertEqual(decoded.dh_public, dh_pub)
        self.assertEqual(decoded.pn, 5)
        self.assertEqual(decoded.n, 10)

    def test_encoded_length(self):
        h = Header(dh_public=b"\x00" * 32, pn=0, n=0)
        self.assertEqual(len(h.encode()), 40)

    def test_decode_too_short_raises(self):
        with self.assertRaises(ValueError):
            Header.decode(b"short")


# ─────────────────────────────────────────────────────────────────────────────
# Double Ratchet
# ─────────────────────────────────────────────────────────────────────────────

def _make_ratchet_pair():
    """Return (alice_state, bob_state) for a fresh ratchet session."""
    shared = os.urandom(32)
    bob_priv, bob_pub = generate_dh_keypair()
    alice = init_alice(shared, pub_to_bytes(bob_pub))
    bob = init_bob(shared, bob_priv)
    return alice, bob


class TestRatchetBasic(unittest.TestCase):

    def setUp(self):
        self.alice, self.bob = _make_ratchet_pair()

    def test_alice_to_bob(self):
        ct = ratchet_encrypt(self.alice, b"hello bob")
        pt = ratchet_decrypt(self.bob, ct)
        self.assertEqual(pt, b"hello bob")

    def test_multiple_messages_alice_to_bob(self):
        messages = [b"msg1", b"msg2", b"msg3"]
        ciphertexts = [ratchet_encrypt(self.alice, m) for m in messages]
        for ct, expected in zip(ciphertexts, messages):
            pt = ratchet_decrypt(self.bob, ct)
            self.assertEqual(pt, expected)

    def test_reply_bob_to_alice(self):
        ct_a = ratchet_encrypt(self.alice, b"hello")
        ratchet_decrypt(self.bob, ct_a)
        ct_b = ratchet_encrypt(self.bob, b"hi alice")
        pt = ratchet_decrypt(self.alice, ct_b)
        self.assertEqual(pt, b"hi alice")

    def test_bidirectional_conversation(self):
        for i in range(5):
            msg_a = f"alice msg {i}".encode()
            ct = ratchet_encrypt(self.alice, msg_a)
            self.assertEqual(ratchet_decrypt(self.bob, ct), msg_a)

            msg_b = f"bob msg {i}".encode()
            ct = ratchet_encrypt(self.bob, msg_b)
            self.assertEqual(ratchet_decrypt(self.alice, ct), msg_b)

    def test_ciphertexts_differ(self):
        ct1 = ratchet_encrypt(self.alice, b"same message")
        ct2 = ratchet_encrypt(self.alice, b"same message")
        self.assertNotEqual(ct1, ct2)

    def test_empty_message(self):
        ct = ratchet_encrypt(self.alice, b"")
        pt = ratchet_decrypt(self.bob, ct)
        self.assertEqual(pt, b"")

    def test_unicode_message(self):
        msg = "مرحبا بالعالم 🔐".encode()
        ct = ratchet_encrypt(self.alice, msg)
        pt = ratchet_decrypt(self.bob, ct)
        self.assertEqual(pt, msg)

    def test_wrong_state_fails(self):
        ct = ratchet_encrypt(self.alice, b"secret")
        # Use a different fresh state — should fail
        alice2, bob2 = _make_ratchet_pair()
        with self.assertRaises(Exception):
            ratchet_decrypt(bob2, ct)

    def test_tampered_message_fails(self):
        ct = ratchet_encrypt(self.alice, b"secure")
        tampered = ct[:-1] + bytes([ct[-1] ^ 0xFF])
        with self.assertRaises(Exception):
            ratchet_decrypt(self.bob, tampered)


class TestRatchetForwardSecrecy(unittest.TestCase):

    def test_many_messages_forward(self):
        alice, bob = _make_ratchet_pair()
        for i in range(20):
            msg = f"message {i}".encode()
            ct = ratchet_encrypt(alice, msg)
            pt = ratchet_decrypt(bob, ct)
            self.assertEqual(pt, msg)

    def test_dh_ratchet_on_reply(self):
        """Each reply should trigger a DH ratchet step."""
        alice, bob = _make_ratchet_pair()
        old_root = alice.root_key

        ct = ratchet_encrypt(alice, b"hi")
        ratchet_decrypt(bob, ct)
        ct2 = ratchet_encrypt(bob, b"reply")
        ratchet_decrypt(alice, ct2)

        # Root key should change after DH ratchet
        self.assertNotEqual(alice.root_key, old_root)


# ─────────────────────────────────────────────────────────────────────────────
# X3DH + Session
# ─────────────────────────────────────────────────────────────────────────────

class TestX3DH(unittest.TestCase):

    def setUp(self):
        self.alice = Identity.generate("Alice")
        self.bob = Identity.generate("Bob")
        self.bob_bundle = self.bob.public_bundle()

    def test_shared_secrets_match(self):
        shared_a, ek_pub, alice_ik_pub = x3dh_sender(self.alice, self.bob_bundle)
        shared_b = x3dh_receiver(self.bob, alice_ik_pub, ek_pub)
        self.assertEqual(shared_a, shared_b)

    def test_shared_secret_is_32_bytes(self):
        shared_a, _, _ = x3dh_sender(self.alice, self.bob_bundle)
        self.assertEqual(len(shared_a), 32)

    def test_invalid_spk_signature_raises(self):
        bad_bundle = PublicBundle(
            name="Bob",
            ik_pub=self.bob_bundle.ik_pub,
            spk_pub=self.bob_bundle.spk_pub,
            spk_sig=b"\x00" * 64,  # invalid signature
            opk_pub=self.bob_bundle.opk_pub,
        )
        with self.assertRaises(ValueError):
            x3dh_sender(self.alice, bad_bundle)

    def test_different_sessions_different_secrets(self):
        shared_a1, _, _ = x3dh_sender(self.alice, self.bob_bundle)
        alice2 = Identity.generate("Alice2")
        shared_a2, _, _ = x3dh_sender(alice2, self.bob_bundle)
        self.assertNotEqual(shared_a1, shared_a2)


class TestChatSession(unittest.TestCase):

    def setUp(self):
        alice_id = Identity.generate("Alice")
        bob_id = Identity.generate("Bob")
        bob_bundle = bob_id.public_bundle()

        self.alice_session, ek_pub, alice_ik_pub = ChatSession.establish_alice(
            alice_id, bob_bundle
        )
        self.bob_session = ChatSession.establish_bob(
            bob_id, alice_ik_pub, ek_pub, "Alice"
        )

    def test_alice_to_bob(self):
        ct = self.alice_session.encrypt("Hello Bob!")
        pt = self.bob_session.decrypt(ct)
        self.assertEqual(pt, "Hello Bob!")

    def test_bob_to_alice(self):
        ct_a = self.alice_session.encrypt("hi")
        self.bob_session.decrypt(ct_a)
        ct_b = self.bob_session.encrypt("hi back!")
        pt = self.alice_session.decrypt(ct_b)
        self.assertEqual(pt, "hi back!")

    def test_full_conversation(self):
        exchanges = [
            ("Alice", self.alice_session, self.bob_session, "Hey!"),
            ("Bob",   self.bob_session,   self.alice_session, "Hey Alice!"),
            ("Alice", self.alice_session, self.bob_session, "How are you?"),
            ("Bob",   self.bob_session,   self.alice_session, "Great, thanks!"),
            ("Alice", self.alice_session, self.bob_session, "👍"),
        ]
        for _, enc, dec, msg in exchanges:
            ct = enc.encrypt(msg)
            self.assertEqual(dec.decrypt(ct), msg)

    def test_ciphertext_not_plaintext(self):
        ct = self.alice_session.encrypt("secret")
        self.assertNotIn(b"secret", ct)

    def test_bytes_input(self):
        ct = self.alice_session.encrypt(b"binary data")
        pt = self.bob_session.decrypt(ct)
        self.assertEqual(pt, "binary data")

    def test_peer_names(self):
        self.assertEqual(self.alice_session.peer_name, "Bob")
        self.assertEqual(self.bob_session.peer_name, "Alice")


class TestIdentity(unittest.TestCase):

    def test_generate(self):
        identity = Identity.generate("Charlie")
        self.assertEqual(identity.name, "Charlie")

    def test_public_bundle(self):
        identity = Identity.generate("Dave")
        bundle = identity.public_bundle()
        self.assertEqual(bundle.name, "Dave")
        self.assertEqual(len(bundle.ik_pub), 32)
        self.assertEqual(len(bundle.spk_pub), 32)
        self.assertEqual(len(bundle.opk_pub), 32)
        self.assertEqual(len(bundle.spk_sig), 64)

    def test_spk_signature_valid(self):
        identity = Identity.generate("Eve")
        bundle = identity.public_bundle()
        ik_pub = ed_pub_from_bytes(bundle.ik_pub)
        self.assertTrue(verify(ik_pub, bundle.spk_pub, bundle.spk_sig))


if __name__ == "__main__":
    unittest.main()
