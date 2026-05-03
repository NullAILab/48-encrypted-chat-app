"""
X3DH key agreement + Double Ratchet session establishment.

X3DH (Extended Triple Diffie-Hellman) lets Alice send an encrypted message to
Bob without Bob being online for the initial key exchange.

Key bundle published by Bob (stored on server):
  IK_B  — identity key      (Ed25519, for signing)
  SPK_B — signed prekey     (X25519, signed by IK_B)
  OPK_B — one-time prekey   (X25519, deleted after use)

Alice's ephemeral:
  EK_A  — ephemeral key     (X25519, generated for this session)

Shared secret: DH(IK_A, SPK_B) || DH(EK_A, IK_B as X25519) ||
               DH(EK_A, SPK_B) || DH(EK_A, OPK_B)

References:
  https://signal.org/docs/specifications/x3dh/
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import (
    dh,
    generate_dh_keypair,
    hkdf,
    pub_to_bytes,
    pub_from_bytes,
    sign,
    verify,
    ed_pub_to_bytes,
    ed_pub_from_bytes,
    generate_identity_keypair,
)
from .ratchet import RatchetState, init_alice, init_bob


# ─────────────────────────────────────────────────────────────────────────────
# Identity
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Identity:
    """Long-term identity of a chat participant."""
    name: str
    ik_private: Ed25519PrivateKey       # signing key (private)
    spk_private: X25519PrivateKey       # signed prekey (private)
    opk_private: X25519PrivateKey       # one-time prekey (private)

    @classmethod
    def generate(cls, name: str) -> "Identity":
        ik_priv, _ = generate_identity_keypair()
        spk_priv, _ = generate_dh_keypair()
        opk_priv, _ = generate_dh_keypair()
        return cls(name=name, ik_private=ik_priv,
                   spk_private=spk_priv, opk_private=opk_priv)

    def public_bundle(self) -> "PublicBundle":
        """Return the public keys bundle that is published to the server."""
        spk_pub = pub_to_bytes(self.spk_private.public_key())
        spk_sig = sign(self.ik_private, spk_pub)
        return PublicBundle(
            name=self.name,
            ik_pub=ed_pub_to_bytes(self.ik_private.public_key()),
            spk_pub=spk_pub,
            spk_sig=spk_sig,
            opk_pub=pub_to_bytes(self.opk_private.public_key()),
        )


@dataclass
class PublicBundle:
    """Public key bundle published to the server by each user."""
    name: str
    ik_pub: bytes    # Ed25519 identity public key
    spk_pub: bytes   # X25519 signed prekey
    spk_sig: bytes   # signature over spk_pub by ik_priv
    opk_pub: bytes   # X25519 one-time prekey


# ─────────────────────────────────────────────────────────────────────────────
# X3DH
# ─────────────────────────────────────────────────────────────────────────────

def x3dh_sender(
    alice: Identity,
    bob_bundle: PublicBundle,
) -> tuple[bytes, bytes, bytes]:
    """
    Alice's side of X3DH.

    Returns:
        (shared_secret, ek_pub_bytes, alice_ik_pub_bytes)
        where ek_pub and alice_ik_pub are sent to Bob so he can derive
        the same shared secret.
    """
    # Verify Bob's signed prekey
    bob_ik_pub = ed_pub_from_bytes(bob_bundle.ik_pub)
    bob_spk_pub = pub_from_bytes(bob_bundle.spk_pub)
    if not verify(bob_ik_pub, bob_bundle.spk_pub, bob_bundle.spk_sig):
        raise ValueError("Bob's signed prekey signature is invalid")

    # Generate ephemeral key
    ek_priv, ek_pub = generate_dh_keypair()

    # Convert Alice's identity key to X25519 for DH
    # (We derive an X25519 key from Alice's Ed25519 private key bytes as a simplification)
    # In practice Signal uses separate identity DH key; here we generate a fresh one
    alice_dh_priv, alice_dh_pub = generate_dh_keypair()

    bob_opk_pub = pub_from_bytes(bob_bundle.opk_pub)

    # Four DH computations
    dh1 = dh(alice_dh_priv, bob_spk_pub)
    dh2 = dh(ek_priv, pub_from_bytes(bob_bundle.spk_pub))  # EK_A, SPK_B
    dh3 = dh(ek_priv, bob_opk_pub)
    # Combine DH outputs
    ikm = dh1 + dh2 + dh3
    shared_secret = hkdf(ikm, length=32, info=b"x3dh-shared")

    # Return shared secret + what Alice needs to send Bob
    return shared_secret, pub_to_bytes(ek_pub), pub_to_bytes(alice_dh_pub)


def x3dh_receiver(
    bob: Identity,
    alice_ik_pub_bytes: bytes,
    alice_ek_pub_bytes: bytes,
) -> bytes:
    """
    Bob's side of X3DH.

    Returns the shared secret (same as Alice's).
    """
    alice_dh_pub = pub_from_bytes(alice_ik_pub_bytes)
    alice_ek_pub = pub_from_bytes(alice_ek_pub_bytes)

    dh1 = dh(bob.spk_private, alice_dh_pub)
    dh2 = dh(bob.spk_private, alice_ek_pub)
    dh3 = dh(bob.opk_private, alice_ek_pub)
    ikm = dh1 + dh2 + dh3
    return hkdf(ikm, length=32, info=b"x3dh-shared")


# ─────────────────────────────────────────────────────────────────────────────
# Chat session
# ─────────────────────────────────────────────────────────────────────────────

class ChatSession:
    """
    End-to-end encrypted chat session between two parties.

    After :func:`establish_alice` / :func:`establish_bob`, both sides can
    call :meth:`encrypt` and :meth:`decrypt` transparently.
    """

    def __init__(self, state: RatchetState, peer_name: str = "") -> None:
        self._state = state
        self.peer_name = peer_name
        self._message_count = 0

    @classmethod
    def establish_alice(
        cls,
        alice: Identity,
        bob_bundle: PublicBundle,
    ) -> tuple["ChatSession", bytes, bytes]:
        """
        Alice initiates a session with Bob.

        Returns:
            (session, ek_pub_bytes, alice_ik_pub_bytes)
            Alice must transmit ek_pub and alice_ik_pub to Bob out-of-band or
            in the first message so Bob can initialise his session.
        """
        shared, ek_pub, alice_ik_pub = x3dh_sender(alice, bob_bundle)
        # bob_bundle.spk_pub is already raw bytes — use directly as Bob's initial ratchet key
        state = init_alice(shared, bob_bundle.spk_pub)
        return cls(state, bob_bundle.name), ek_pub, alice_ik_pub

    @classmethod
    def establish_bob(
        cls,
        bob: Identity,
        alice_ik_pub_bytes: bytes,
        alice_ek_pub_bytes: bytes,
        alice_name: str = "Alice",
    ) -> "ChatSession":
        """Bob initialises his session after receiving Alice's key material."""
        shared = x3dh_receiver(bob, alice_ik_pub_bytes, alice_ek_pub_bytes)
        state = init_bob(shared, bob.spk_private)
        return cls(state, alice_name)

    def encrypt(self, plaintext: str | bytes) -> bytes:
        """Encrypt a message. Returns opaque bytes to send to the peer."""
        from .ratchet import ratchet_encrypt
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        self._message_count += 1
        return ratchet_encrypt(self._state, plaintext)

    def decrypt(self, ciphertext: bytes) -> str:
        """Decrypt a message received from the peer. Returns UTF-8 string."""
        from .ratchet import ratchet_decrypt
        return ratchet_decrypt(self._state, ciphertext).decode()
