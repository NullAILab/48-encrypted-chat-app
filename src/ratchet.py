"""
Double Ratchet implementation providing forward secrecy.

The Double Ratchet combines two ratchets:

1. **Symmetric-key ratchet (KDF chain)**
   Each message advances the chain key, deriving a per-message key.
   Deleting old chain-key states ensures forward secrecy.

2. **Diffie-Hellman ratchet**
   Each ratchet step generates a new DH key pair. When the other party
   replies with a new public key, both sides compute a new root key via DH,
   which reseeds the sending/receiving KDF chains.
   This provides break-in recovery: even if chain keys are exposed, the
   attacker cannot decrypt future messages after the next DH step.

References:
  https://signal.org/docs/specifications/doubleratchet/
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .crypto import (
    dh,
    generate_dh_keypair,
    hkdf,
    hkdf_chain,
    pub_to_bytes,
    pub_from_bytes,
    encrypt,
    decrypt,
)


# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

MAX_SKIP = 1000  # Maximum out-of-order messages we'll buffer keys for


# ─────────────────────────────────────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Header:
    """Ratchet message header (sent in plaintext or separately encrypted)."""
    dh_public: bytes   # sender's current ratchet public key (32 bytes)
    pn: int            # number of messages in the previous sending chain
    n: int             # message number in current sending chain

    def encode(self) -> bytes:
        return self.dh_public + struct.pack(">II", self.pn, self.n)

    @classmethod
    def decode(cls, data: bytes) -> "Header":
        if len(data) < 40:
            raise ValueError("Header too short")
        dh_pub = data[:32]
        pn, n = struct.unpack(">II", data[32:40])
        return cls(dh_public=dh_pub, pn=pn, n=n)


# ─────────────────────────────────────────────────────────────────────────────
# Double Ratchet state
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class RatchetState:
    """
    Mutable state for one participant in a Double Ratchet session.

    Alice initialises via :func:`init_alice`, Bob via :func:`init_bob`.
    """
    # Root key
    root_key: bytes

    # Sending chain
    send_chain_key: bytes | None = None
    send_n: int = 0          # messages sent in current chain

    # Receiving chain
    recv_chain_key: bytes | None = None
    recv_n: int = 0          # messages received in current chain
    prev_send_n: int = 0     # send_n at time of last DH ratchet step

    # DH ratchet keys
    dh_private: X25519PrivateKey | None = None
    dh_public: bytes | None = None    # our current ratchet public key (bytes)
    remote_dh_public: bytes | None = None  # their current ratchet public key

    # Skipped message keys: (remote_dh_pub_bytes, n) → message_key
    skipped: dict[tuple[bytes, int], bytes] = field(default_factory=dict)


def _kdf_root(root_key: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """Derive a new (root_key, chain_key) pair from *root_key* and *dh_out*."""
    combined = hkdf(dh_out, length=64, salt=root_key, info=b"ratchet-root")
    return combined[:32], combined[32:]


def init_alice(
    shared_secret: bytes,
    bob_dh_public: bytes,
) -> RatchetState:
    """
    Initialise Alice's state after X3DH / key agreement.

    Alice performs the first DH ratchet step immediately.

    Args:
        shared_secret:  32-byte shared secret from X3DH
        bob_dh_public:  Bob's initial ratchet public key (32 raw bytes)
    """
    priv, pub = generate_dh_keypair()
    dh_out = dh(priv, pub_from_bytes(bob_dh_public))
    root_key, send_chain_key = _kdf_root(shared_secret, dh_out)
    return RatchetState(
        root_key=root_key,
        send_chain_key=send_chain_key,
        dh_private=priv,
        dh_public=pub_to_bytes(pub),
        remote_dh_public=bob_dh_public,
    )


def init_bob(
    shared_secret: bytes,
    bob_dh_private: X25519PrivateKey,
) -> RatchetState:
    """
    Initialise Bob's state after X3DH / key agreement.

    Bob does not perform a DH ratchet step until he receives Alice's first
    message.

    Args:
        shared_secret:  32-byte shared secret from X3DH
        bob_dh_private: Bob's initial ratchet private key
    """
    pub = bob_dh_private.public_key()
    return RatchetState(
        root_key=shared_secret,
        dh_private=bob_dh_private,
        dh_public=pub_to_bytes(pub),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Encrypt / decrypt
# ─────────────────────────────────────────────────────────────────────────────

def ratchet_encrypt(
    state: RatchetState,
    plaintext: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """
    Encrypt *plaintext* and advance the sending chain.

    Returns ``header (40 bytes) || ciphertext``.
    """
    state.send_chain_key, mk = hkdf_chain(state.send_chain_key)
    header = Header(
        dh_public=state.dh_public,
        pn=state.prev_send_n,
        n=state.send_n,
    )
    state.send_n += 1
    ct = encrypt(mk, plaintext, associated_data + header.encode())
    return header.encode() + ct


def ratchet_decrypt(
    state: RatchetState,
    message: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """
    Decrypt a message produced by :func:`ratchet_encrypt`.

    Handles DH ratchet steps and out-of-order messages (up to MAX_SKIP ahead).
    """
    if len(message) < 40:
        raise ValueError("Message too short to contain header")

    header = Header.decode(message[:40])
    ciphertext = message[40:]
    header_bytes = message[:40]

    # 1. Check skipped keys first
    skipped_key = (header.dh_public, header.n)
    if skipped_key in state.skipped:
        mk = state.skipped.pop(skipped_key)
        return decrypt(mk, ciphertext, associated_data + header_bytes)

    # 2. DH ratchet step if we see a new remote DH key
    if header.dh_public != state.remote_dh_public:
        _skip_over_chain(state, state.remote_dh_public, header.pn)
        _dh_ratchet(state, header)

    # 3. Advance receiving chain to the right message
    _skip_over_chain(state, header.dh_public, header.n)

    state.recv_chain_key, mk = hkdf_chain(state.recv_chain_key)
    state.recv_n += 1
    return decrypt(mk, ciphertext, associated_data + header_bytes)


def _dh_ratchet(state: RatchetState, header: Header) -> None:
    """Perform a Diffie-Hellman ratchet step."""
    state.prev_send_n = state.send_n
    state.send_n = 0
    state.recv_n = 0
    state.remote_dh_public = header.dh_public

    # Receiving chain
    dh_out = dh(state.dh_private, pub_from_bytes(header.dh_public))
    state.root_key, state.recv_chain_key = _kdf_root(state.root_key, dh_out)

    # New DH key pair for next sending chain
    priv, pub = generate_dh_keypair()
    dh_out2 = dh(priv, pub_from_bytes(header.dh_public))
    state.root_key, state.send_chain_key = _kdf_root(state.root_key, dh_out2)

    state.dh_private = priv
    state.dh_public = pub_to_bytes(pub)


def _skip_over_chain(
    state: RatchetState,
    remote_pub: bytes | None,
    until: int,
) -> None:
    """Buffer skipped message keys up to *until* in the current recv chain."""
    if state.recv_chain_key is None:
        return
    if state.recv_n > until:
        return
    if until - state.recv_n > MAX_SKIP:
        raise ValueError(f"Too many skipped messages: {until - state.recv_n}")
    while state.recv_n < until:
        state.recv_chain_key, mk = hkdf_chain(state.recv_chain_key)
        if remote_pub is not None:
            state.skipped[(remote_pub, state.recv_n)] = mk
        state.recv_n += 1
