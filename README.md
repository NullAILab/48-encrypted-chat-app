# E2EE Chat — Double Ratchet

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-53%20passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

End-to-end encrypted messaging implementing the Signal Protocol's core cryptographic stack — X3DH key agreement, Double Ratchet Algorithm, X25519 Diffie-Hellman, and ChaCha20-Poly1305 AEAD. Every message uses a fresh key; no server can read your messages.

---

## Example Output

```
════════════════════════════════════════════════════
  E2EE Chat — Double Ratchet Demo
════════════════════════════════════════════════════
  [x3dh ] Alice initiates — shared secret established
  [x3dh ] Bob derives same secret — Double Ratchet initialised

Alice  Hey Bob! This message is end-to-end encrypted.
       [ciphertext 93 bytes, fresh key each message]
Alice  Every message uses a fresh key — forward secrecy guaranteed.
       [ciphertext 113 bytes, fresh key each message]
Bob    Got it. My reply triggers a DH ratchet step.
       [ciphertext 85 bytes, fresh key each message]
Bob    Even if our keys leak now, old messages stay safe.
       [ciphertext 97 bytes, fresh key each message]
Alice  And future messages are safe after the next DH step.
       [ciphertext 101 bytes, fresh key each message]
```

---

## Cryptographic Stack

| Primitive | Use |
|-----------|-----|
| X25519 | Diffie-Hellman key agreement (X3DH + ratchet) |
| Ed25519 | Identity key signatures (signed prekey verification) |
| HKDF-SHA256 | Key derivation (root key, chain key, message key) |
| ChaCha20-Poly1305 | Authenticated message encryption (AEAD) |

---

## How It Works

### X3DH — Initial Key Agreement

Alice can send the first message without Bob being online. Bob publishes a prekey bundle (identity key, signed prekey, one-time prekey). Alice computes a shared secret from three DH operations:

```
DH(Alice_DH, Bob_SPK) || DH(EK_Alice, Bob_SPK) || DH(EK_Alice, Bob_OPK)
    └─ combined → HKDF → 32-byte shared secret
```

### Double Ratchet — Forward Secrecy

Two ratchets run in parallel:

```
Symmetric ratchet:  chain_key → (new_chain_key, message_key)
                    Each message advances the chain — old keys deleted

DH ratchet:         Each reply generates a new DH key pair
                    New root key derived → reseeds both chains
                    Break-in recovery: attacker can't decrypt future messages
```

---

## Usage

```bash
pip install -r requirements.txt

# Run demo
python -m src
```

### Library API

```python
from src.session import Identity, ChatSession

# Key generation
alice = Identity.generate("Alice")
bob   = Identity.generate("Bob")

# Key exchange (X3DH)
alice_session, ek_pub, alice_ik_pub = ChatSession.establish_alice(alice, bob.public_bundle())
bob_session = ChatSession.establish_bob(bob, alice_ik_pub, ek_pub)

# Encrypt / decrypt
ciphertext = alice_session.encrypt("Hello Bob!")
plaintext  = bob_session.decrypt(ciphertext)   # "Hello Bob!"
```

---

## Project Structure

```
src/
├── crypto.py   ← X25519, Ed25519, HKDF, ChaCha20-Poly1305
├── ratchet.py  ← Double Ratchet (DH + symmetric ratchets, out-of-order support)
├── session.py  ← X3DH key agreement + ChatSession
└── __main__.py ← CLI demo
tests/
└── test_e2ee_chat.py  ← 53 tests
```

---

## Tests

```bash
pytest tests/ -v
# 53 passed — crypto primitives, ratchet, X3DH, session, forward secrecy
```

---

## References

- [Signal Protocol — Double Ratchet](https://signal.org/docs/specifications/doubleratchet/)
- [Signal Protocol — X3DH](https://signal.org/docs/specifications/x3dh/)
- [RFC 7748 — X25519](https://tools.ietf.org/html/rfc7748)
- [ChaCha20-Poly1305 RFC 8439](https://tools.ietf.org/html/rfc8439)

---

## License

MIT
