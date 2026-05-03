"""
CLI demo: Alice and Bob exchange E2EE messages.

Usage:
    python -m src
"""

from __future__ import annotations

from .session import Identity, ChatSession

_BOLD = "\033[1m"
_GREEN = "\033[32m"
_BLUE = "\033[34m"
_RESET = "\033[0m"
_DIM = "\033[2m"


def demo() -> None:
    print(f"\n{_BOLD}{'═' * 60}{_RESET}")
    print(f"{_BOLD}  E2EE Chat — Double Ratchet Demo{_RESET}")
    print(f"{'═' * 60}")

    # Key generation
    alice = Identity.generate("Alice")
    bob = Identity.generate("Bob")
    bob_bundle = bob.public_bundle()

    print(f"\n{_DIM}  [setup] Alice and Bob generate identity + prekeys{_RESET}")
    print(f"{_DIM}  [setup] Bob publishes his public bundle to the server{_RESET}")

    # Key agreement (X3DH)
    alice_session, ek_pub, alice_ik_pub = ChatSession.establish_alice(alice, bob_bundle)
    bob_session = ChatSession.establish_bob(bob, alice_ik_pub, ek_pub, "Alice")

    print(f"{_DIM}  [x3dh ] Alice initiates — shared secret established{_RESET}")
    print(f"{_DIM}  [x3dh ] Bob derives same secret — Double Ratchet initialised{_RESET}\n")
    print(f"{'─' * 60}")

    messages = [
        ("Alice", alice_session, bob_session,
         "Hey Bob! This message is end-to-end encrypted."),
        ("Alice", alice_session, bob_session,
         "Every message uses a fresh key — forward secrecy guaranteed."),
        ("Bob",   bob_session, alice_session,
         "Got it. My reply triggers a DH ratchet step."),
        ("Bob",   bob_session, alice_session,
         "Even if our keys leak now, old messages stay safe."),
        ("Alice", alice_session, bob_session,
         "And future messages are safe after the next DH step."),
    ]

    for sender, enc_session, dec_session, text in messages:
        ct = enc_session.encrypt(text)
        pt = dec_session.decrypt(ct)
        color = _GREEN if sender == "Alice" else _BLUE
        print(f"  {color}{_BOLD}{sender:5}{_RESET}  {pt}")
        print(f"{_DIM}          [ciphertext {len(ct)} bytes, fresh key each message]{_RESET}")

    print(f"\n{'═' * 60}\n")


if __name__ == "__main__":
    demo()
