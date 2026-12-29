#!/usr/bin/env python3
"""
Deterministic per-deployment flag generator for fathomline-legendary-shiptoshore.

Flags are HMAC-SHA256(secret, "<box_id>:<flag_number>"), truncated to 10 hex
chars, wrapped in FLAG_PREFIX (an env var, default "HLC" for
backward compat) -- same scheme every other box uses.

Also derives the box's one non-flag secret: the 6-digit engine-override PIN
relayed as real RFC4733/2833 DTMF tones inside the SIP/RTP call traffic
(flags 4-5), which is then required to publish a forged override command to
the unauthenticated MQTT broker (flag 7). The PIN is NOT a flag -- it's an
operational credential, derived the same deterministic way so every piece of
this box (Asterisk dialplan, the MQTT watcher, organizer/verify.py, and
vm/scripts/verify.sh) can independently recompute it from one secret.
"""
import hmac
import hashlib
import os
import sys

BOX_ID = "fathomline-legendary-shiptoshore"
FLAG_PREFIX = os.environ.get("FLAG_PREFIX", "HLC")


def flag_for(n: int, secret: str) -> str:
    digest = hmac.new(secret.encode(), f"{BOX_ID}:{n}".encode(), hashlib.sha256).hexdigest()
    return f"{FLAG_PREFIX}{{{digest[:10]}}}"


def pin_for(secret: str) -> str:
    """6-digit numeric engine-override PIN, deterministic from the same secret."""
    digest = hmac.new(secret.encode(), f"{BOX_ID}:pin".encode(), hashlib.sha256).hexdigest()
    return str(int(digest, 16) % 1_000_000).zfill(6)


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    if len(sys.argv) != 2:
        print("usage: generate_flags.py <n 1-10 | pin>", file=sys.stderr)
        sys.exit(1)
    if sys.argv[1] == "pin":
        print(pin_for(secret))
    else:
        print(flag_for(int(sys.argv[1]), secret))
