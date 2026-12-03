"""Pseudonymization of personal data (attacker IPs) via HMAC-SHA256.

Golden rule (see docs/PII-PROCESSING.md): raw IPs never leave the server.
All outbound text passes through mask(), which replaces every IPv4 and IPv6
address with a stable pseudonym (ip-<12 hex chars> / ip6-<12 hex chars>).
Properties:

- Deterministic: same IP -> same pseudonym (statistics keep working)
- Keyed (HMAC): without the secret key the pseudonym cannot be reversed,
  not even by brute-forcing the ~4B IPv4 space
- The key lives only on the server (0600, gitignored) and never travels
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from pathlib import Path

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# IPv6 candidates: bracketed literals (URLs) or bare forms with >= 2 colons.
# Every candidate is validated with ipaddress before masking, so timestamps
# ("11:44:06"), C++ scopes ("std::vector") and similar text pass through
# untouched. Zone ids ("fe80::1%eth0") are dropped — local interface names
# should not leave the server either.
IPV6_RE = re.compile(
    r"\[(?P<b6>[0-9A-Fa-f:.]{2,})(?:%[0-9A-Za-z_.~-]+)?\]"
    r"|(?<![0-9A-Za-z:.-])"
    r"(?P<p6>(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?)"
    r"(?:%[0-9A-Za-z_.~-]+)?"
    r"(?![0-9A-Za-z:.-])"
)
PSEUDO_PREFIX = "ip-"
PSEUDO6_PREFIX = "ip6-"
TAG_LEN = 12  # hex chars of HMAC output kept in the pseudonym


class Pseudonymizer:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(bytes(key)) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = bytes(key)

    def _tag(self, msg: str) -> str:
        return hmac.new(self._key, msg.encode(), hashlib.sha256).hexdigest()[:TAG_LEN]

    def pseudo_ip(self, ip: str) -> str:
        """Stable pseudonym for one IPv4 address."""
        return f"{PSEUDO_PREFIX}{self._tag(f'ip:{ip}')}"

    def pseudo_ip6(self, ip: str) -> str:
        """Stable pseudonym for one IPv6 address.

        Normalized via IPv6Address.compressed first, so different spellings
        of the same address ("2001:DB8::1" vs "2001:db8:0:0:0:0:0:1") map
        to the same pseudonym.
        """
        normalized = ipaddress.IPv6Address(ip).compressed
        return f"{PSEUDO6_PREFIX}{self._tag(f'ip6:{normalized}')}"

    def mask(self, text: str) -> str:
        """Replace every valid IPv4/IPv6 address in text with its pseudonym."""
        # IPv6 first: IPv4-mapped forms ("::ffff:198.51.100.23") must be
        # masked as a whole address, not as a partial IPv4 match.
        return IPV4_RE.sub(self._mask4, IPV6_RE.sub(self._mask6, text))

    def _mask4(self, match: re.Match) -> str:
        token = match.group(0)
        if any(int(part) > 255 for part in token.split(".")):
            return token  # looks like an IP but isn't a valid one
        return self.pseudo_ip(token)

    def _mask6(self, match: re.Match) -> str:
        core = match.group("b6") or match.group("p6")
        if not core or not any(c in "0123456789abcdefABCDEF" for c in core):
            return match.group(0)  # bare "::" punctuation, not an address
        try:
            pseudo = self.pseudo_ip6(core)
        except ValueError:
            return match.group(0)  # candidate looked like IPv6 but isn't
        if match.group("b6") is not None:
            return f"[{pseudo}]"  # keep URL bracket syntax intact
        return pseudo


def load_key(path: Path) -> bytes:
    """Load the HMAC key (hex-encoded, one line) from disk."""
    data = path.read_text(encoding="ascii").strip()
    try:
        key = bytes.fromhex(data)
    except ValueError as exc:
        raise ValueError(f"{path}: key must be hex-encoded") from exc
    if len(key) < 16:
        raise ValueError(f"{path}: key too short ({len(key)} bytes)")
    return key


def ensure_key(path: Path) -> bytes:
    """Load the key, generating a fresh random one on first use."""
    path = Path(path)
    if path.exists():
        return load_key(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = path.open("w", encoding="ascii")
    try:
        fd.write(key.hex() + "\n")
    finally:
        fd.close()
    path.chmod(0o600)
    return key
