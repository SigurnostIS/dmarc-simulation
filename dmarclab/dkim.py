"""DKIM public key records for OpenDKIM.

OpenDKIM does all DKIM cryptography (signing and verification). This module
never signs or verifies a message and never reads a private key: it only
handles the PUBLIC key record published as <selector>._domainkey.<domain>.
"""

from __future__ import annotations

import binascii
import re
import tempfile
from pathlib import Path

from . import system
from .config import DmarcLabError

KEY_BITS = 2048

_ALLOWED_TAGS = ("v", "h", "k", "p")
_QUOTED_RE = re.compile(r'"([^"]*)"')
_KEY_BITS_RE = re.compile(r"Public-Key:\s*\((\d+) bit\)")


class DkimKeyError(DmarcLabError):
    """A DKIM public key record is missing, malformed or not the agreed key type."""


def record_from_genkey_txt(text: str) -> str:
    """Join the quoted strings of an opendkim-genkey .txt file into one TXT value.

    The file looks like: mail._domainkey IN TXT ( "v=DKIM1; ..." "p=..." "..." ) ; comment
    """
    if "(" not in text or ")" not in text:
        raise DkimKeyError("Datoteka nije u obliku koji stvara opendkim-genkey (nedostaju zagrade).")
    inside = text[text.index("(") + 1:text.index(")")]
    parts = _QUOTED_RE.findall(inside)
    if not parts:
        raise DkimKeyError("Datoteka ne sadrži navodnicima omeđen DKIM zapis.")
    return "".join(parts)


def parse_tags(value: str) -> dict[str, str]:
    """Split 'v=DKIM1; k=rsa; p=...' into tags, keeping their order."""
    tags: dict[str, str] = {}
    for item in value.split(";"):
        item = item.strip()
        if not item:
            continue
        name, sep, tag_value = item.partition("=")
        name = name.strip()
        if not sep or not name:
            raise DkimKeyError(f"Neispravna oznaka '{item}' u DKIM zapisu.")
        if name in tags:
            raise DkimKeyError(f"Oznaka '{name}' se u DKIM zapisu pojavljuje više puta.")
        tags[name] = tag_value.strip()
    return tags


def normalize_public_record(value: str) -> str:
    """Validate a DKIM public key record and return it in one canonical form.

    Accepted: v=DKIM1 as the first tag, optional h=sha256 and k=rsa, and a
    2048-bit RSA public key in p=. Anything else is refused.
    """
    tags = parse_tags(value)
    if list(tags)[:1] != ["v"] or tags["v"] != "DKIM1":
        raise DkimKeyError("DKIM zapis mora počinjati oznakom v=DKIM1.")
    unknown = sorted(set(tags) - set(_ALLOWED_TAGS))
    if unknown:
        raise DkimKeyError(f"DKIM zapis sadrži nedopuštene oznake: {', '.join(unknown)}.")
    if tags.get("k", "rsa") != "rsa":
        raise DkimKeyError(f"Vrsta ključa mora biti k=rsa, a ne k={tags['k']}.")
    if tags.get("h", "sha256") != "sha256":
        raise DkimKeyError(f"Hash algoritam mora biti h=sha256, a ne h={tags['h']}.")

    key = re.sub(r"\s+", "", tags.get("p", ""))
    if not key:
        raise DkimKeyError("DKIM zapis ne sadrži javni ključ (p= je prazan ili nedostaje).")
    try:
        der = binascii.a2b_base64(key, strict_mode=True)
    except binascii.Error:
        raise DkimKeyError("Javni ključ (p=) nije ispravan base64 zapis.") from None

    bits = rsa_key_bits(der)
    if bits != KEY_BITS:
        raise DkimKeyError(f"Javni ključ ima {bits} bita, a dogovoreno je {KEY_BITS}.")
    return f"v=DKIM1; h=sha256; k=rsa; p={key}"


MAX_RECORD_FILE_BYTES = 8192


def read_public_record_file(path: Path) -> str:
    """Read a public key record file (dkim export output or opendkim-genkey .txt).

    A file that looks like a private key is refused without showing its content.
    """
    try:
        size = path.stat().st_size
        if size > MAX_RECORD_FILE_BYTES:
            raise DkimKeyError(f"Datoteka {path} je prevelika za DKIM zapis ({size} bajtova).")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DkimKeyError(f"Datoteku {path} nije moguće pročitati kao tekst: {exc}") from None
    if "PRIVATE KEY" in text:
        raise DkimKeyError(f"Datoteka {path} sadrži PRIVATNI ključ; on nikad ne smije napustiti Sender.")
    value = record_from_genkey_txt(text) if "(" in text else text.strip()
    return normalize_public_record(value)


def rsa_key_bits(der: bytes) -> int:
    """Size of an RSA public key (DER SubjectPublicKeyInfo), as reported by openssl."""
    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "public.der"
        key_file.write_bytes(der)
        result = system.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(key_file),
                             "-noout", "-text"])
    if result.returncode != 0:
        raise DkimKeyError("openssl ne prepoznaje p= kao javni ključ.")
    match = _KEY_BITS_RE.search(result.stdout)
    if match is None or "Modulus:" not in result.stdout:
        raise DkimKeyError("Javni ključ nije RSA ključ.")
    return int(match.group(1))
