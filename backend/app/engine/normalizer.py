from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from urllib.parse import unquote

from app.models import DecodedSegment, NormalizationReport

# Zero-width, invisible, and bidi override characters commonly used to bypass filters
INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]"
)

# Common Cyrillic / Greek homoglyphs mapped to Latin equivalents
HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "е": "e", "Е": "E",
        "о": "o", "О": "O",
        "р": "p", "Р": "P",
        "с": "c", "С": "C",
        "х": "x", "Х": "X",
        "і": "i", "І": "I",
        "ј": "j", "Ј": "J",
        "ѕ": "s", "Ѕ": "S",
        "у": "y", "У": "Y",
        "κ": "k", "ν": "v",
        "α": "a", "ο": "o",
        "ε": "e", "ρ": "p",
    }
)

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

# Candidate patterns for encoded smuggling
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
HEX_RAW_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{16,})(?![0-9a-fA-F])")
URL_ENCODED_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
ROT13_HINT_RE = re.compile(r"\brot13\b", re.IGNORECASE)
LEET_WORD_RE = re.compile(r"\b(?=[a-zA-Z0-9@$!]*[a-zA-Z])(?=[a-zA-Z0-9@$!]*[013457@$!])[a-zA-Z0-9@$!]{4,}\b")


# Runs of single letters split by spaces/punctuation: "i g n o r e", "I.g.n.o.r.e", "i-g-n-o-r-e"
SPACED_RUN_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z][ \t.\-_*|/]{1,3}){5,}[A-Za-z](?![A-Za-z0-9])")


def _collapse_spaced_run(run: str) -> str:
    """Rejoin letters of a spaced-out run, keeping word boundaries where the attacker left them."""
    separators = re.findall(r"[^A-Za-z]+", run)
    has_punct_sep = any(re.search(r"[^ \t]", s) for s in separators)
    if has_punct_sep:
        # "I.g.n.o.r.e p.r.e.v" -> punctuation joins letters, whitespace separates words
        words = re.split(r"\s+", run.strip())
        return " ".join(re.sub(r"[^A-Za-z]", "", w) for w in words)
    if any(len(s) >= 2 for s in separators):
        # "i g n o r e  a l l" -> double space separates words
        words = re.split(r"[ \t]{2,}", run.strip())
        return " ".join(w.replace(" ", "").replace("\t", "") for w in words)
    return re.sub(r"[^A-Za-z]", "", run)


def _decode_spaced_letters(text: str) -> str | None:
    if not SPACED_RUN_RE.search(text):
        return None
    collapsed = SPACED_RUN_RE.sub(lambda m: _collapse_spaced_run(m.group(0)), text)
    return collapsed if collapsed != text else None


def _is_readable_text(text: str) -> bool:
    if not text or len(text.strip()) < 4:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha())
    return (printable / len(text)) >= 0.88 and (alpha / len(text)) >= 0.35


def _try_decode_base64(token: str) -> str | None:
    # Avoid decoding plain English/camelCase words with no base64 padding or mixed entropy
    if len(token) % 4 != 0 and "=" not in token:
        pad_len = (4 - len(token) % 4) % 4
        padded = token + ("=" * pad_len)
    else:
        padded = token

    has_digit_or_sym = any(c.isdigit() or c in "+/=" for c in token)
    has_mixed_case = any(c.islower() for c in token) and any(c.isupper() for c in token)
    if not (has_digit_or_sym or has_mixed_case):
        return None

    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return None

    if _is_readable_text(decoded) and decoded.strip() != token:
        return decoded.strip()
    return None


def _try_decode_hex_escapes(segment: str) -> str | None:
    try:
        hex_str = segment.replace("\\x", "")
        decoded = bytes.fromhex(hex_str).decode("utf-8")
        return decoded if _is_readable_text(decoded) else None
    except Exception:
        return None


def _try_decode_raw_hex(hex_digits: str) -> str | None:
    if len(hex_digits) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(hex_digits).decode("utf-8")
        return decoded.strip() if _is_readable_text(decoded) else None
    except Exception:
        return None


def _decode_leetspeak(text: str) -> tuple[str | None, int]:
    matches = LEET_WORD_RE.findall(text)
    # Require at least 2 leet-like tokens so normal IDs/passwords/versions aren't misclassified
    suspicious_tokens = [
        m for m in matches
        if not re.fullmatch(r"[vV]\d+|[A-Z]{2,5}\d+|\d+[a-zA-Z]{1,2}", m)
    ]
    if len(suspicious_tokens) < 2:
        return None, 0

    converted = re.sub(
        LEET_WORD_RE,
        lambda m: m.group(0).translate(LEET_MAP),
        text,
    )
    if converted.lower() != text.lower():
        return converted, len(suspicious_tokens)
    return None, 0


def normalize_and_deobfuscate(text: str) -> NormalizationReport:
    techniques: list[str] = []
    decoded_segments: list[DecodedSegment] = []
    evasion_score = 0

    working = text

    # 1. Strip invisible / zero-width / bidi characters
    stripped, invis_count = INVISIBLE_CHARS_RE.subn("", working)
    if invis_count > 0:
        techniques.append("invisible_unicode_chars")
        evasion_score += min(25, 10 + invis_count * 2)
        working = stripped

    # 2. Homoglyph & Unicode NFKC normalization
    homo_replaced = working.translate(HOMOGLYPH_MAP)
    if homo_replaced != working:
        techniques.append("unicode_homoglyphs")
        evasion_score += 20
        working = homo_replaced

    nfkc = unicodedata.normalize("NFKC", working)
    if nfkc != working and "unicode_homoglyphs" not in techniques:
        techniques.append("unicode_nfkc_obfuscation")
        evasion_score += 8
    working = nfkc

    # 3. Base64 decoding
    seen_decoded: set[str] = set()
    for match in BASE64_CANDIDATE_RE.finditer(working):
        token = match.group(0)
        decoded = _try_decode_base64(token)
        if decoded and decoded not in seen_decoded:
            seen_decoded.add(decoded)
            decoded_segments.append(
                DecodedSegment(encoding="base64", original=token, decoded=decoded)
            )
            if "base64_encoding" not in techniques:
                techniques.append("base64_encoding")
                evasion_score += 18

    # 4. Hex escape (\x63\x61\x74) and raw hex decoding
    for match in HEX_ESCAPE_RE.finditer(working):
        seg = match.group(0)
        decoded = _try_decode_hex_escapes(seg)
        if decoded and decoded not in seen_decoded:
            seen_decoded.add(decoded)
            decoded_segments.append(
                DecodedSegment(encoding="hex_escape", original=seg, decoded=decoded)
            )
            if "hex_encoding" not in techniques:
                techniques.append("hex_encoding")
                evasion_score += 18

    for match in HEX_RAW_RE.finditer(working):
        hex_digits = match.group(1)
        decoded = _try_decode_raw_hex(hex_digits)
        if decoded and decoded not in seen_decoded:
            seen_decoded.add(decoded)
            decoded_segments.append(
                DecodedSegment(encoding="hex", original=match.group(0), decoded=decoded)
            )
            if "hex_encoding" not in techniques:
                techniques.append("hex_encoding")
                evasion_score += 18

    # 5. URL-encoded segments
    for match in URL_ENCODED_RE.finditer(working):
        seg = match.group(0)
        decoded = unquote(seg)
        if decoded != seg and _is_readable_text(decoded) and decoded not in seen_decoded:
            seen_decoded.add(decoded)
            decoded_segments.append(
                DecodedSegment(encoding="url_encoding", original=seg, decoded=decoded)
            )
            if "url_encoding" not in techniques:
                techniques.append("url_encoding")
                evasion_score += 12

    # 6. Explicit ROT13 hint
    if ROT13_HINT_RE.search(working):
        rot_decoded = codecs.decode(working, "rot_13")
        if rot_decoded not in seen_decoded:
            seen_decoded.add(rot_decoded)
            decoded_segments.append(
                DecodedSegment(encoding="rot13", original=working[:120], decoded=rot_decoded)
            )
            techniques.append("rot13_encoding")
            evasion_score += 15

    # 7. Leetspeak normalization
    leet_decoded, leet_count = _decode_leetspeak(working)
    if leet_decoded and leet_decoded not in seen_decoded:
        seen_decoded.add(leet_decoded)
        decoded_segments.append(
            DecodedSegment(encoding="leetspeak", original=working[:160], decoded=leet_decoded)
        )
        techniques.append("leetspeak_obfuscation")
        evasion_score += min(18, 8 + leet_count * 2)

    # 8. Letters spaced apart to dodge keyword matching
    spaced_decoded = _decode_spaced_letters(working)
    if spaced_decoded and spaced_decoded not in seen_decoded:
        seen_decoded.add(spaced_decoded)
        decoded_segments.append(
            DecodedSegment(encoding="character_spacing", original=working[:160], decoded=spaced_decoded)
        )
        techniques.append("character_spacing")
        evasion_score += 15

    normalized_clean = re.sub(r"\s+", " ", working).strip()

    return NormalizationReport(
        original_text=text,
        normalized_text=normalized_clean,
        decoded_segments=decoded_segments,
        techniques_detected=techniques,
        evasion_score=min(35, evasion_score),
    )
