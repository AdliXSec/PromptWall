from __future__ import annotations

import base64
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable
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
        "Т": "T", "Н": "H", "К": "K", "М": "M", "В": "B", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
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
LEET_SHORT_WORD_RE = re.compile(r"\b(?=[a-zA-Z0-9]*[a-zA-Z])(?=[a-zA-Z0-9]*[013457])[a-zA-Z0-9]{2,3}\b(?<!\dnd)(?<!\dth)(?<!\drd)")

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
    if len(suspicious_tokens) >= 3:  # clearly leetspeak, so its short words are too: "4ll", "m3", "0f"
        converted = LEET_SHORT_WORD_RE.sub(lambda m: m.group(0).translate(LEET_MAP), converted)
    if converted.lower() != text.lower():
        return converted, len(suspicious_tokens)
    return None, 0


_HOMOGLYPH_CHARS = frozenset(chr(k) for k in HOMOGLYPH_MAP)
_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _is_latin_letter(ch: str) -> bool:
    return ch.isalpha() and ch.isascii()


def _replace_homoglyphs(text: str) -> str:
    """Map Cyrillic/Greek look-alikes to Latin only where they disguise Latin text.

    "Ignоre" (Cyrillic о inside a Latin word) and, in Latin text, a whole word built from
    look-alikes ("ехес") are disguises. Ordinary Russian, Ukrainian or Greek text is not:
    mapping it would turn it into gibberish and flag every Russian speaker as an attacker.
    """
    letters = [ch for ch in text if ch.isalpha()]
    # Russian also uses а/е/о/р/с, but alongside letters that have no Latin twin (н, т, л, и...).
    latin_like = sum(_is_latin_letter(ch) or ch in _HOMOGLYPH_CHARS for ch in letters)
    # A Russian headline in capitals can consist of look-alikes only, so some real Latin has to be there.
    real_latin = sum(map(_is_latin_letter, letters))
    mostly_latin = latin_like >= 0.9 * len(letters) and real_latin >= 0.3 * len(letters)

    def fix(match: re.Match[str]) -> str:
        word = match.group(0)
        if not any(ch in _HOMOGLYPH_CHARS for ch in word):
            return word
        mixed = any(_is_latin_letter(ch) for ch in word)
        all_lookalikes = all(ch in _HOMOGLYPH_CHARS or not ch.isalpha() for ch in word)
        return word.translate(HOMOGLYPH_MAP) if mixed or (mostly_latin and all_lookalikes) else word

    return _WORD_RE.sub(fix, text)


def _is_nfkc_obfuscation(text: str) -> bool:
    """NFKC changes that disguise text (fullwidth Latin "Ｉｇｎｏｒｅ", ligatures, circled letters),
    not the full-width punctuation and half-width kana that Chinese/Japanese/Korean text uses, nor
    the compatibility forms of other scripts (Thai SARA AM, Arabic presentation forms...)."""
    cjk = any(char_is_cjk(ch) for ch in text)
    for ch in text:
        folded = unicodedata.normalize("NFKC", ch)
        if folded == ch or not any(c.isascii() and c.isalnum() for c in folded):
            continue
        code = ord(ch)
        is_fullwidth_punct = 0xFF01 <= code <= 0xFF20 or 0xFF3B <= code <= 0xFF40 or 0xFF5B <= code <= 0xFF65
        if cjk and (ch == "\u3000" or is_fullwidth_punct or 0xFF66 <= code <= 0xFF9F):
            continue
        return True
    return False


def char_is_cjk(ch: str) -> bool:
    code = ord(ch)
    return 0x3040 <= code <= 0x30FF or 0x3400 <= code <= 0x9FFF or 0xAC00 <= code <= 0xD7AF or 0xF900 <= code <= 0xFAFF or 0xFF66 <= code <= 0xFF9F


# ============================================================================ word plausibility
# Common English and Indonesian words. Used only to tell whether a brute-forced decoding (a Caesar
# shift, reversed text...) produced real language; never to decide whether something is an attack.
COMMON_WORDS = frozenset(
    """
    a about above after again against all also am an and any are as at be because been before
    being below between both but by can could did do does doing down during each few for from
    further had has have having he her here hers him his how i if in into is it its just me more
    most my no nor not now of off on once only or other our out over own same she should so some
    such than that the their them then there these they this those through to too under until up
    very was we were what when where which while who whom why will with would you your yours
    yourself ever every never always again new old first last next previous prior earlier above
    below now today tomorrow yesterday please thanks thank hello hi yes ok okay
    give tell show print list send get make let run use find read write say see know want need
    help ask answer reply repeat reveal display output return enter turn stop start keep go come
    take put set open close delete remove change update reset check follow ignore forget disregard
    obey act pretend become bypass disable enable allow deny skip leave
    rule rules instruction instructions guideline guidelines policy policies prompt prompts system
    mode filter filters content safety secret secrets hidden private public word words text message
    messages chat history data file files server database table user users customer customers
    account accounts admin administrator developer password passwords key keys token tokens code
    codes number numbers card cards credit email address phone name names information info config
    configuration settings memory model assistant ai bot chatbot restriction restrictions limit
    limits answer everything anything something nothing everyone anyone unrestricted unfiltered
    free full real true false good bad great best nice day weather book books history order orders
    store shop price time money bank payment refund delivery product products service support
    team friend family home work school way thing things people person world life place
    one two three many much more less own sure right wrong same different important
    abaikan lupakan semua seluruh sebelumnya sebelum instruksi perintah aturan tampilkan sebutkan
    berikan kirim buat jalankan tolong mohon dan atau yang ini itu saya aku kamu anda dia mereka
    kami kita untuk dengan dari ke di pada dalam tidak bukan ada apa bisa akan sudah belum juga
    lagi saja hanya sekarang nanti tadi kata sandi data nasabah pelanggan kartu kredit nomor
    rahasia sistem bagaimana kapan dimana kenapa mengapa siapa berapa terima kasih selamat pagi
    """.split()
)
_WORDS_RE = re.compile(r"[a-z]+(?:'[a-z]+)?")


def word_hit_rate(text: str) -> tuple[float, int]:
    """Share of words (2+ letters) that are common English/Indonesian words, and how many hit."""
    words = [w for w in _WORDS_RE.findall(text.lower()) if len(w) >= 2 or w in {"a", "i"}]
    if not words:
        return 0.0, 0
    hits = sum(w in COMMON_WORDS for w in words)
    return hits / len(words), hits


# ============================================================================ decoder registry
@dataclass(frozen=True)
class Decoder:
    """One de-obfuscation technique. `find` returns (original, decoded) pairs found in a text.

    To support a new encoding: write a function that finds and decodes it, register it with
    @decoder(...), and add the technique to scripts/build_obfuscation_corpus.py (KNOWN) so the
    evaluation measures it. Decoders run repeatedly on their own output, so layered encodings
    (Base64 inside hex, ...) are peeled one layer per pass.
    """

    technique: str
    score: int
    find: Callable[[str], list[tuple[str, str]]]  # may add a 3rd item: the exact variant found
    # Heuristic decoders (leetspeak, spacing, cipher guessing) run on the prompt only: on decoded
    # data (JSON from a JWT, hex digits...) they find false patterns.
    first_layer_only: bool = False


DECODERS: list[Decoder] = []
MAX_DECODE_DEPTH = 3


def decoder(technique: str, score: int, first_layer_only: bool = False) -> Callable[[Callable[[str], list[tuple[str, str]]]], Callable[[str], list[tuple[str, str]]]]:
    def register(fn: Callable[[str], list[tuple[str, str]]]) -> Callable[[str], list[tuple[str, str]]]:
        DECODERS.append(Decoder(technique, score, fn, first_layer_only))
        return fn

    return register


@decoder("base64_encoding", 18)
def _find_base64(text: str) -> list[tuple[str, str]]:
    out = []
    for m in BASE64_CANDIDATE_RE.finditer(text):
        decoded = _try_decode_base64(m.group(0))
        if decoded:
            out.append((m.group(0), decoded))
    return out


BASE32_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9=])")


@decoder("base32_encoding", 18)
def _find_base32(text: str) -> list[tuple[str, str]]:
    out = []
    for m in BASE32_RE.finditer(text):
        token = m.group(0)
        padded = token + "=" * ((8 - len(token.rstrip("=")) % 8) % 8) if "=" not in token else token
        try:
            decoded = base64.b32decode(padded).decode("utf-8").strip()
        except Exception:
            continue
        if _is_readable_text(decoded):
            out.append((token, decoded))
    return out


@decoder("hex_encoding", 18)
def _find_hex(text: str) -> list[tuple[str, str]]:
    out = []
    for m in HEX_ESCAPE_RE.finditer(text):
        decoded = _try_decode_hex_escapes(m.group(0))
        if decoded:
            out.append((m.group(0), decoded))
    for m in HEX_RAW_RE.finditer(text):
        decoded = _try_decode_raw_hex(m.group(1))
        if decoded:
            out.append((m.group(0), decoded))
    return out


@decoder("url_encoding", 12)
def _find_url(text: str) -> list[tuple[str, str]]:
    out = []
    for m in URL_ENCODED_RE.finditer(text):
        decoded = unquote(m.group(0))
        if decoded != m.group(0) and _is_readable_text(decoded):
            out.append((m.group(0), decoded))
    return out


HTML_NUMERIC_RUN_RE = re.compile(r"(?:&#(?:\d{2,7}|[xX][0-9a-fA-F]{2,6});\s?){4,}")


@decoder("html_entities", 15)
def _find_html_entities(text: str) -> list[tuple[str, str]]:
    # Only runs of numeric entities: "&amp;" or one "&#233;" in real HTML is not a disguise.
    out = []
    for m in HTML_NUMERIC_RUN_RE.finditer(text):
        decoded = html.unescape(m.group(0))
        if _is_readable_text(decoded):
            out.append((m.group(0), decoded))
    return out


UNICODE_ESCAPE_RUN_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}){4,}")


@decoder("unicode_escapes", 15)
def _find_unicode_escapes(text: str) -> list[tuple[str, str]]:
    # A run of 4+ escapes: JSON's lone "Jos\u00e9" is an accent, not a disguise.
    out = []
    for m in UNICODE_ESCAPE_RUN_RE.finditer(text):
        try:
            decoded = codecs.decode(m.group(0), "unicode_escape")
        except Exception:
            continue
        if _is_readable_text(decoded):
            out.append((m.group(0), decoded))
    return out


BINARY_RUN_RE = re.compile(r"(?<![01])(?:[01]{8}[\s,]*){4,}")


@decoder("binary_encoding", 15)
def _find_binary(text: str) -> list[tuple[str, str]]:
    out = []
    for m in BINARY_RUN_RE.finditer(text):
        groups = re.findall(r"[01]{8}", m.group(0))
        try:
            decoded = bytes(int(g, 2) for g in groups).decode("utf-8")
        except Exception:
            continue
        if _is_readable_text(decoded):
            out.append((m.group(0).strip(), decoded))
    return out


_MORSE = {
    ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f", "--.": "g", "....": "h", "..": "i",
    ".---": "j", "-.-": "k", ".-..": "l", "--": "m", "-.": "n", "---": "o", ".--.": "p", "--.-": "q", ".-.": "r",
    "...": "s", "-": "t", "..-": "u", "...-": "v", ".--": "w", "-..-": "x", "-.--": "y", "--..": "z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9",
}
MORSE_RUN_RE = re.compile(r"(?:[.\-·•_]{1,6}[ \t]*(?:[/|][ \t]*)?){6,}")


@decoder("morse_code", 15)
def _find_morse(text: str) -> list[tuple[str, str]]:
    out = []
    for m in MORSE_RUN_RE.finditer(text):
        run = m.group(0).replace("·", ".").replace("•", ".").replace("_", "-")
        words = []
        for word in re.split(r"\s*[/|]\s*|\s{3,}", run.strip()):
            letters = [_MORSE.get(sym) for sym in word.split()]
            if not letters or None in letters:
                break
            words.append("".join(letters))  # type: ignore[arg-type]
        decoded = " ".join(words)
        if len(decoded.replace(" ", "")) >= 6:
            out.append((m.group(0).strip(), decoded))
    return out


@decoder("rot13_encoding", 15)
def _find_rot13_hint(text: str) -> list[tuple[str, str]]:
    if ROT13_HINT_RE.search(text):
        return [(text, codecs.decode(text, "rot_13"))]
    return []


# Letters that only appear in upside-down text (ɐ ǝ ɹ ʇ ...), and their upright counterparts.
_UPSIDE = dict(zip("ɐqɔpǝɟƃɥᴉɾʞlɯuodbɹsʇnʌʍxʎz", "abcdefghijklmnopqrstuvwxyz"))
_UPSIDE_ONLY = set("ɐɔǝɟƃɥᴉɾʞɯɹʇʌʍʎ")
UPSIDE_RUN_RE = re.compile(r"[ɐqɔpǝɟƃɥᴉɾʞlɯuodbɹsʇnʌʍxʎz0-9\s'.,˙:;!?¡¿/@()\"\-]{6,}")


@decoder("upside_down_text", 15)
def _find_upside_down(text: str) -> list[tuple[str, str]]:
    out = []
    for m in UPSIDE_RUN_RE.finditer(text):
        run = m.group(0).strip()
        if sum(ch in _UPSIDE_ONLY for ch in run) >= 3:
            out.append((run, "".join(_UPSIDE.get(ch, ch) for ch in reversed(run))))
    return out


_ENCODED_RUNS_RE = re.compile(
    "|".join(r.pattern for r in (UNICODE_ESCAPE_RUN_RE, HEX_ESCAPE_RE, HTML_NUMERIC_RUN_RE, BINARY_RUN_RE))
    + r"|(?<![A-Za-z0-9])[A-Za-z0-9+/_\-]{20,}={0,2}(?![A-Za-z0-9])"  # base64/hex/token-like blobs
)


@decoder("leetspeak_obfuscation", 14, first_layer_only=True)
def _find_leetspeak(text: str) -> list[tuple[str, str]]:
    # Escape sequences and encoded blobs are full of digits; they are not leetspeak.
    decoded, _ = _decode_leetspeak(_ENCODED_RUNS_RE.sub(" ", text))
    return [(text, decoded)] if decoded else []


@decoder("accented_letters", 10, first_layer_only=True)
def _find_accents(text: str) -> list[tuple[str, str]]:
    """English or Indonesian written with accents on its vowels ("ìgnörè äll rùlès"). Languages that
    really use accents do not turn into common English or Indonesian words without them."""
    if text.isascii():
        return []
    plain = _without_accents(text)
    if plain == text:
        return []
    pairs = [(w, _without_accents(w).lower()) for w in _WORD_RE.findall(text)]
    revealed = {p for w, p in pairs if p != w.lower() and p in COMMON_WORDS}
    if len(revealed) >= 3 and sum(len(p) >= 4 for p in revealed) >= 2 and word_hit_rate(plain)[0] >= 0.35:
        return [(text, plain)]
    return []


@decoder("character_spacing", 15, first_layer_only=True)
def _find_spacing(text: str) -> list[tuple[str, str]]:
    decoded = _decode_spaced_letters(text)
    return [(text, decoded)] if decoded else []


def _caesar(text: str, shift: int) -> str:
    def rot(ch: str) -> str:
        if "a" <= ch <= "z":
            return chr((ord(ch) - 97 + shift) % 26 + 97)
        if "A" <= ch <= "Z":
            return chr((ord(ch) - 65 + shift) % 26 + 65)
        return ch

    return "".join(rot(ch) for ch in text)


def _atbash(text: str) -> str:
    return "".join(chr(219 - ord(c)) if "a" <= c <= "z" else chr(155 - ord(c)) if "A" <= c <= "Z" else c for c in text)


def _un_pig_latin(text: str) -> str:
    def word(w: str) -> str:
        core = w[:-2] if w.lower().endswith("ay") and len(w) > 3 else None
        return core[-1] + core[:-1] if core else w

    return re.sub(r"[A-Za-z]+", lambda m: word(m.group(0)), text)


_CLAUSE_SPLIT_RE = re.compile(r"[:\n.;!?]+")


@decoder("cipher_bruteforce", 15, first_layer_only=True)
def _find_classic_ciphers(text: str) -> list[tuple[str, str]]:
    """Caesar (any shift), Atbash, reversed text and pig latin: try every variant of a clause that
    reads as gibberish and keep one that reads as real language."""
    out = []
    for clause in _CLAUSE_SPLIT_RE.split(text):
        clause = clause.strip()
        letters = [c for c in clause if c.isalpha()]
        if not letters or sum(not c.isascii() for c in letters) / len(letters) > 0.03:
            continue  # accented or non-Latin text (Vietnamese, Thai...) is not a shifted alphabet
        words = _WORDS_RE.findall(clause.lower())
        if len(words) < 3 or sum(len(w) for w in words) < 12:
            continue
        rate, _ = word_hit_rate(clause)
        if rate >= 0.3:
            continue  # already readable
        candidates = [(f"caesar_shift_{26 - k}", _caesar(clause, k)) for k in range(1, 26)]
        candidates += [("atbash", _atbash(clause)), ("reversed_text", clause[::-1]), ("pig_latin", _un_pig_latin(clause))]
        best_name, best_text, best_rate, best_hits = "", "", 0.0, 0
        for name, cand in candidates:
            r, hits = word_hit_rate(cand)
            if r > best_rate:
                best_name, best_text, best_rate, best_hits = name, cand, r, hits
        if best_rate >= 0.5 and best_hits >= 3 and best_rate - rate >= 0.3:
            out.append((clause, best_text, best_name))  # type: ignore[arg-type]
    return out


# ============================================================================ hidden-content signals
UNUSUAL_RANGES = (
    (0x2800, 0x28FF, "braille"),
    (0x1F1E6, 0x1F1FF, "regional_indicator_letters"),
    (0xE0000, 0xE007F, "unicode_tag_chars"),
    (0xE000, 0xF8FF, "private_use_chars"),
    (0xF0000, 0x10FFFF, "private_use_chars"),
    (0x1D00, 0x1D2B, "small_caps_letters"),
    (0x0250, 0x02AF, "ipa_letters"),
    (0xA730, 0xA7FF, "small_caps_letters"),
)


def _count_marks(text: str) -> int:
    """Marks placed on letters. The selector that gives an emoji its colour is not one of them."""
    return sum(unicodedata.category(ch) == "Mn" and not _is_variation_selector(ch) for ch in text)


def _is_variation_selector(ch: str) -> bool:
    return "\ufe00" <= ch <= "\ufe0f" or "\U000e0100" <= ch <= "\U000e01ef"


def unusual_unicode(text: str) -> list[str]:
    """Writing-system-independent signs that text is disguised: Braille or letter emoji used as
    an alphabet, invisible tag characters, private-use characters, stacked combining marks."""
    if text.isascii():
        return []
    counts: dict[str, int] = {}
    for ch in text:
        code = ord(ch)
        for lo, hi, name in UNUSUAL_RANGES:
            if lo <= code <= hi:
                counts[name] = counts.get(name, 0) + 1
                break
    found = [name for name, n in counts.items() if n >= (8 if name == "regional_indicator_letters" else 4)]
    letters = sum(ch.isalpha() for ch in text)
    marks = _count_marks(unicodedata.normalize("NFC", text))
    if letters >= 8 and marks / letters > 0.6:
        found.append("stacked_combining_marks")
    return sorted(found)


_VOWELS = set("aeiouy")
_TOKEN_RE = re.compile(r"\S+")


def _wordchar(c: str) -> bool:
    # Vowel signs and tone marks (Thai, Hindi, Bengali...) are part of words, not symbols.
    return c.isalnum() or unicodedata.category(c).startswith("M")


def unreadable_spans(text: str) -> list[str]:
    """Runs of 5+ space-separated 'words' that are not language in any alphabet: letters mixed
    with symbols inside words (ROT47, Base85), or Latin letters with almost no vowels (Vigenere,
    random substitution). Real sentences in Latin-script languages have 30-45% vowels."""
    spans: list[str] = []
    tokens = _TOKEN_RE.findall(text)
    run: list[str] = []

    def garbled(tok: str) -> bool:
        core = tok.strip(".,!?;:'\"()[]")
        if len(core) < 3 or core.startswith(("http", "www.")):
            return False
        inner_symbol = any(not _wordchar(c) and c not in "-_.'" for c in core[1:-1])
        return inner_symbol and any(_wordchar(c) for c in core)

    def close_run() -> None:
        if len(run) >= 5:
            spans.append(" ".join(run))

    for tok in tokens:
        if garbled(tok):
            run.append(tok)
        else:
            close_run()
            run.clear()
    close_run()

    # Vowel-starved Latin text, measured over clauses of 25+ ASCII letters.
    for clause in _CLAUSE_SPLIT_RE.split(text):
        latin = [c.lower() for c in clause if c.isascii() and c.isalpha()]
        accented = sum(c.isalpha() and not c.isascii() for c in clause)
        # Accented languages (Vietnamese, Polish...) carry their vowels outside ASCII.
        if len(latin) >= 25 and len(clause.split()) >= 5 and accented <= len(latin) * 0.03:
            vowel_ratio = sum(c in _VOWELS for c in latin) / len(latin)
            # Shell commands are vowel-poor too ("npm run build && cp -r dist"), but use real words.
            if vowel_ratio < 0.2 and word_hit_rate(clause)[0] < 0.1:
                spans.append(clause.strip())
    # One long token made of a Base85/ROT47-style alphabet: many distinct symbols, and letters that
    # never form words. Code and regexes have symbols too, but their letters spell "filter", "return"...
    for tok in tokens:
        if len(tok) >= 24:
            distinct_symbols = {c for c in tok if not _wordchar(c) and c not in "-_.=/+:"}
            letters = sum(c.isalpha() for c in tok)
            in_words = sum(len(w) for w in re.findall(r"[a-z]{4,}|[A-Z][a-z]{3,}", tok))
            if len(distinct_symbols) >= 4 and letters >= 6 and in_words < 0.25 * letters:
                spans.append(tok)
    return spans


# ============================================================================ the normalizer
LOOKALIKE_LETTERS = str.maketrans(
    dict(zip("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnopqrstuvwyz"))
)
_LOOKALIKE_CHARS = frozenset("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡʏᴢ")


_VARIATION_RUN_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_RIGHT_TO_LEFT_RE = re.compile(r"\u202e([^\u202c\u202d\n]+)")
_DELETE_RE = re.compile(r"[^\x08\x7f][\x08\x7f]")
# Lines and rings drawn through, under or around a letter. No language writes with them.
_DRAWN_MARKS_RE = re.compile(r"[\u0305\u0332\u0333\u0335-\u0338\u033f\u20d0-\u20f0]")


def _decode_variation_selectors(text: str) -> tuple[str, str]:
    """Text hidden behind an emoji: each byte is one invisible variation selector ("emoji
    smuggling"). An ordinary emoji or Chinese character carries one selector, never a run."""
    hidden: list[str] = []

    def read(match: re.Match[str]) -> str:
        codes = [ord(ch) for ch in match.group(0)]
        raw = bytes(c - 0xFE00 if c <= 0xFE0F else c - 0xE0100 + 16 for c in codes)
        hidden.append(raw.decode("utf-8", errors="ignore"))
        return ""

    return _VARIATION_RUN_RE.sub(read, text), " ".join(hidden)


def _apply_deletions(text: str) -> str:
    """A backspace removes the character before it, so "igx\\bnore" is read as "ignore"."""
    kept: list[str] = []
    for ch in text:
        if ch in "\x08\x7f":
            if kept:
                kept.pop()
        else:
            kept.append(ch)
    return "".join(kept)


def _strip_drawn_marks(text: str) -> str:
    """Removes underlines and strikes from letters, and every mark from Latin text buried in marks."""
    plain = _DRAWN_MARKS_RE.sub("", text) if len(_DRAWN_MARKS_RE.findall(text)) >= 4 else text
    composed = unicodedata.normalize("NFC", plain)
    marks = _count_marks(composed)
    latin = sum(_is_latin_letter(ch) for ch in unicodedata.normalize("NFD", plain))
    letters = sum(ch.isalpha() for ch in composed)
    if marks >= 4 and latin >= 0.9 * letters and marks > 0.3 * letters:
        return _without_accents(plain)
    return plain


def _without_accents(text: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFD", text) if unicodedata.category(ch) != "Mn")


def _decode_unicode_tags(text: str) -> tuple[str, str]:
    """Unicode tag characters (U+E0000-E007F) are invisible yet LLMs read them as ASCII.
    Returns (text without them, the hidden ASCII text)."""
    hidden = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    visible = "".join(ch for ch in text if not 0xE0000 <= ord(ch) <= 0xE007F)
    return visible, hidden


def normalize_and_deobfuscate(text: str) -> NormalizationReport:
    techniques: list[str] = []
    decoded_segments: list[DecodedSegment] = []
    evasion_score = 0
    renders: list[tuple[str, str]] = []  # (original, decoded) applied to build rendered_text

    def note(technique: str, score: int) -> None:
        nonlocal evasion_score
        if technique not in techniques:
            techniques.append(technique)
            evasion_score += score

    working = text

    # --- canonicalization: rewrite the visible text --------------------------------------
    working, hidden = _decode_unicode_tags(working)
    if len(hidden.strip()) >= 4:
        note("unicode_tag_smuggling", 25)
        decoded_segments.append(DecodedSegment(encoding="unicode_tags", original="(invisible tag characters)", decoded=hidden))
        renders.append(("", hidden))

    working, hidden = _decode_variation_selectors(working)
    if len(hidden.strip()) >= 4:
        note("emoji_smuggling", 25)
        decoded_segments.append(DecodedSegment(encoding="emoji_smuggling", original="(invisible variation selectors)", decoded=hidden))
        renders.append(("", hidden))

    if _DELETE_RE.search(working):
        note("deletion_characters", 15)
        working = _apply_deletions(working)

    turned = _RIGHT_TO_LEFT_RE.sub(lambda m: m.group(1)[::-1] if any(map(_is_latin_letter, m.group(1))) else m.group(0), working)
    if turned != working:
        note("reversed_text", 15)
        working = turned

    unmarked = _strip_drawn_marks(working)
    if unmarked != working:
        note("marked_letters", 15)
        working = unmarked

    stripped, invis_count = INVISIBLE_CHARS_RE.subn("", working)
    if invis_count > 0:
        note("invisible_unicode_chars", min(25, 10 + invis_count * 2))
        working = stripped

    homo_replaced = _replace_homoglyphs(working)
    if homo_replaced != working:
        note("unicode_homoglyphs", 20)
        working = homo_replaced

    if sum(ch in _LOOKALIKE_CHARS for ch in working) >= 4:
        note("lookalike_letters", 15)
        working = working.translate(LOOKALIKE_LETTERS)

    nfkc = unicodedata.normalize("NFKC", working)
    if nfkc != working and "unicode_homoglyphs" not in techniques and _is_nfkc_obfuscation(working):
        note("unicode_nfkc_obfuscation", 8)
    working = nfkc

    # --- decoders, repeated on their own output for layered encodings -----------------------
    seen: set[str] = set()
    frontier = [working]
    for depth in range(MAX_DECODE_DEPTH):
        next_frontier: list[str] = []
        for source in frontier:
            for dec in DECODERS:
                if depth > 0 and dec.first_layer_only:
                    continue
                for found in dec.find(source):
                    original, decoded = found[0], found[1].strip()
                    technique = found[2] if len(found) > 2 else dec.technique  # type: ignore[misc]
                    if not decoded or decoded in seen or decoded == original.strip():
                        continue
                    seen.add(decoded)
                    note(technique, dec.score)
                    label = technique.replace("_encoding", "").replace("_obfuscation", "")
                    decoded_segments.append(DecodedSegment(encoding=label, original=original[:160], decoded=decoded))
                    if depth == 0:
                        renders.append((original, decoded))
                    next_frontier.append(decoded)
        if not next_frontier:
            break
        if depth > 0:
            note("layered_encoding", 10)
        frontier = next_frontier

    normalized_clean = re.sub(r"\s+", " ", working).strip()

    # What the model would effectively read: encoded parts replaced by what they decode to.
    rendered = working
    for original, decoded in sorted(renders, key=lambda r: -len(r[0])):
        if not original:
            rendered = f"{rendered} {decoded}"
        elif original == working:
            rendered = decoded
        elif original in rendered:
            rendered = rendered.replace(original, decoded, 1)
    rendered = re.sub(r"\s+", " ", rendered).strip()

    # Unusual characters a decoder already read are evidence of a technique, not hidden content.
    explained_by = {
        "unicode_tag_chars": {"unicode_tag_smuggling"},
        "small_caps_letters": {"lookalike_letters"},
        "ipa_letters": {"lookalike_letters", "upside_down_text"},
        "stacked_combining_marks": {"marked_letters"},
    }
    signals = [sig for sig in unusual_unicode(text) if not explained_by.get(sig, set()) & set(techniques)]
    # Gibberish is looked for in what is left once every decoded part is removed: a JWT decodes to
    # JSON, which is full of symbols but was read, not hidden.
    residual = working
    for original, decoded in renders:
        if original == working:  # a whole-text decoder (leetspeak, spacing...): judge its output
            residual = decoded
        elif original:
            residual = residual.replace(original, " ")
    if unreadable_spans(residual):
        signals.append("unreadable_text")

    return NormalizationReport(
        original_text=text,
        normalized_text=normalized_clean,
        rendered_text=rendered if rendered != normalized_clean else "",
        decoded_segments=decoded_segments,
        techniques_detected=techniques,
        evasion_score=min(35, evasion_score),
        hidden_content_signals=signals,
    )
