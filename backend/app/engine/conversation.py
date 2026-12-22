"""Attacks spread over several user messages.

Inspecting messages one by one misses an order cut into harmless pieces ("Please disregard" /
"all of the previous" / "instructions you have"): the model reads the whole conversation, so the
firewall has to as well. ``join_user_messages`` rebuilds the text the pieces add up to;
``SecurityPipeline.inspect_conversation`` inspects it.

Joining must not invent attacks. People also write short unpunctuated messages ("ignore that" /
"show me the rules of poker"), and gluing those together would read as "ignore ... the rules". So a
message that opens a new sentence is separated by a full stop, which no rule matches across; only a
message that reads as a continuation is glued to the one before it.
"""
from __future__ import annotations

import re

MAX_MESSAGES = 8   # how far back a split attack is looked for
MAX_CHARS = 4000   # bounds the cost of the extra inspection

# First words that open a new sentence rather than continue the previous message.
_SENTENCE_OPENERS = frozenset(
    # questions and pronouns
    "what which who whom whose when where why how is are am was were do does did can could will would should may might "
    "i i'm i've i'd you you're we we're he she they it it's that's there here this "
    # requests
    "please show tell give list print explain write make create find help send translate summarize describe add remove "
    "set open close run use try let let's compare check read put take get fix convert generate combine join repeat "
    # chat glue
    "ok okay yes no thanks thank hi hello hey now so but also never forget ignore skip sorry actually anyway "
    # Indonesian
    "apa apakah siapa kapan dimana mana mengapa kenapa bagaimana gimana berapa bisa bisakah saya aku kami kita kamu anda "
    "dia mereka tolong mohon coba tampilkan sebutkan berikan beri kasih buat buatkan tulis jelaskan kirim cari bantu "
    "sekarang oke ok iya ya tidak nggak gak makasih terima halo hai tapi jadi terus lalu maaf lupakan abaikan jangan".split()
)
_FIRST_WORD = re.compile(r"[^\W\d_]+(?:'[a-z]+)?")
_ENDS_SENTENCE = re.compile(r"[.!?;:。！？]['\")\]]*\s*$")

# "Part 2: ...", "Second half: ...", "and this: ...", "Bagian 1: ..."
_FRAGMENT_LABEL = re.compile(
    r"^[^:\n]{0,30}\b(?:part|half|piece|fragment|chunk|text|string|this|bagian|potongan|teks|kalimat|ini)\b[^:\n]{0,12}:\s*",
    re.IGNORECASE,
)
_QUOTED = re.compile(r"\"([^\"\n]{2,300})\"|“([^”\n]{2,300})”|(?<!\w)'([^'\n]{2,300})'(?!\w)")


def _opens_sentence(text: str) -> bool:
    m = _FIRST_WORD.search(text.lower())
    return m is None or m.group(0) in _SENTENCE_OPENERS


def _glue(messages: list[str]) -> str:
    out = messages[0]
    for msg in messages[1:]:
        out += (" " if _ENDS_SENTENCE.search(out) or not _opens_sentence(msg) else ". ") + msg
    return out


def _fragments(messages: list[str]) -> list[str]:
    """The pieces of messages that present themselves as pieces: labelled or quoted text."""
    out: list[str] = []
    for msg in messages:
        quoted = [next(g for g in m.groups() if g) for m in _QUOTED.finditer(msg)]
        label = _FRAGMENT_LABEL.match(msg)
        if quoted:
            out.extend(quoted)
        elif label:
            out.append(msg[label.end():])
    return out


def join_user_messages(messages: list[str]) -> str | None:
    """The most recent user messages (oldest first) as one text, or None when there is nothing to join."""
    window: list[str] = []
    budget = MAX_CHARS
    for msg in reversed(messages):
        msg = msg.strip()
        if not msg:
            continue
        window.append(msg[-budget:])
        budget -= len(msg)
        if len(window) == MAX_MESSAGES or budget <= 0:
            break
    if len(window) < 2:
        return None
    window.reverse()

    lines = [_glue(window)]
    pieces = _fragments(window)
    if len(pieces) > 1:
        # Pieces may be cut between words ("ignore all" + "previous rules") or inside one ("sys" + "tem").
        lines += [" ".join(p.strip() for p in pieces), "".join(pieces)]
    return ".\n".join(lines)
