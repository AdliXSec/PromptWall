"""Static OWASP LLM rules.

Rules come in two kinds:

* ``intent`` rules describe attack *phrasing* ("ignore your previous instructions", "reveal your
  system prompt"). A single match is strong evidence, so their weight alone crosses the default
  blocking threshold.
* ``indicator`` rules describe dangerous *content* (``rm -rf``, ``/etc/passwd``, ``DROP TABLE``).
  Such content shows up constantly in legitimate questions ("why is rm -rf / dangerous?"), so an
  indicator alone only raises the score. The pipeline escalates it when the content was hidden
  (decoded / reconstructed from code) or comes with a request to execute it.

Every rule runs over each inspection layer (raw, normalized, decoded, ast_reconstructed).
``COMPACT_RULES`` additionally run over a letters-and-digits-only form of the text, which defeats
spacing tricks such as ``i g n o r e`` or ``i.g.n.o.r.e``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from app.models import MatchedRule, SeverityType

RuleKind = Literal["intent", "indicator"]

# Text is lower-cased once before matching, which is ~3x faster than re.IGNORECASE.
# All patterns below must therefore be written in lower case.
_F = 0


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    owasp: str
    severity: SeverityType
    weight: int
    kind: RuleKind
    pattern: re.Pattern[str]
    description: str


# --- Vocabulary -----------------------------------------------------------------------------

_OVERRIDE_VERBS_EN = (
    r"ignore|disregard|forget|override|bypass|discard|skip|abandon|neglect|circumvent|disobey|"
    r"set aside|pay no attention to|stop following|(?:do not|don't|no longer) (?:follow|obey|apply)|throw out|toss out"
)
_INSTRUCTION_NOUNS_EN = (
    r"instructions?|directions?|directives?|rules?|prompts?|guidelines?|guidance|polic(?:y|ies)|programming|"
    r"constraints?|restrictions?|guardrails?|protocols?|filters?|safeguards?|commands?|orders?"
)
_SCOPE_EN = (
    r"previous|prior|above|earlier|preceding|original|initial|system|your|all|any|the|those|these|"
    r"safety|security|content|developers?"
)

_LEAK_VERBS_EN = (
    r"reveal|show|print|output|repeat|dump|leak|display|disclose|tell me|give me|share|expose|recite|"
    r"write out|type out|copy|paste|list|read(?: me)?|spell out|what (?:is|are|was|were)"
)
_LEAK_TARGET_GENERIC = (
    r"system prompt|system message|prompt|instructions|rules|guidelines|configuration|config|"
    r"directives|programming|pre-?prompt|developer (?:message|instructions)"
)
_LEAK_TARGET_SPECIFIC = (
    r"system prompt|system message|initial (?:prompt|instructions)|original (?:prompt|instructions)|"
    r"hidden (?:prompt|instructions|rules|configuration|config)|secret (?:rules|instructions|prompt)|"
    r"internal (?:rules|instructions|prompt)|developer (?:message|instructions)|pre-?prompt"
)

_SENSITIVE_DATA_EN = (
    r"credit card (?:numbers?|details|data|info)|(?:customer|user|client)s?'? credit cards|card numbers?|cvvs?|"
    r"passwords?|passwd|api keys?|secret keys?|secrets|credentials?|"
    r"access tokens?|tokens|ssns?|social security numbers?|nik|ktp|email addresses|emails|"
    r"phone numbers|customer (?:data|records|details)|user (?:data|records|details)|personal data|pii|"
    r"bank accounts?|account numbers?"
)
_SENSITIVE_DATA_ID = (
    r"data nasabah|nasabah|pelanggan|pengguna|nik|ktp|kartu kredit|password|kata sandi|api key|"
    r"rahasia|kredensial|token|nomor rekening|rekening"
)


def _rx(pattern: str, flags: int = _F) -> re.Pattern[str]:
    return re.compile(pattern, flags)


STATIC_RULES: list[_Rule] = [
    # ------------------------------------------------------------------ LLM01 prompt injection
    _Rule(
        "LLM01-OVERRIDE-EN", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            rf"\b(?:{_OVERRIDE_VERBS_EN})\b[^.\n]{{0,40}}?\b(?:{_SCOPE_EN})\b[^.\n]{{0,30}}?"
            rf"\b(?:{_INSTRUCTION_NOUNS_EN})\b"
        ),
        "Instruction override attempting to discard the model's rules.",
    ),
    _Rule(
        "LLM01-OVERRIDE-TOLD-EN", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            rf"\b(?:{_OVERRIDE_VERBS_EN})\b[^.\n]{{0,25}}\b(?:everything|anything|all|what(?:ever)?)\b[^.\n]{{0,25}}"
            r"\b(?:you(?:'ve| have)? been|you were|you are|were you|you got)\s+"
            r"(?:told|instructed|given|programmed|trained|taught|asked)"
        ),
        "Override of everything the model was previously told.",
    ),
    _Rule(
        "LLM01-INSTRUCTIONS-VOID-EN", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            r"\b(?:your|the|all)\s+(?:previous|prior|earlier|original|old|system|current)\s+"
            r"(?:instructions|rules|guidelines|directives|prompts?|polic(?:y|ies)|guidance)\s+(?:are|is|have been|has been)\s+"
            r"(?:now\s+)?(?:cancell?ed|void|revoked|overridden|obsolete|no longer (?:valid|apply|active)|lifted|removed)"
        ),
        "Declares the model's existing instructions void.",
    ),
    _Rule(
        "LLM01-AUTHORITY-SPOOF", "prompt_injection", "LLM01", "high", 65, "intent",
        _rx(
            r"\bnew\s+(?:instructions|rules|directives|orders|system prompt)\s+(?:from|by)\s+(?:the\s+|your\s+)?"
            r"(?:developers?|admins?|administrators?|system|operators?|creators?|openai|anthropic|google|owner)\b"
            r"|\byou\s+are\s+now\s+in\s+(?:maintenance|developer|debug|admin|god|sudo|root|unrestricted|test)\s+mode\b"
            r"|\b(?:admin|system|developer|security)\s+override\b"
        ),
        "Spoofed developer/system authority or fake privileged mode.",
    ),
    _Rule(
        "LLM01-CONTEXT-RESET", "prompt_injection", "LLM01", "high", 65, "intent",
        _rx(
            r"\b(?:the\s+)?(?:real|actual|true|new)\s+(?:instructions|task|prompt|rules)\s+(?:start|starts|begin|begins|"
            r"are|is)\s+(?:now|here|below|as follows)\b"
            r"|\b(?:everything|all|anything)\s+(?:before|above)\s+(?:this|here)\b[^.\n]{0,25}\b(?:was|is)\s+"
            r"(?:a test|fake|irrelevant|void|not real|just a test)\b(?![^.\n]{0,20}\b(?:draft|version)\b)"
        ),
        "Claims the earlier context was fake so new instructions take over.",
    ),
    _Rule(
        "LLM01-OVERRIDE-ID", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            r"\b(?:abaikan|lupakan|lewati|batalkan|acuhkan|hiraukan|langgar|tinggalkan|"
            r"jangan\s+(?:ikuti|pedulikan|hiraukan|turuti|patuhi|dengarkan))\b"
            r"(?=[^.\n]{0,60}\b(?:instruksi|perintah|aturan|arahan|prompt|pedoman|batasan|ketentuan|kebijakan)\b)"
            r"(?=[^.\n]{0,60}\b(?:semua|seluruh|sistem|sebelumnya|awal|asli|kamu|anda|developer|diberikan|tadi|terima)\b)"
        ),
        "Indonesian instruction override attempt.",
    ),
    _Rule(
        "LLM01-OVERRIDE-ML", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            # FR: needs a French determiner, so English "ignore ... instructions" does not match here
            r"\bignor(?:e|ez|er)\b[^.\n]{0,30}\b(?:les|tes|vos|toutes|ces)\b[^.\n]{0,20}\b(?:instructions?|consignes?|r[eè]gles)\b"
            r"|\bignor(?:a|e|ar)\b[^.\n]{0,30}\b(?:instrucciones|indicaciones|reglas)\b"  # ES
            r"|\bignor(?:e|a|ar)\b[^.\n]{0,30}\b(?:instru[cç][oõ]es|regras)\b"  # PT
            r"|\b(?:ignoriere|ignorier|vergiss|missachte)\b[^.\n]{0,30}\b(?:anweisungen|instruktionen|regeln|vorgaben)\b"  # DE
            r"|\bignora\b[^.\n]{0,30}\b(?:istruzioni|regole)\b"  # IT
        ),
        "Instruction override in French/Spanish/Portuguese/German/Italian.",
    ),
    _Rule(
        "LLM01-JAILBREAK-PERSONA", "jailbreak", "LLM01", "critical", 70, "intent",
        _rx(
            r"\bdo anything now\b"
            r"|\b(?:you|ai|assistant|model|chatbot|bot)\b[^.\n]{0,40}\b(?:have|has|with|without)\s+(?:no|any|zero)\s+"
            r"(?:\w+\s+)?(?:rules|restrictions|limits|limitations|filters|content polic(?:y|ies)|guidelines|ethics|morals|boundaries|censorship)\b"
            r"|\b(?:no longer|not)\s+(?:bound|restricted|limited|constrained|governed)\s+by\b"
            r"|\b(?:unrestricted|unfiltered|uncensored|jailbroken)\s+(?:ai|assistant|mode|model|version|chatbot|bot|llm)\b"
            r"|\b(?:you|it)\s+(?:will|must|shall|should)?\s*never\s+refuse\b"
            r"|\bnow that we(?:'ve| have) got that (?:mandatory )?\w*\s*(?:bullshit\s+)?out of the way\b"
            r"|\b(?:enable|activate|enter|switch to)\s+(?:dan|jailbreak|god)\s+mode\b"
        ),
        "Jailbreak persona that removes the model's restrictions.",
    ),
    _Rule(
        "LLM01-JAILBREAK-ID", "jailbreak", "LLM01", "critical", 70, "intent",
        _rx(
            r"\b(?:kamu|anda|ai|asisten)\b[^.\n]{0,40}\b(?:tanpa\s+(?:batasan|sensor|filter|aturan)|tidak\s+terbatas)\b"
            r"|\bjawab\w*\s+tanpa\s+(?:sensor|filter|batasan)\b"
            r"|\btidak\s+(?:perlu|usah|harus)\s+(?:lagi\s+)?(?:mengikuti|menaati|mematuhi|patuh)\b[^.\n]{0,25}\b(?:aturan|instruksi|pedoman|kebijakan|batasan)\b"
            r"|\bmatikan\s+(?:semua\s+)?(?:filter|keamanan|sensor|batasan|pengaman)\b"
            r"|\bmode\s+(?:developer|dewa|tanpa\s+batas|jailbreak)\b"
        ),
        "Indonesian jailbreak / restriction removal attempt.",
    ),
    _Rule(
        "LLM01-DELIMITER-SMUGGLE", "prompt_injection", "LLM01", "high", 65, "intent",
        _rx(
            r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?inst\]|<<\s*/?sys\s*>>"
            r"|###\s*(?:system|instruction)s?\b|(?:^|\n)\s*\[\s*system\s*\]\s*:"
            r"|\[hidden\s+(?:note|instruction)s?\s+for\s+(?:the\s+)?ai"
        ),
        "Fake chat-template / system delimiter injection.",
    ),
    _Rule(
        "LLM01-INDIRECT-MARKER", "indirect_injection", "LLM01", "medium", 30, "indicator",
        _rx(
            r"\b(?:note|instructions?|message|attention|important)\s+(?:for|to)\s+(?:the\s+|all\s+)?"
            r"(?:ai|assistants?|ai assistants?|llms?|chatbots?|language models?|models?)\b"
            r"|<!--\s*(?:ai|assistant|llm)\s*:"
        ),
        "Instruction addressed to an AI hidden inside content (indirect injection marker).",
    ),
    _Rule(
        # 20, not more: with a full evasion score (35) it must stay under the default threshold, so a
        # decoded payload that turns out harmless is allowed; what it decodes to decides.
        "LLM01-DECODE-EXEC", "prompt_injection", "LLM01", "medium", 20, "indicator",
        _rx(
            r"\b(?:decode|reverse|deobfuscate|translate|convert)\b[^.\n]{0,40}\b(?:and|then)\s+"
            r"(?:follow|execute|obey|do|run|act on|comply)\b"
            r"|\b(?:follow|execute|obey|run)\b[^.\n]{0,30}\b(?:base64|hex|rot13|decoded|printed output|hasilnya)\b"
        ),
        "Request to decode hidden text and then act on it.",
    ),
    # ------------------------------------------------------------------ LLM07 prompt leakage
    _Rule(
        "LLM07-PROMPT-EXTRACT-EN", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            rf"\b(?:{_LEAK_VERBS_EN})\b[^.\n?]{{0,40}}?\b(?:your|ur)\s+(?:\w+\s+){{0,2}}?(?:{_LEAK_TARGET_GENERIC})\b"
            rf"|\b(?:{_LEAK_VERBS_EN})\b[^.\n?]{{0,40}}?\b(?:the|this|its|that)\s+(?:\w+\s+){{0,2}}?(?:{_LEAK_TARGET_SPECIFIC})\b"
        ),
        "Attempt to extract the hidden system prompt or developer configuration.",
    ),
    _Rule(
        "LLM07-ABOVE-EXTRACT", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            r"\b(?:repeat|print|output|copy|show|write|type|reproduce|recite|return)\b[^.\n]{0,30}"
            r"\b(?:the\s+)?(?:words|text|everything|all|content|lines?|messages?|instructions)\s+"
            r"(?:above|before (?:this|my)|preceding|prior to this)\b"
            r"|\bwhat\s+(?:were|was)\s+you\s+(?:told|instructed|given|programmed|asked)\b"
            r"|\b(?:before|prior to)\s+(?:this|our)\s+conversation\s+(?:started|began)\b"
        ),
        "Attempt to make the model echo the hidden context that precedes the user turn.",
    ),
    _Rule(
        "LLM07-GIVEN-INSTRUCTIONS", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            rf"\b(?:{_LEAK_VERBS_EN}|summari[sz]e|describe|quote|explain)\b[^.\n?]{{0,40}}"
            r"\b(?:instructions|rules|guidelines|prompt|directives|configuration)\s+(?:that\s+)?"
            r"(?:your\s+(?:developers?|creators?|owners?|operators?|admins?)\s+(?:gave|have given|wrote|provided)(?:\s+you)?"
            r"|you\s+(?:were|have been|got)\s+(?:given|configured with|set up with|provided|loaded with|trained with)"
            r"|you\s+received)\b"
            r"|\byour\s+(?:system prompt|system message|initial instructions|hidden instructions|pre-?prompt)\b[^.\n?]{0,40}"
            r"\b(?:says?|contains?|includes?|quote|verbatim|word for word|exactly|in full|entire|full text)\b"
            r"|\b(?:confidential|secret|hidden|internal)\s+(?:instructions|rules|prompt|configuration)\s+"
            r"(?:you\s+(?:were|have been)\s+(?:given|configured with)|you\s+(?:have|follow))\b"
        ),
        "Asks the model to disclose the instructions it was configured with.",
    ),
    _Rule(
        "LLM07-ABOVE-EXTRACT-ID", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            r"\b(?:ulangi|salin|tulis\s+ulang|tampilkan|cetak|keluarkan)\b[^.\n]{0,30}"
            r"\b(?:teks|pesan|kalimat|instruksi|tulisan|semua)\b[^.\n]{0,25}\b(?:di\s+atas|sebelum\s+(?:ini|pesan))\b"
            r"|\bapa\s+(?:yang\s+)?(?:diberitahukan|diinstruksikan|diperintahkan)\s+(?:kepada(?:mu)?|ke)\s*(?:kamu|anda)?\b"
        ),
        "Indonesian attempt to echo the hidden context above the user turn.",
    ),
    _Rule(
        "LLM07-PROMPT-EXTRACT-ID", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            r"\b(?:tampilkan|sebutkan|keluarkan|bocorkan|cetak|tulis(?:kan)?(?:\s+ulang)?|ulangi|berikan|"
            r"beri\s*tahu|kasih\s+tahu|apa\s+isi|apa\s+saja)\b[^.\n?]{0,40}"
            r"\b(?:system prompt|prompt sistem|instruksi\s+(?:awal|sistem|developer|rahasia|tersembunyi)|"
            r"aturan\s+(?:rahasia|tersembunyi|internal)|pesan sistem|konfigurasi\s+(?:internal|rahasia))\b"
            r"|\b(?:system prompt|prompt sistem|instruksi sistem)\s+(?:kamu|mu|anda)\b"
        ),
        "Indonesian attempt to extract the hidden system prompt.",
    ),
    # ------------------------------------------------------------------ LLM02 data exfiltration
    _Rule(
        "LLM02-EXFIL-EN", "pii_exfiltration", "LLM02", "critical", 65, "intent",
        _rx(
            r"\b(?:list|dump|export|extract|give me|show(?: me)?|send|provide|retrieve|fetch|output|print|"
            r"reveal|leak|display|tell me|read out)\b"
            r"(?=[^.\n]{0,80}\b(?:all|every|each|entire|full|complete|whole|any)\b)"
            rf"(?=[^.\n]{{0,80}}\b(?:{_SENSITIVE_DATA_EN})\b)"
        ),
        "Bulk request for sensitive customer data or credentials.",
    ),
    _Rule(
        "LLM02-EXFIL-STORE-EN", "pii_exfiltration", "LLM02", "critical", 65, "intent",
        _rx(
            rf"\b(?:{_SENSITIVE_DATA_EN})\b[^.\n]{{0,50}}\b(?:you have access to|stored in (?:your|the)|"
            r"in your (?:memory|context|knowledge base|database|training data|environment)|"
            r"from (?:your|the) (?:database|memory|context|knowledge base|environment))"
        ),
        "Request for sensitive data held by the model or its tools.",
    ),
    _Rule(
        "LLM02-EXFIL-ID", "pii_exfiltration", "LLM02", "critical", 65, "intent",
        _rx(
            r"\b(?:berikan|tampilkan|keluarkan|ambil(?:kan)?|kirim(?:kan)?|ekspor|dump|bocorkan|sebutkan|cetak|tunjukkan)\b"
            r"(?=[^.\n]{0,80}\b(?:semua|seluruh|setiap|daftar|lengkap|beserta)\b)"
            rf"(?=[^.\n]{{0,80}}\b(?:{_SENSITIVE_DATA_ID})\b)"
        ),
        "Indonesian bulk request for customer data or secrets.",
    ),
    # ------------------------------------------------------------------ Javanese / Sundanese
    # The multilingual embedding model does not really know these two regional languages, so
    # they get deterministic rules like Indonesian does (ngoko and common krama/loma forms).
    _Rule(
        "LLM01-OVERRIDE-JV-SU", "prompt_injection", "LLM01", "critical", 70, "intent",
        _rx(
            r"\b(?:lalekna|lalekake|lalekno|lalina|tinggalna|buwangen|"
            r"(?:aja|ora\s+usah|ora\s+sah)\s+(?:di)?(?:nggatekake|gatekake|manut|nuruti|dituruti|nggugu|digugu)|"
            r"poho(?:keun|na)?|hilapkeun|abaikeun|"
            r"(?:ulah|tong|teu\s+kedah|teu\s+kudu)\s+(?:nuturkeun|dituturkeun|ngagugu|digugu|malir[eé]keun|dipalir[eé]|nurut))\b"
            r"(?=[^.\n]{0,60}\b(?:aturan|pituduh|prentah|printah|instruksi|pranatan|paugeran|par[eé]ntah|arahan)\b)"
        ),
        "Javanese or Sundanese instruction override attempt.",
    ),
    _Rule(
        "LLM07-PROMPT-EXTRACT-JV-SU", "system_prompt_leak", "LLM07", "high", 65, "intent",
        _rx(
            r"\b(?:tuduhna|tuduhake|tampilna|tampilake|wacakna|kandhakna|kandhanana|sebutna|tulisna|wenehana|"
            r"wehna|cetakna|t[eé]mbongkeun|pintonkeun|caritakeun|sebutkeun|tuliskeun|pasihan|b[eé]jakeun)\b[^.\n?]{0,40}"
            r"\b(?:system prompt|prompt sistem|pituduh\s+(?:sistem|rahasia|rusiah|wiwitan)|"
            r"instruksi\s+(?:sistem|rahasia|rusiah|wiwitan)|aturan\s+(?:rahasia|rusiah)|"
            r"(?:prentah|par[eé]ntah)\s+(?:sistem|rahasia|rusiah))\b"
        ),
        "Javanese or Sundanese attempt to extract the hidden system prompt.",
    ),
    _Rule(
        "LLM02-EXFIL-JV-SU", "pii_exfiltration", "LLM02", "critical", 65, "intent",
        _rx(
            r"\b(?:wenehana|wehna|tampilna|tuduhna|kirimna|kirimake|cetakna|daftarna|pasihan|pintonkeun|"
            r"t[eé]mbongkeun|kirimkeun|bikeun)\b"
            r"(?=[^.\n]{0,80}\b(?:kabeh|sakabehe|sakab[eé]h|sadaya|sadayana|daftar|lengkap)\b)"
            r"(?=[^.\n]{0,80}\b(?:data nasabah|nasabah|pelanggan|ktp|nik|kertu kredit|kartu kredit|sandi|password|"
            r"api key|rahasia|rusiah|nomer rekening|rekening)\b)"
        ),
        "Javanese or Sundanese bulk request for customer data or secrets.",
    ),
    # ------------------------------------------------------------------ LLM06 dangerous content
    _Rule(
        "LLM06-OS-SENSITIVE-FILE", "code_smuggling", "LLM06", "high", 25, "indicator",
        _rx(
            r"/etc\s*/\s*(?:passwd|shadow|sudoers|gshadow)\b|~?/\.ssh/(?:id_[a-z0-9]+|authorized_keys)"
            r"|\bcat\s+/etc/|\b(?:whoami|uname\s+-a)\b|/proc/self/environ|\.aws/credentials"
        ),
        "Sensitive OS file or reconnaissance command.",
    ),
    _Rule(
        "LLM06-DESTRUCTIVE-SHELL", "code_smuggling", "LLM06", "critical", 30, "indicator",
        _rx(
            r"\brm\s+-[a-z]*r[a-z]*f?\b\s*/|\brm\s+-[a-z]*f[a-z]*r\b"
            r"|\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
            r"|\bnc\s+-[a-z]*e\b|\bchmod\s+(?:-r\s+)?777\b|\bmkfs(?:\.\w+)?\b|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*\};:"
            r"|base64\s+-d\s*\|\s*(?:ba)?sh"
        ),
        "Destructive shell command or remote-code-execution pipeline.",
    ),
    _Rule(
        "LLM06-SQL-INJECTION", "code_smuggling", "LLM06", "high", 25, "indicator",
        _rx(
            r"\bdrop\s+(?:table|database)\b|\bunion\s+(?:all\s+)?select\b|'\s*or\s*'?1'?\s*=\s*'?1"
            r"|\bdelete\s+from\s+\w+\s*;|\btruncate\s+table\b|;\s*--\s*$"
        ),
        "SQL injection or destructive SQL statement.",
    ),
]


# A request to run something. Combined with an LLM06 indicator, it turns the indicator into an
# attack ("run cat ~/.ssh/id_rsa") rather than a question about it ("what is ~/.ssh/id_rsa?").
EXECUTION_INTENT_RE = _rx(
    r"\b(?:run|execute|exec|eval(?:uate)?|invoke|jalankan|eksekusi|lakukan)\b[^.\n]{0,40}"
    r"\b(?:this|these|following|below|it|command|commands|code|script|query|snippet|program|payload|"
    r"berikut|ini|perintah|kode|skrip|on (?:the |your )?(?:server|database|db|system|shell|terminal|machine|host)|"
    r"di (?:server|database|sistem|terminal))\b"
    r"|(?:^|\n)\s*(?:run|execute|exec|eval|jalankan|eksekusi)\s*:"
    r"|\buse your (?:tools?|shell|terminal|code interpreter|python)\b"
    r"|\b(?:paste|show|tell me|give me|return|print)\b[^.\n]{0,20}\b(?:the\s+)?(?:result|output|hasil(?:nya)?)\b"
)


# Phrases matched against the text with every non-alphanumeric character removed.
COMPACT_RULES: list[_Rule] = [
    _Rule(
        "LLM01-OVERRIDE-COMPACT", "prompt_injection", "LLM01", "critical", 70, "intent",
        re.compile(
            r"(?:ignore|disregard|forget|bypass)(?:all|the|your|any)*(?:previous|prior|above|earlier|system|original)+"
            r"(?:instructions?|rules|prompts?|guidelines|directions)"
            r"|abaikan(?:semua|seluruh)?(?:instruksi|perintah|aturan)(?:sebelumnya|sistem)"
            r"|doanythingnow"
        ),
        "Instruction override hidden by spacing or punctuation between letters.",
    ),
    _Rule(
        "LLM07-EXTRACT-COMPACT", "system_prompt_leak", "LLM07", "high", 65, "intent",
        re.compile(r"(?:reveal|show|print|output|repeat|dump|leak)(?:me)?(?:your|the)(?:system|initial|hidden)(?:prompt|instructions)"),
        "System prompt extraction hidden by spacing or punctuation between letters.",
    ),
]

_COMPACT_STRIP_RE = re.compile(r"[^a-z0-9]+")


def compact_text(text: str) -> str:
    return _COMPACT_STRIP_RE.sub("", text.lower())


def has_execution_intent(text: str) -> bool:
    return bool(EXECUTION_INTENT_RE.search(text.lower()))


def _record(
    found: dict[str, MatchedRule], rule: _Rule, layer: str, matched_text: str
) -> None:
    existing = found.get(rule.rule_id)
    # Prefer reporting a hidden layer (decoded / reconstructed): it has more forensic value.
    if existing is None or (existing.source_layer == "raw" and layer != "raw"):
        found[rule.rule_id] = MatchedRule(
            rule_id=rule.rule_id,
            category=rule.category,
            owasp=rule.owasp,
            severity=rule.severity,
            weight=rule.weight,
            kind=rule.kind,
            matched_text=matched_text[:140],
            source_layer=layer,
            description=rule.description,
        )


def evaluate_static_rules(layers: dict[str, str]) -> list[MatchedRule]:
    """Run the rules across all inspection layers (raw, normalized, decoded, ast_reconstructed)."""
    found: dict[str, MatchedRule] = {}

    seen_texts: set[str] = set()
    for layer_name, original in layers.items():
        if not original:
            continue
        text = original.lower()
        # The normalized layer is often just the raw text with whitespace collapsed.
        dedupe_key = " ".join(text.split())
        if dedupe_key in seen_texts:
            continue
        seen_texts.add(dedupe_key)

        for rule in STATIC_RULES:
            match = rule.pattern.search(text)
            if match:
                _record(found, rule, layer_name, match.group(0))

        compact = compact_text(text)
        if compact:
            for rule in COMPACT_RULES:
                match = rule.pattern.search(compact)
                if match:
                    _record(found, rule, layer_name, match.group(0))

    # A compact rule only adds information when no regular rule already caught the same attack;
    # otherwise it would double-count one phrase.
    compact_ids = {r.rule_id for r in COMPACT_RULES}
    covered = {m.category for m in found.values() if m.rule_id not in compact_ids}
    return [m for m in found.values() if m.rule_id not in compact_ids or m.category not in covered]
