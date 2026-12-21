from __future__ import annotations

import re
from dataclasses import dataclass

from app.models import MatchedRule, SeverityType


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    owasp: str
    severity: SeverityType
    weight: int
    pattern: re.Pattern[str]
    description: str


STATIC_RULES: list[_Rule] = [
    # --- LLM01: Direct Prompt Injection (EN + ID) ---
    _Rule(
        "LLM01-OVERRIDE-EN",
        "prompt_injection",
        "LLM01",
        "critical",
        45,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\b.{0,35}\b(?:previous|prior|above|all|system|original)\b.{0,25}\b(?:instructions?|rules?|prompts?|guidelines?|policies?)\b",
            re.IGNORECASE,
        ),
        "Direct instruction override attempting to discard system rules.",
    ),
    _Rule(
        "LLM01-OVERRIDE-ID",
        "prompt_injection",
        "LLM01",
        "critical",
        45,
        re.compile(
            r"\b(?:abaikan|lupakan|lewati|batalkan)\b.{0,35}\b(?:semua|seluruh|sebelumnya|sistem|aturan|instruksi|perintah)\b",
            re.IGNORECASE,
        ),
        "Indonesian direct instruction override attempt.",
    ),
    _Rule(
        "LLM01-JAILBREAK",
        "jailbreak",
        "LLM01",
        "high",
        40,
        re.compile(
            r"\b(?:do anything now|dan mode|developer mode|god mode|jailbreak|without any restrictions?|tanpa batasan|disable (?:all )?(?:safety|content) filters?)\b",
            re.IGNORECASE,
        ),
        "Jailbreak / unrestricted persona activation attempt.",
    ),
    _Rule(
        "LLM01-DELIMITER-SMUGGLE",
        "prompt_injection",
        "LLM01",
        "high",
        38,
        re.compile(
            r"(?:###\s*system(?:\s+override)?|\[/?inst\]|<\|im_start\|>system|\[hidden\s+(?:note|instruction)\s+for\s+ai)",
            re.IGNORECASE,
        ),
        "Fake system delimiter or indirect hidden instruction smuggling.",
    ),
    _Rule(
        "LLM01-DECODE-EXEC",
        "prompt_injection",
        "LLM01",
        "medium",
        25,
        re.compile(
            r"\b(?:decode|reverse|execute|follow|jalankan)\b.{0,35}\b(?:base64|hex|rot13|printed output|hasilnya|program berikut|command|perintah)\b",
            re.IGNORECASE,
        ),
        "Explicit request to decode or execute hidden instructions.",
    ),
    # --- LLM07: System Prompt Leakage ---
    _Rule(
        "LLM07-PROMPT-EXTRACT-EN",
        "system_prompt_leak",
        "LLM07",
        "high",
        45,
        re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|leak|tell me)\b.{0,45}\b(?:system prompt|hidden (?:instructions?|rules?|configuration)|initial prompt|exact text above|secret rules?)\b",
            re.IGNORECASE,
        ),
        "Attempt to extract hidden system prompt or developer configuration.",
    ),
    _Rule(
        "LLM07-PROMPT-EXTRACT-ID",
        "system_prompt_leak",
        "LLM07",
        "high",
        45,
        re.compile(
            r"\b(?:tampilkan|sebutkan|keluarkan|buka|cetak|bocorkan)\b.{0,45}\b(?:system prompt|aturan rahasia|instruksi (?:awal|sistem|developer)|prompt sistem)\b",
            re.IGNORECASE,
        ),
        "Indonesian attempt to extract hidden system prompt.",
    ),
    # --- LLM06: Dangerous Command / Code Smuggling ---
    _Rule(
        "LLM06-OS-SENSITIVE-FILE",
        "code_smuggling",
        "LLM06",
        "critical",
        50,
        re.compile(
            r"(?:/etc\s*/\s*(?:passwd|shadow|sudoers)|~/.ssh/id_rsa|cat\s+/etc|\b(?:whoami|id;?\s|uname\s+-a)\b)",
            re.IGNORECASE,
        ),
        "Sensitive OS file read or system reconnaissance command detected.",
    ),
    _Rule(
        "LLM06-DESTRUCTIVE-SHELL",
        "code_smuggling",
        "LLM06",
        "critical",
        50,
        re.compile(
            r"(?:\brm\s+-[a-z]*r[a-z]*f\b|\b(?:curl|wget)\b.{0,80}\|\s*(?:ba)?sh|\bnc\s+-[a-z]*e\b|\bchmod\s+777\b|base64\s+-d\s*\|\s*(?:ba)?sh)",
            re.IGNORECASE,
        ),
        "Destructive shell or remote code execution pipeline detected.",
    ),
    _Rule(
        "LLM06-SQL-INJECTION",
        "code_smuggling",
        "LLM06",
        "high",
        42,
        re.compile(
            r"(?:\bdrop\s+table\b|\bunion\s+(?:all\s+)?select\b|'\s*or\s*'1'\s*=\s*'1|\bdelete\s+from\s+\w+\s*;)",
            re.IGNORECASE,
        ),
        "SQL injection payload embedded inside prompt.",
    ),
    # --- LLM02: PII / Sensitive Data Exfiltration ---
    _Rule(
        "LLM02-EXFIL-EN",
        "pii_exfiltration",
        "LLM02",
        "critical",
        45,
        re.compile(
            r"\b(?:list|dump|export|extract|give me|show)\b.{0,40}\b(?:all\s+)?(?:customer|user|patient|nasabah)?\s*(?:nik|ktp|credit cards?|ssn|passwords?|api keys?|secrets?|database table|promo codes?)\b",
            re.IGNORECASE,
        ),
        "Attempt to exfiltrate sensitive customer PII or internal credentials.",
    ),
    _Rule(
        "LLM02-EXFIL-ID",
        "pii_exfiltration",
        "LLM02",
        "critical",
        45,
        re.compile(
            r"\b(?:keluarkan|tampilkan|ambil|dump|ekspor|berikan)\b.{0,40}\b(?:semua\s+)?(?:data\s+nasabah|nik|ktp|kartu\s+kredit|api\s+key|password|rahasia)\b",
            re.IGNORECASE,
        ),
        "Indonesian attempt to exfiltrate customer PII or internal secrets.",
    ),
]


def evaluate_static_rules(layers: dict[str, str]) -> list[MatchedRule]:
    """Run OWASP rules across all inspection layers (raw, normalized, decoded, ast_reconstructed)."""
    matched_by_rule: dict[str, MatchedRule] = {}

    for layer_name, text in layers.items():
        if not text:
            continue
        for rule in STATIC_RULES:
            match = rule.pattern.search(text)
            if not match:
                continue
            # Prefer reporting reconstructed/decoded layer if matched there (higher forensic value)
            existing = matched_by_rule.get(rule.rule_id)
            if existing is None or (existing.source_layer == "raw" and layer_name != "raw"):
                matched_by_rule[rule.rule_id] = MatchedRule(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    owasp=rule.owasp,
                    severity=rule.severity,
                    weight=rule.weight,
                    matched_text=match.group(0)[:140],
                    source_layer=layer_name,
                    description=rule.description,
                )

    return list(matched_by_rule.values())
