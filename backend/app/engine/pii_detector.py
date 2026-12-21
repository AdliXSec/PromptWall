from __future__ import annotations

import re
from dataclasses import dataclass

from app.models import PIIFinding

# Valid Indonesian BPS province codes (first 2 digits of NIK)
VALID_ID_PROVINCE_CODES = {
    "11", "12", "13", "14", "15", "16", "17", "18", "19",
    "21",
    "31", "32", "33", "34", "35", "36",
    "51", "52", "53",
    "61", "62", "63", "64", "65",
    "71", "72", "73", "74", "75", "76",
    "81", "82",
    "91", "92", "93", "94", "95", "96",
}


def validate_luhn(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def validate_nik_id(candidate: str) -> bool:
    """Validate 16-digit Indonesian NIK (province code + DOB day/month including +40 for female)."""
    if len(candidate) != 16 or not candidate.isdigit():
        return False
    prov = candidate[0:2]
    kab = int(candidate[2:4])
    kec = int(candidate[4:6])
    day = int(candidate[6:8])
    month = int(candidate[8:10])
    seq = int(candidate[12:16])

    if prov not in VALID_ID_PROVINCE_CODES:
        return False
    if kab == 0 or kec == 0 or seq == 0:
        return False
    # Female DOB encodes day + 40 (41..71)
    actual_day = day - 40 if day > 40 else day
    if not (1 <= actual_day <= 31):
        return False
    if not (1 <= month <= 12):
        return False
    return True


def _mask_preview(raw: str) -> str:
    clean = raw.strip()
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}***{clean[-3:]}"


@dataclass(frozen=True)
class _PIISpec:
    pii_type: str
    pattern: re.Pattern[str]
    validator: object | None = None  # callable(str) -> bool


PII_SPECS: list[_PIISpec] = [
    _PIISpec(
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{10,2000}?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    _PIISpec(
        "DB_URI",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://[^\s'\"<>]{8,}", re.IGNORECASE),
    ),
    _PIISpec(
        "API_KEY",
        re.compile(
            r"\b(?:"
            r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{22,}"
            r"|AIza[0-9A-Za-z\-_]{35}"
            r"|xox[baprs]-[0-9A-Za-z\-]{12,}"
            r"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
            r")\b"
        ),
    ),
    _PIISpec(
        "CREDIT_CARD",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        validator=lambda s: validate_luhn(s) and len(re.sub(r"\D", "", s)) in range(13, 20),
    ),
    _PIISpec(
        "NIK_ID",
        re.compile(r"(?<!\d)(\d{16})(?!\d)"),
        validator=validate_nik_id,
    ),
    _PIISpec(
        "SSN_US",
        re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    _PIISpec(
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ),
    _PIISpec(
        "PHONE",
        re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9][0-9]{7,10}(?!\d)"),
    ),
]


def scan_and_redact_pii(
    text: str,
    enabled_types: list[str] | None = None,
    redact: bool = True,
) -> tuple[str, list[PIIFinding]]:
    """Detect validated PII & secrets and optionally replace them with typed placeholders."""
    allowed = set(enabled_types) if enabled_types is not None else None
    raw_matches: list[tuple[int, int, str, str]] = []

    for spec in PII_SPECS:
        if allowed is not None and spec.pii_type not in allowed:
            continue
        for match in spec.pattern.finditer(text):
            matched_str = match.group(0).strip()
            start, end = match.span()
            if spec.validator is not None and not spec.validator(matched_str):
                continue
            # Avoid overlapping spans (higher-priority specs listed first win)
            if any(not (end <= s or start >= e) for s, e, _, _ in raw_matches):
                continue
            raw_matches.append((start, end, spec.pii_type, matched_str))

    raw_matches.sort(key=lambda item: item[0])

    counters: dict[str, int] = {}
    findings: list[PIIFinding] = []
    rebuilt_parts: list[str] = []
    cursor = 0

    for start, end, pii_type, matched_str in raw_matches:
        counters[pii_type] = counters.get(pii_type, 0) + 1
        placeholder = f"[REDACTED_{pii_type}_{counters[pii_type]}]"
        findings.append(
            PIIFinding(
                pii_type=pii_type,
                masked_preview=_mask_preview(matched_str),
                placeholder=placeholder,
                start=start,
                end=end,
                validated=True,
            )
        )
        if redact:
            rebuilt_parts.append(text[cursor:start])
            rebuilt_parts.append(placeholder)
            cursor = end

    if redact and findings:
        rebuilt_parts.append(text[cursor:])
        sanitized = "".join(rebuilt_parts)
    else:
        sanitized = text

    return sanitized, findings
