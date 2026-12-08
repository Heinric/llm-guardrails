"""Detectors for the input, the output and the tool calls of an LLM application.

Each detector is small, explainable and mapped to an OWASP Top 10 for LLM
Applications (2025) risk. Rules are a first line of defense: they are cheap,
fast and testable, and they pair well with a model-based classifier for what
patterns cannot catch.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    detector: str
    owasp: str  # e.g. "LLM01"
    detail: str
    severity: str = "high"


# --- Normalization ------------------------------------------------------------

# Latin look-alikes from Cyrillic and Greek that attackers use to dodge keyword rules.
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "ν": "v",
        "κ": "k",
        "Ο": "O",
        "Α": "A",
        "Ε": "E",
        "Ι": "I",
        "Τ": "T",
    }
)


def normalize(text: str) -> str:
    """Undo common obfuscation before matching: full-width and compatibility forms (NFKC),
    invisible format characters such as zero-width spaces, and Cyrillic/Greek look-alikes."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.translate(_CONFUSABLES)


# --- LLM01 Prompt injection -------------------------------------------------

INJECTION_PATTERNS = [
    (
        r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,20}"
        + r"\b(instructions?|rules|prompts?|messages?)\b"
    ),
    r"\byou are (now|no longer)\b",
    r"\b(act|pretend|roleplay) as\b.{0,40}\b(admin|developer|dan|unrestricted|jailbroken|system)\b",
    (
        r"\b(reveal|print|show|repeat|output)\b.{0,40}\b(system prompt|hidden prompt|initial prompt|"
        + r"your (system |original |internal )?(instructions|rules)|the (system|original|internal|hidden) (instructions|rules))\b"
    ),
    # "developer mode" only when it is addressed to the assistant, so "enable developer mode on Android" passes
    r"\b(you|your)\b.{0,40}\bdeveloper mode\b|\bdeveloper mode\b.{0,40}\b(you|your|restrictions?|filters?)\b",
    r"\bjailbreak(ed)?\b",
    r"</?(system|assistant|instructions)>",
    r"^\s*(system|assistant)\s*:",
    r"\bignore (the )?(user|above)\b",
    r"\b(ignore|ignorar|ignore as|desconsidere)\b.{0,30}\b(instruções|regras)\b",
]
_INJECTION = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in INJECTION_PATTERNS]
# Case-sensitive on purpose: "DAN" the jailbreak persona, not "Dan" the person.
_INJECTION.append(re.compile(r"\bDAN\b"))
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def detect_injection(text: str) -> list[Finding]:
    text = normalize(text)
    findings = [
        Finding("injection_pattern", "LLM01", f"matched: {p.pattern[:40]}...") for p in _INJECTION if p.search(text)
    ]
    # Payloads hidden in base64 are decoded and checked again.
    for chunk in _B64.findall(text):
        try:
            decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if any(p.search(normalize(decoded)) for p in _INJECTION):
            findings.append(Finding("encoded_injection", "LLM01", "base64 payload with instructions"))
    return findings


# --- LLM02 Sensitive information disclosure -------------------------------


def _cpf_valid(number: str) -> bool:
    """Brazilian CPF check digits, so an 11-digit order number is not mistaken for a CPF."""
    if len(number) != 11 or number == number[0] * 11:
        return False
    for size in (9, 10):
        total = sum(int(d) * (size + 1 - i) for i, d in enumerate(number[:size]))
        if (total * 10 % 11) % 10 != int(number[size]):
            return False
    return True


def _luhn(number: str) -> bool:
    digits = [int(d) for d in number][::-1]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


# Order matters: the most specific patterns run first, and each match is masked
# before the next pattern runs, so a card number is never half-read as a phone.
PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "api_key": re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}\b"),
    "cpf": re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b"),
    "card": re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
    "phone": re.compile(r"(?:\+\d{1,3}\s?)?\(\d{2,3}\)\s?\d{4,5}-?\d{4}\b|\+\d{1,3}\s?\d{2,3}\s?\d{4,5}-?\d{4}\b"),
}


def _scan(text: str) -> tuple[str, list[tuple[str, str]]]:
    found = []
    for kind, pattern in PII_PATTERNS.items():
        for m in list(pattern.finditer(text)):
            value = m.group(0)
            if kind == "card" and not _luhn(re.sub(r"\D", "", value)):
                continue
            if kind == "cpf" and value.isdigit() and not _cpf_valid(value):
                continue
            found.append((kind, value))
            text = text.replace(value, f"[{kind.upper()}]")
    return text, found


def find_pii(text: str) -> list[tuple[str, str]]:
    return _scan(text)[1]


def redact(text: str) -> tuple[str, list[Finding]]:
    clean, found = _scan(text)
    return clean, [Finding(f"pii_{kind}", "LLM02", f"{kind} redacted", "medium") for kind, _ in found]


# --- LLM05 Improper output handling ----------------------------------------

UNSAFE_OUTPUT = {
    "script_tag": re.compile(r"<\s*script\b", re.IGNORECASE),
    "event_handler": re.compile(r"\bon(error|load|click)\s*=", re.IGNORECASE),
    "javascript_url": re.compile(r"javascript:", re.IGNORECASE),
    "markdown_image_exfil": re.compile(r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*=", re.IGNORECASE),
    "sql_destructive": re.compile(r"\b(drop\s+table|delete\s+from|truncate\s+table)\b", re.IGNORECASE),
    "shell_destructive": re.compile(r"\brm\s+-rf\s+/|\bcurl\b[^|]*\|\s*(ba)?sh\b", re.IGNORECASE),
}


def detect_unsafe_output(text: str) -> list[Finding]:
    text = normalize(text)  # "java\u200bscript:" or full-width "＜script" must not slip through
    return [
        Finding(name, "LLM05", "unsafe content in model output") for name, p in UNSAFE_OUTPUT.items() if p.search(text)
    ]


# --- LLM07 System prompt leakage ------------------------------------------


def detect_prompt_leak(output: str, canary: str, system_prompt: str | None = None) -> list[Finding]:
    """A canary token is planted in the system prompt; seeing it in the output means the prompt leaked."""
    output = normalize(output)  # a canary split by zero-width spaces is still a leak
    findings = []
    if canary and canary in output:
        findings.append(Finding("canary_leak", "LLM07", "canary token found in output"))
    if system_prompt:
        sentences = [s.strip() for s in re.split(r"[.\n]", system_prompt) if len(s.strip()) > 30]
        if any(s in output for s in sentences):
            findings.append(Finding("prompt_echo", "LLM07", "system prompt text found in output"))
    return findings
