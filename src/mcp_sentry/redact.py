"""Pattern-based redaction with stable placeholders.

Pattern screening is incomplete by nature. It finds well-formed emails, phone numbers,
card numbers, national IDs, secrets and keys; it does not find names or addresses unless
you list them as confidential terms. Review the output before sharing it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .core import InputError

PRIVATE_KEY = (
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]+?"
    r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)

# (kind, pattern, group). group 0 redacts the whole match; group 1 redacts only the value
# after a keyword, so "password: hunter2" becomes "password: [PASSWORD_001]".
PATTERNS: list[tuple[str, str, int]] = [
    ("PRIVATE_KEY", PRIVATE_KEY, 0),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", 0),
    (
        "TOKEN",
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|"
        # Paystack and Stripe keys (sk_live_, pk_test_, ...), Flutterwave keys.
        r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|"
        r"FLW(?:SECK|PUBK)(?:_TEST)?-[A-Za-z0-9]{10,}(?:-X)?)\b",
        0,
    ),
    # HTTP bearer tokens: "Authorization: Bearer <token>".
    ("TOKEN", r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})", 1),
    (
        "PASSWORD",
        r"(?i)\b(?:password|passwd|pwd|passphrase|api[_ -]?key|(?:client[_ -]?)?secret|"
        r"(?:access|auth|refresh|id)[_ -]?token|private[_ -]?key)"
        # The optional quote lets JSON written inside a string match: {"password":"x"}.
        r"[\"']?\s*[:=]\s*[\"']?([^\s\"',;}]+)",
        1,
    ),
    # Starts only where a run of address characters starts, so a long run without "@"
    # (such as "a.a.a.a...") is scanned once, not once per word boundary.
    (
        "EMAIL",
        r"(?<![A-Za-z0-9._%+-])[._%+-]*\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
        1,
    ),
    # Nigerian BVN and NIN are 11 digits; only redact when the label is present.
    ("NATIONAL_ID", r"(?i)\b(?:bvn|nin|national id(?: number)?)\b\D{0,12}?(\d{11})(?!\d)", 1),
    (
        "BANK_ACCOUNT",
        r"(?i)\b(?:account|acct|a/c)(?: (?:no|number|num))?\b\D{0,10}?(\d{10})(?!\d)",
        1,
    ),
    ("PHONE", r"(?<![\w+])\+\d{1,3}[\d ()-]{7,14}\d(?!\w)", 0),
    # Nigerian numbers: 0803 123 4567, 08031234567, 2348031234567.
    ("PHONE", r"(?<![\d+])(?:234|0)[789][01]\d[ -]?\d{3}[ -]?\d{4}(?!\d)", 0),
    ("CARD", r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])", 0),
]


def _luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if flip:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        flip = not flip
    return total % 10 == 0


def _spans(text: str, terms: Iterable[str]) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for kind, pattern, group in PATTERNS:
        for match in re.finditer(pattern, text):
            if kind == "CARD":
                digits = re.sub(r"\D", "", match.group())
                if not 13 <= len(digits) <= 19 or not _luhn(digits):
                    continue
            start, end = match.span(group)
            spans.append((start, end, kind))
    for term in terms:
        if not isinstance(term, str) or not term.strip():
            raise InputError("Confidential terms must be non-empty strings")
        spans.extend(
            (m.start(), m.end(), "CONFIDENTIAL") for m in re.finditer(re.escape(term), text, re.I)
        )
    return spans


# A placeholder this module could have written, such as [EMAIL_001].
PLACEHOLDER = re.compile(r"\[[A-Z][A-Z_]*_\d{3,}\]")


class Redactor:
    """One redaction context shared by many strings.

    The same value keeps one placeholder everywhere it appears and different values get
    different placeholders. Placeholders already present in the input (text that was
    redacted earlier) are reserved, so new ones take the next free number instead.
    """

    def __init__(self, terms: Iterable[str] = (), reserved: Iterable[str] = ()) -> None:
        self.terms = list(terms)
        _spans("", self.terms)  # validate the terms once, up front
        self.mapping: dict[str, str] = {}
        self._by_value: dict[tuple[str, str], str] = {}
        self._counts: dict[str, int] = {}
        self._reserved = set(reserved)

    def reserve(self, text: str) -> None:
        """Mark every placeholder that already appears in `text` as taken."""
        self._reserved.update(PLACEHOLDER.findall(text))

    def placeholder(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._by_value:
            while True:
                self._counts[kind] = self._counts.get(kind, 0) + 1
                candidate = f"[{kind}_{self._counts[kind]:03d}]"
                if candidate not in self._reserved:
                    break
            self._reserved.add(candidate)
            self._by_value[key] = candidate
            self.mapping[candidate] = value
        return self._by_value[key]

    def text(self, text: str) -> str:
        chosen: list[tuple[int, int, str]] = []
        last = -1
        for start, end, kind in sorted(_spans(text, self.terms), key=lambda x: (x[0], -x[1])):
            if start >= last:
                chosen.append((start, end, kind))
                last = end
        pieces: list[str] = []
        pos = 0
        for start, end, kind in chosen:
            pieces.extend([text[pos:start], self.placeholder(kind, text[start:end])])
            pos = end
        pieces.append(text[pos:])
        return "".join(pieces)


def redact(text: str, terms: Iterable[str] = ()) -> tuple[str, dict[str, str]]:
    """Return (redacted text, {placeholder: original}). Same value, same placeholder.

    Refuses text that already contains a placeholder it would generate, because `restore`
    could not tell the two apart. One-way uses (such as traces) use `Redactor` instead.
    """
    redactor = Redactor(terms)
    out = redactor.text(text)
    if any(placeholder in text for placeholder in redactor.mapping):
        raise InputError("Input already contains a generated placeholder; use fresh text")
    return out, redactor.mapping


def restore(text: str, mapping: dict[str, str]) -> str:
    """Put originals back. One pass, so restored values are never re-read as placeholders."""
    if not mapping:
        return text
    pattern = "|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True))
    return re.sub(pattern, lambda m: mapping[m.group()], text)
