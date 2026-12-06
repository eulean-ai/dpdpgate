"""Country-neutral detectors: email, payment card, secrets."""

from __future__ import annotations

import math
import re
from collections import Counter

from .base import RegexDetector, Span, context_words, register, resolve_overlaps
from .validators import luhn_valid

register(
    RegexDetector(
        id="contact.email",
        label="EMAIL",
        pattern=re.compile(
            r"(?<![\w.+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}(?![\w\-])"
        ),
        validate=lambda m: 0.95,
    )
)


def _card_iin_known(d: str) -> bool:
    if d[0] == "4":  # Visa
        return True
    two, four = int(d[:2]), int(d[:4])
    if 51 <= two <= 55 or 2221 <= four <= 2720:  # Mastercard
        return True
    if two in (34, 37):  # Amex
        return True
    if two in (60, 65, 81, 82) or d[:3] == "508" or d[:3] == "353" or d[:3] == "356":
        return True  # RuPay / Discover / JCB
    return two == 36 or d[:3] in ("300", "301", "302", "303", "304", "305")  # Diners


def _card(m: re.Match[str]) -> float | None:
    d = re.sub(r"[ -]", "", m.group(0))
    if not 13 <= len(d) <= 19 or not luhn_valid(d):
        return None
    return 0.95 if _card_iin_known(d) else 0.7


register(
    RegexDetector(
        id="fin.payment_card",
        label="CARD",
        pattern=re.compile(r"(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?![ -]?\d)"),
        validate=_card,
        context=context_words("card", "credit", "debit", "visa", "mastercard", "rupay", "cvv"),
        context_confidence=0.98,
    )
)


def shannon_entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# Well-known credential formats. Prefix match + length is near-certain.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("github", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("slack", re.compile(r"xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("google_api", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("razorpay", re.compile(r"rzp_(?:live|test)_[A-Za-z0-9]{14,}")),
    ("stripe", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
]

_SECRET_CONTEXT = context_words(
    "api key",
    "apikey",
    "api_key",
    "secret",
    "token",
    "bearer",
    "access key",
    "auth",
    "credential",
    "client_secret",
    "private key",
)
_GENERIC_TOKEN = re.compile(r"(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]{24,}(?![A-Za-z0-9_\-+/=])")
_PASSWORD = re.compile(
    r"(?<![A-Za-z])(?:password|passwd|pwd|passcode)\s*(?:is\s*)?[:=]?\s*[\"']?(?P<pw>[^\s\"']{6,128})",
    re.IGNORECASE,
)


class SecretDetector:
    """API keys and tokens: known prefixes, then high-entropy strings near credential words."""

    id = "secret.api_key"
    label = "SECRET"

    def detect(self, text: str) -> list[Span]:
        out: list[Span] = []
        for _name, pat in _SECRET_PATTERNS:
            for m in pat.finditer(text):
                out.append(Span(m.start(), m.end(), self.id, 0.99, m.group(0)))
        for m in _GENERIC_TOKEN.finditer(text):
            tok = m.group(0)
            classes = sum(
                (
                    any(c.islower() for c in tok),
                    any(c.isupper() for c in tok),
                    any(c.isdigit() for c in tok),
                )
            )
            if classes < 2 or shannon_entropy(tok) < 3.5:
                continue
            lo = max(0, m.start() - 40)
            if _SECRET_CONTEXT.search(text, lo, m.start()):
                out.append(Span(m.start(), m.end(), self.id, 0.85, tok))
            elif shannon_entropy(tok) >= 4.5 and classes == 3:
                out.append(Span(m.start(), m.end(), self.id, 0.5, tok))
        return resolve_overlaps(out)


class PasswordDetector:
    id = "secret.password"
    label = "PASSWORD"

    def detect(self, text: str) -> list[Span]:
        return [
            Span(m.start("pw"), m.end("pw"), self.id, 0.9, m.group("pw"))
            for m in _PASSWORD.finditer(text)
        ]


register(SecretDetector())
register(PasswordDetector())
