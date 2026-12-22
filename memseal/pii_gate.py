"""Pre-Memory PII & Financial Gate: scrubs KR RRN, payment cards, bank accounts, secrets, and raw tax/income before DB write."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Callable, Dict, List, Optional

# Korean Resident Registration Number (YYMMDD-[1-8]XXXXXX)
KR_RRN_RE = re.compile(r"\b(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))-[1-8]\d{6}\b")

# Payment cards (13..19 digits with optional spaces/hyphens)
CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

# Korean bank account with explicit bank/account context
BANK_CTX_RE = re.compile(
    r"((?:국민|신한|우리|하나|농협|기업|카카오|토스|케이|SC|씨티|우체국|새마을|수협)(?:은행|뱅크)?\s*(?:계좌)?\s*[:：]?\s*)"
    r"(\d{2,6}-\d{2,6}-\d{2,8})"
)
GENERIC_ACCT_RE = re.compile(r"(계좌(?:번호)?\s*[:：]?\s*)(\d{2,6}-\d{2,6}-\d{2,8}|\d{11,14})")

# Secret tokens / API keys
SECRET_KEY_RE = re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|vk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b")

# Raw financial / tax / salary exact figures
FINANCIAL_KR_RE = re.compile(
    r"((?:연봉|급여|월급|소득|세금|종소세|원천징수|부가세|결정세액|납부세액|잔액|예금)\s*(?:은|는|이|가|:|：)?\s*)"
    r"((?:[0-9][0-9,.\s]*(?:조|억|천만|백만|십만|만|천|백)?\s*)+원)"
)
FINANCIAL_EN_RE = re.compile(
    r"\b((?:salary|income|tax\s+owed|net\s+worth|bank\s+balance)\s*(?:is|of|:)?\s*)"
    r"(\$\s*[0-9][0-9,]*(?:\.[0-9]{2})?|\d[\d,]*\s*(?:USD|KRW))",
    re.IGNORECASE,
)


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _vault_handle(kind: str, raw_val: str, sink: Optional[Callable[[str, str], None]] = None) -> str:
    digest8 = hashlib.sha256(f"{kind}:{raw_val}".encode("utf-8")).hexdigest()[:10]
    key = f"pii_{kind}_{digest8}"
    if sink is not None:
        sink(key, raw_val)
    return "{{" + f"vault:{key}" + "}}"


@dataclass(frozen=True)
class PIIGateResult:
    scrubbed_text: str
    redacted_count: int
    categories: List[str]
    vault_handles: List[str]


def scrub_pre_memory(
    text: str,
    *,
    vault_sink: Optional[Callable[[str, str], None]] = None,
) -> PIIGateResult:
    """Replace sensitive PII, financial figures, and raw secrets with {{vault:pii_*}} handles prior to persistence."""
    out = str(text or "")
    cats: List[str] = []
    handles: List[str] = []

    def _record(kind: str, val: str) -> str:
        h = _vault_handle(kind, val, vault_sink)
        if kind not in cats:
            cats.append(kind)
        handles.append(h)
        return h

    out = KR_RRN_RE.sub(lambda m: _record("kr_rrn", m.group(0)), out)
    out = SECRET_KEY_RE.sub(lambda m: _record("secret_token", m.group(0)), out)
    out = BANK_CTX_RE.sub(lambda m: m.group(1) + _record("bank_account", m.group(2)), out)
    out = GENERIC_ACCT_RE.sub(lambda m: m.group(1) + _record("bank_account", m.group(2)), out)

    def _card_repl(m: re.Match[str]) -> str:
        raw_card = m.group(0)
        digits = re.sub(r"[ -]", "", raw_card)
        if _luhn_ok(digits):
            return _record("payment_card", digits)
        return raw_card

    out = CARD_CANDIDATE_RE.sub(_card_repl, out)
    out = FINANCIAL_KR_RE.sub(lambda m: m.group(1) + _record("financial_amount", m.group(2).strip()), out)
    out = FINANCIAL_EN_RE.sub(lambda m: m.group(1) + _record("financial_amount", m.group(2).strip()), out)

    return PIIGateResult(
        scrubbed_text=out,
        redacted_count=len(handles),
        categories=cats,
        vault_handles=handles,
    )
