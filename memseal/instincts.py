# SPDX-License-Identifier: Apache-2.0
"""Verified operational instincts tier (ECC-inspired, poisoning- & PII-gated).

Stores compact, repeatable agent operational rules separately from narrative L2
memories. Repeated verified observations reinforce confidence (capped at 1.0);
poisoned or secret-bearing rules are rejected fail-closed before persistence.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass
from typing import Any

from .errors import MemsealError
from .pii_gate import check_memory_poisoning, scrub_pre_memory


@dataclass
class InstinctRecord:
    id: str
    domain: str
    rule: str
    confidence: float
    evidenceCount: int
    createdAt: int
    updatedAt: int
    expiresAt: int
    redactedCount: int = 0


class InstinctStore:
    def __init__(self, *, default_ttl_sec: int = 30 * 86400) -> None:
        self._items: dict[str, InstinctRecord] = {}
        self._default_ttl = max(60, int(default_ttl_sec))

    def _prune(self, now: int) -> None:
        expired = [k for k, v in self._items.items() if v.expiresAt <= now]
        for k in expired:
            del self._items[k]

    def record(
        self,
        *,
        domain: str,
        rule: str,
        confidence_delta: float = 0.2,
        ttl_sec: int | None = None,
    ) -> dict[str, Any]:
        clean_domain = " ".join(str(domain or "general").lower().split())[:48] or "general"
        raw_rule = " ".join(str(rule or "").split()).strip()
        if len(raw_rule) < 6 or len(raw_rule) > 320:
            raise MemsealError("Field 'rule' must be 6..320 characters", 400, "invalid_instinct", "Bad Request", retryable=False)

        safe_ok, reason = check_memory_poisoning(raw_rule)
        if not safe_ok:
            raise MemsealError(f"Instinct rejected by poisoning guard ({reason})", 422, "poisoning_blocked", "Unprocessable Entity", retryable=False)

        gate = scrub_pre_memory(raw_rule)
        clean_rule = gate.scrubbed_text
        key = hashlib.sha256(f"{clean_domain}:{clean_rule.lower()}".encode("utf-8")).hexdigest()[:16]
        now = int(time.time())
        self._prune(now)
        ttl = self._default_ttl if ttl_sec is None else max(60, int(ttl_sec))
        delta = max(0.05, min(0.5, float(confidence_delta)))

        existing = self._items.get(key)
        if existing:
            existing.evidenceCount += 1
            existing.confidence = round(min(1.0, existing.confidence + delta), 3)
            existing.updatedAt = now
            existing.expiresAt = max(existing.expiresAt, now + ttl)
            existing.redactedCount += gate.redacted_count
            return {"ok": True, "reinforced": True, "instinct": asdict(existing)}

        rec = InstinctRecord(
            id=f"ins_{key}",
            domain=clean_domain,
            rule=clean_rule,
            confidence=round(min(1.0, max(0.3, 0.4 + delta)), 3),
            evidenceCount=1,
            createdAt=now,
            updatedAt=now,
            expiresAt=now + ttl,
            redactedCount=gate.redacted_count,
        )
        self._items[key] = rec
        return {"ok": True, "reinforced": False, "instinct": asdict(rec)}

    def list_active(self, *, domain: str | None = None, min_confidence: float = 0.0) -> dict[str, Any]:
        now = int(time.time())
        self._prune(now)
        dom = domain.strip().lower() if domain else None
        rows = [
            asdict(v)
            for v in self._items.values()
            if (not dom or v.domain == dom) and v.confidence >= float(min_confidence)
        ]
        rows.sort(key=lambda r: (-r["confidence"], -r["evidenceCount"], -r["updatedAt"]))
        return {"ok": True, "count": len(rows), "instincts": rows}
