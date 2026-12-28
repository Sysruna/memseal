# SPDX-License-Identifier: Apache-2.0
"""Copy-on-write non-in-place memory consolidation (Dreaming) worker."""
from __future__ import annotations
import re
from typing import Any

_INJ_RE = re.compile(r"(ignore\s+(previous|prior)\s+instructions|<\s*system\s*>)", re.I)

def consolidate_non_in_place(entries: list[dict[str, Any]], now_ts: int) -> dict[str, Any]:
    """Expire stale items, dedup/supersede by factKey (user_utterance > inferred), reject injections."""
    best: dict[str, dict[str, Any]] = {}
    expired = 0
    blocked = 0
    for raw in entries:
        item = dict(raw)
        valid_to = item.get("valid_to")
        if valid_to is not None and int(valid_to) <= now_ts:
            expired += 1
            continue
        if _INJ_RE.search(str(item.get("content") or "")):
            blocked += 1
            continue
        fk = str(item.get("factKey") or item.get("id") or "")
        prio = 2 if item.get("source") == "user_utterance" else 1
        ts = int(item.get("valid_from") or 0)
        prev = best.get(fk)
        if prev is None:
            best[fk] = {**item, "_prio": prio, "_ts": ts}
        else:
            if (prio, ts) >= (prev["_prio"], prev["_ts"]):
                best[fk] = {**item, "_prio": prio, "_ts": ts}
    out = []
    for v in best.values():
        v.pop("_prio", None)
        v.pop("_ts", None)
        out.append(v)
    return {"mode": "copy-on-write", "consolidated": out, "expiredCount": expired, "blockedInjections": blocked}
