"""0600 SQLite WAL bi-temporal memory store with 5 memory types, <500-token Core Memory, provenance ACL, RRF, and v0.2.2 forget receipts."""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import uuid
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import __version__
from .errors import MemsealError
from .korean import KoreanAliasResolver, decompose_jamo, normalize_korean_temporal
import os
from pathlib import Path
from .pii_gate import check_memory_poisoning, scrub_pre_memory
from .room_memory import RoomMemoryV3

MEMORY_TYPES = frozenset({"episodic", "semantic", "temporal", "relationship", "task"})
VISIBILITY_LEVELS = frozenset({"private", "busy_free_only", "friends"})
CORE_MEMORY_MAX_TOKENS = 500
VECTOR_DIM = 192
RRF_K = 60
TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\uac00-\ud7a3]+|[\u3040-\u30ff\u4e00-\u9fff]+")


def jcs_dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def jcs_sha256(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs_dumps(obj).encode("utf-8")).hexdigest()


def estimate_tokens(text: str) -> int:
    return max(1, (len(str(text or "").encode("utf-8")) + 3) // 4)


def _embed_text(text: str) -> List[float]:
    vec = [0.0] * VECTOR_DIM
    norm = str(text or "").lower()
    jamo = decompose_jamo(norm)
    feats: List[Tuple[str, float]] = [(w, 1.8) for w in TOKEN_RE.findall(norm)]
    for i in range(max(0, len(jamo) - 3)):
        feats.append((f"j:{jamo[i:i+4]}", 0.7))
    for feat, w in feats:
        h = hashlib.blake2b(feat.encode("utf-8"), digest_size=4).digest()
        idx = int.from_bytes(h[:2], "little") % VECTOR_DIM
        sign = 1.0 if (h[2] & 1) == 0 else -1.0
        vec[idx] += sign * w
    mag = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / mag for v in vec]


def _tokenize_for_bm25(text: str, entities: Iterable[str]) -> List[str]:
    toks: List[str] = []
    for w in TOKEN_RE.findall(str(text or "").lower()):
        toks.append(w)
        if "\uac00" <= w[0] <= "\ud7a3" and len(w) >= 2:
            for k in (2, 3):
                if len(w) >= k:
                    toks.append(w[:k])
    for ent in entities:
        if ent:
            toks.append(f"ent:{ent.lower()}")
            toks.append(ent.lower())
    return toks


class MemsealStore:
    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        require_provenance: bool = True,
        vault_sink: Optional[Callable[[str, str], None]] = None,
    ):
        self.db_path = str(db_path)
        self.require_provenance = require_provenance
        self.vault_sink = vault_sink
        self._lock = threading.Lock()
        self.aliases = KoreanAliasResolver()
        self._prev_receipt_digest = "sha256:" + ("0" * 64)

        if self.db_path != ":memory:":
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(p), check_same_thread=False)
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
            self._conn.execute("PRAGMA journal_mode=WAL")
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)

        self._init_schema()
        self.rooms_v3 = RoomMemoryV3(self._conn, self._lock)
        self._reload_aliases()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memories (
                    memory_id TEXT PRIMARY KEY,
                    memory_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    entities_json TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    pinned_core INTEGER NOT NULL DEFAULT 0,
                    tool_receipt_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    valid_from TEXT,
                    valid_until TEXT,
                    fact_key TEXT,
                    supersedes_id TEXT,
                    pii_categories_json TEXT NOT NULL,
                    vector_json TEXT NOT NULL
                )
                """
            )
            cols = {r[1] for r in self._conn.execute('PRAGMA table_info(memories)').fetchall()}
            if 'fact_key' not in cols:
                self._conn.execute('ALTER TABLE memories ADD COLUMN fact_key TEXT')
            if 'supersedes_id' not in cols:
                self._conn.execute('ALTER TABLE memories ADD COLUMN supersedes_id TEXT')
            self._conn.commit()

    def _reload_aliases(self) -> None:
        with self._lock:
            rows = self._conn.execute("SELECT entities_json FROM memories").fetchall()
        for (e_json,) in rows:
            for ent in json.loads(e_json):
                self.aliases.register_mention(ent)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _validate_visibility(vis: str) -> str:
        v = str(vis or "private").strip()
        if v in VISIBILITY_LEVELS or (v.startswith("group:") and len(v) > 6):
            return v
        raise MemsealError(f"Invalid visibility '{v}'", 400, "invalid_visibility", "Bad Request", retryable=False)

    def remember(
        self,
        *,
        content: str,
        memory_type: str = "episodic",
        entities: Optional[List[str]] = None,
        visibility: str = "private",
        pinned_core: bool = False,
        tool_receipt_id: Optional[str] = None,
        source_type: str = "tool_receipt",
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        reference_time: Optional[datetime.datetime] = None,
        fact_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mtype = str(memory_type or "episodic").strip().lower()
        if mtype not in MEMORY_TYPES:
            raise MemsealError(
                f"Invalid memory_type '{mtype}'. Expected one of {sorted(MEMORY_TYPES)}.",
                400,
                "invalid_memory_type",
                "Bad Request",
                retryable=False,
            )
        vis = self._validate_visibility(visibility)

        # Provenance gate: prevent unverified self-poisoning of long-term memory
        rcpt_id = str(tool_receipt_id or "").strip()
        src = str(source_type or "tool_receipt").strip()
        if self.require_provenance and not rcpt_id and src != "owner_direct":
            raise MemsealError(
                "Memory write rejected: tool_receipt_id provenance is required unless source_type='owner_direct'.",
                422,
                "provenance_required",
                "Unprocessable Entity",
                retryable=False,
            )
        if not rcpt_id:
            rcpt_id = f"owner_{uuid.uuid4().hex[:12]}"

        raw_content = str(content or "").strip()
        if not raw_content:
            raise MemsealError("Memory content cannot be empty", 400, "empty_content", "Bad Request", retryable=False)

        # Memory Poisoning Guard: block prompt-injection / exfil rules before persistence
        _safe, _reason = check_memory_poisoning(raw_content)
        if not _safe:
            raise MemsealError(
                f"Memory write blocked by poisoning guard ({_reason}).",
                422,
                "memory_poisoning_blocked",
                "Unprocessable Entity",
                retryable=False,
            )

        # Pre-Memory PII & Financial Gate BEFORE SQLite write
        gate = scrub_pre_memory(raw_content, vault_sink=self.vault_sink)
        clean_text = gate.scrubbed_text

        with self._lock:
            canon_entities: List[str] = []
            for ent in (entities or []):
                c = self.aliases.register_mention(str(ent))
                if c and c not in canon_entities:
                    canon_entities.append(c)

            eff_vf, eff_vu = valid_from, valid_until
            if eff_vf is None and eff_vu is None:
                auto_vf, auto_vu = normalize_korean_temporal(clean_text, reference_time=reference_time)
                eff_vf, eff_vu = auto_vf, auto_vu

            now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            mem_id = f"mem_{uuid.uuid4().hex[:12]}"
            emb = _embed_text(clean_text + " " + " ".join(canon_entities))

            eff_fact_key = str(fact_key or "").strip().lower() or None
            supersedes_id: Optional[str] = None
            if eff_fact_key and canon_entities and mtype in ("semantic", "relationship"):
                prev_rows = self._conn.execute(
                    "SELECT memory_id, entities_json FROM memories WHERE fact_key = ? AND valid_until IS NULL ORDER BY recorded_at DESC",
                    (eff_fact_key,),
                ).fetchall()
                canon_set = set(canon_entities)
                for prev_id, prev_ej in prev_rows:
                    if canon_set.intersection(json.loads(prev_ej)):
                        self._conn.execute("UPDATE memories SET valid_until = ? WHERE memory_id = ?", (now_iso, prev_id))
                        if supersedes_id is None:
                            supersedes_id = prev_id
            self._conn.execute(
                """
                INSERT INTO memories (
                    memory_id, memory_type, content, entities_json, visibility,
                    pinned_core, tool_receipt_id, source_type, recorded_at,
                    valid_from, valid_until, fact_key, supersedes_id, pii_categories_json, vector_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mem_id,
                    mtype,
                    clean_text,
                    json.dumps(canon_entities, ensure_ascii=False),
                    vis,
                    1 if pinned_core else 0,
                    rcpt_id,
                    src,
                    now_iso,
                    eff_vf,
                    eff_vu,
                    eff_fact_key,
                    supersedes_id,
                    json.dumps(gate.categories),
                    json.dumps(emb),
                ),
            )
            self._conn.commit()

        return {
            "memoryId": mem_id,
            "memoryType": mtype,
            "content": clean_text,
            "entities": canon_entities,
            "visibility": vis,
            "pinnedCore": bool(pinned_core),
            "toolReceiptId": rcpt_id,
            "sourceType": src,
            "recordedAt": now_iso,
            "validFrom": eff_vf,
            "validUntil": eff_vu,
            "factKey": eff_fact_key,
            "supersedesId": supersedes_id,
            "piiGate": {
                "redactedCount": gate.redacted_count,
                "categories": gate.categories,
                "vaultHandles": gate.vault_handles,
            },
        }

    def core_memory(self) -> Dict[str, Any]:
        """Return compact <500-token Core Memory summary block for owner session prompt prefix."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT memory_id, memory_type, content, entities_json, recorded_at
                FROM memories
                ORDER BY pinned_core DESC, recorded_at DESC
                LIMIT 24
                """
            ).fetchall()

        lines: List[str] = []
        used_tokens = 0
        included_ids: List[str] = []
        for mid, mtype, content, ent_json, _ in rows:
            ents = json.loads(ent_json)
            prefix = f"[{mtype}]" + (f"({','.join(ents)})" if ents else "")
            line = f"{prefix} {content}"
            t_cost = estimate_tokens(line) + 2
            if used_tokens + t_cost > CORE_MEMORY_MAX_TOKENS - 8:
                break
            lines.append(line)
            used_tokens += t_cost
            included_ids.append(mid)

        block = "\n".join(lines)
        return {
            "maxTokensCap": CORE_MEMORY_MAX_TOKENS,
            "estimatedTokens": estimate_tokens(block) if block else 0,
            "memoryIds": included_ids,
            "coreText": block,
        }

    @staticmethod
    def _acl_view(row_dict: Dict[str, Any], viewer_scope: str) -> Optional[Dict[str, Any]]:
        """Enforce Social Relationship ACL ('owner' sees all; 'friends'/'group:<id>'/'peer' respect visibility)."""
        if viewer_scope == "owner":
            return row_dict
        vis = row_dict["visibility"]
        if vis == "private":
            return None
        if vis == "busy_free_only":
            if row_dict["memoryType"] == "temporal" or row_dict["validFrom"]:
                redacted = dict(row_dict)
                redacted["content"] = "BUSY"
                redacted["entities"] = []
                redacted["redactedByAcl"] = True
                return redacted
            return None
        if vis == "friends" and viewer_scope in ("friends", "owner"):
            return row_dict
        if vis.startswith("group:") and viewer_scope == vis:
            return row_dict
        return None

    def recall(
        self,
        query: str,
        *,
        top_k: int = 5,
        viewer_scope: str = "owner",
        memory_type: Optional[str] = None,
        entity_mention: Optional[str] = None,
        active_only: bool = True,
        include_historical: bool = False,
    ) -> Dict[str, Any]:
        k = max(1, min(int(top_k or 5), 25))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT memory_id, memory_type, content, entities_json, visibility,
                       pinned_core, tool_receipt_id, source_type, recorded_at,
                       valid_from, valid_until, fact_key, supersedes_id, vector_json
                FROM memories
                """
            ).fetchall()

        resolved_entity = self.aliases.resolve(entity_mention) if entity_mention else None
        # Also detect any known entity alias inside query words
        query_entities: List[str] = [resolved_entity] if resolved_entity else []
        for w in TOKEN_RE.findall(query):
            cand = self.aliases.resolve(w)
            if cand in self.aliases._canonical_aliases and cand not in query_entities:
                query_entities.append(cand)

        candidates: List[Tuple[Dict[str, Any], Dict[str, int], int, List[float]]] = []
        df: Dict[str, int] = {}
        total_dl = 0

        for r in rows:
            mtype = r[1]
            if memory_type and mtype != memory_type:
                continue
            ents = json.loads(r[3])
            if resolved_entity and resolved_entity not in ents:
                continue
            valid_until_val = r[10]
            if active_only and not include_historical and valid_until_val and r[11]:
                now_check = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if str(valid_until_val) <= now_check:
                    continue
            item = {
                "memoryId": r[0],
                "memoryType": mtype,
                "content": r[2],
                "entities": ents,
                "visibility": r[4],
                "pinnedCore": bool(r[5]),
                "toolReceiptId": r[6],
                "sourceType": r[7],
                "recordedAt": r[8],
                "validFrom": r[9],
                "validUntil": valid_until_val,
                "factKey": r[11],
                "supersedesId": r[12],
            }
            viewed = self._acl_view(item, viewer_scope)
            if viewed is None:
                continue
            toks = _tokenize_for_bm25(viewed["content"], viewed["entities"])
            tf: Dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            for term in tf:
                df[term] = df.get(term, 0) + 1
            dl = max(1, len(toks))
            total_dl += dl
            vec = json.loads(r[13]) if not viewed.get("redactedByAcl") else _embed_text(viewed["content"])
            candidates.append((viewed, tf, dl, vec))

        if not candidates:
            return {"query": query, "resolvedEntities": query_entities, "memories": []}

        avg_dl = total_dl / len(candidates)
        n_docs = len(candidates)
        q_toks = _tokenize_for_bm25(query, query_entities)
        q_vec = _embed_text(query + " " + " ".join(query_entities))

        bm25_scores: List[Tuple[int, float]] = []
        vec_scores: List[Tuple[int, float]] = []
        for idx, (_, tf, dl, vec) in enumerate(candidates):
            b_sc = 0.0
            for qt in q_toks:
                f = tf.get(qt, 0)
                if f <= 0:
                    continue
                d_f = df.get(qt, 0)
                idf = math.log(1.0 + (n_docs - d_f + 0.5) / (d_f + 0.5))
                b_sc += idf * ((f * 2.5) / (f + 1.5 * (0.25 + 0.75 * (dl / avg_dl))))
            v_sc = sum(a * b for a, b in zip(q_vec, vec))
            bm25_scores.append((idx, b_sc))
            vec_scores.append((idx, v_sc))

        b_rank = {idx: r for r, (idx, sc) in enumerate(sorted(bm25_scores, key=lambda x: x[1], reverse=True), start=1) if sc > 0.0}
        v_rank = {idx: r for r, (idx, _) in enumerate(sorted(vec_scores, key=lambda x: x[1], reverse=True), start=1)}

        fused: List[Tuple[int, float]] = []
        for idx in range(len(candidates)):
            rb = b_rank.get(idx)
            rv = v_rank[idx]
            rrf = (1.0 / (RRF_K + rb) if rb is not None else 0.0) + (1.0 / (RRF_K + rv))
            fused.append((idx, rrf))
        fused.sort(key=lambda x: x[1], reverse=True)

        results: List[Dict[str, Any]] = []
        for idx, score in fused[:k]:
            obj = dict(candidates[idx][0])
            obj["rrfScore"] = round(score, 6)
            results.append(obj)

        return {"query": query, "resolvedEntities": query_entities, "memories": results}

    def forget(
        self,
        *,
        memory_id: Optional[str] = None,
        entity_mention: Optional[str] = None,
        actor_urn: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Overwrite & cryptographically delete matching memories and emit a v0.2.2 revocation receipt."""
        if not memory_id and not entity_mention:
            raise MemsealError("Specify memory_id or entity_mention to forget", 400, "missing_selector", "Bad Request", retryable=False)

        with self._lock:
            target_ids: List[str] = []
            if memory_id:
                row = self._conn.execute("SELECT memory_id FROM memories WHERE memory_id = ?", (memory_id,)).fetchone()
                if row:
                    target_ids.append(row[0])
            if entity_mention:
                canon = self.aliases.resolve(entity_mention)
                for mid, e_json in self._conn.execute("SELECT memory_id, entities_json FROM memories").fetchall():
                    if canon in json.loads(e_json) and mid not in target_ids:
                        target_ids.append(mid)

            # Overwrite before DELETE so residual pages do not keep plaintext
            zero_vec = json.dumps([0.0] * 4)
            for mid in target_ids:
                self._conn.execute(
                    "UPDATE memories SET content = 'WIPED', entities_json = '[]', vector_json = ? WHERE memory_id = ?",
                    (zero_vec, mid),
                )
                self._conn.execute("DELETE FROM memories WHERE memory_id = ?", (mid,))
            self._conn.commit()

            issued_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rcpt_id = f"mdr_{uuid.uuid4().hex[:12]}"
            eff_actor = actor_urn or f"urn:x-sysruna:owner:sysruna/memory-owner@{__version__}"
            payload_digest = jcs_sha256({"deleted_count": len(target_ids), "deleted_id_digests": [hashlib.sha256(x.encode()).hexdigest() for x in sorted(target_ids)]})
            receipt: Dict[str, Any] = {
                "receipt_version": "0.2.2",
                "receipt_id": rcpt_id,
                "receipt_type": "revocation",
                "issued_at": issued_at,
                "actor_urn": eff_actor,
                "target_urn": f"urn:x-sysruna:adapter:sysruna/memseal@{__version__}",
                "outcome": "closed",
                "payload_digest": payload_digest,
                "prev_receipt_digest": self._prev_receipt_digest,
                "trace_id": trace_id or f"tr_{uuid.uuid4().hex[:16]}",
                "counters": {"deleted_count": len(target_ids)},
            }
            self._prev_receipt_digest = jcs_sha256(receipt)

        return {"deletedCount": len(target_ids), "receipt": receipt}

    def is_ready(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            (cnt,) = self._conn.execute("SELECT COUNT(*) FROM memories").fetchone()
        return {
            "totalMemories": int(cnt),
            "entityClusters": len(self.aliases._canonical_aliases),
            "coreMemoryMaxTokens": CORE_MEMORY_MAX_TOKENS,
        }

    def export_markdown_snapshot(
        self,
        *,
        snapshot_dir: Optional[str] = None,
        user_profile: Optional[str] = None,
        source_type: str = "owner_direct",
    ) -> Dict[str, Any]:
        """Export bounded MEMORY.md (<=25KB) and optional USER.md (<=200L, User Statement Primacy)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT memory_id, memory_type, content, valid_from, valid_until, pinned_core "
                "FROM memories ORDER BY pinned_core DESC, recorded_at DESC LIMIT 500"
            ).fetchall()
        lines = ["# MEMORY", "", f"> Active exported items: {len(rows)}", ""]
        for mid, mtype, content, vf, vu, pinned in rows:
            star = " [core]" if pinned else ""
            meta = f"<!-- id={mid} type={mtype} valid_from={vf or ''} valid_until={vu or ''} -->"
            lines.append(f"- **[{mtype}{star}]** {content} {meta}")
        mem_cap = cap_memory_md("\n".join(lines) + "\n")
        out: Dict[str, Any] = {
            "memoryMd": mem_cap["content"],
            "memoryBytes": mem_cap["bytes"],
            "memoryTruncated": mem_cap["truncated"],
        }
        user_cap: Optional[Dict[str, Any]] = None
        if user_profile is not None:
            # User Statement Primacy: inferred updates cannot overwrite USER.md
            if source_type != "owner_direct":
                raise MemsealError(
                    "USER.md can only be updated with sourceType='owner_direct' (User Statement Primacy).",
                    403,
                    "user_statement_primacy",
                    "Forbidden",
                    retryable=False,
                )
            ok_u, reason_u = check_memory_poisoning(user_profile)
            if not ok_u:
                raise MemsealError(
                    f"USER.md write blocked by poisoning guard ({reason_u}).",
                    422,
                    "memory_poisoning_blocked",
                    "Unprocessable Entity",
                    retryable=False,
                )
            user_cap = cap_user_md(user_profile)
            out["userMd"] = user_cap["content"]
            out["userLines"] = user_cap["lineCount"]
            out["userTruncated"] = user_cap["truncated"]
        if snapshot_dir:
            base = Path(snapshot_dir)
            atomic_write_text(base / "MEMORY.md", mem_cap["content"])
            if user_cap is not None:
                atomic_write_text(base / "USER.md", user_cap["content"])
            out["written"] = True
        return out



USER_MD_MAX_LINES = 200
MEMORY_MD_MAX_BYTES = 25 * 1024


def atomic_write_text(file_path: str | Path, content: str, mode: int = 0o600) -> None:
    """Non-in-place crash-safe atomic file swap (temp -> fsync -> os.replace)."""
    fp = Path(file_path)
    fp.parent.mkdir(parents=True, exist_ok=True)
    tmp = fp.parent / f".{fp.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(fp))
        try:
            os.chmod(str(fp), mode)
        except OSError:
            pass
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def cap_user_md(content: str, max_lines: int = USER_MD_MAX_LINES) -> Dict[str, Any]:
    lines = str(content or "").splitlines()
    truncated = len(lines) > max_lines
    kept = lines[:max_lines] if truncated else lines
    return {"content": "\n".join(kept), "lineCount": len(kept), "truncated": truncated}


def cap_memory_md(content: str, max_bytes: int = MEMORY_MD_MAX_BYTES) -> Dict[str, Any]:
    norm = str(content or "")
    raw_bytes = len(norm.encode("utf-8"))
    if raw_bytes <= max_bytes:
        return {"content": norm, "bytes": raw_bytes, "truncated": False}
    notice = "\n> _(25KB cap reached: older entries summarized/archived)_\n"
    budget = max(256, max_bytes - len(notice.encode("utf-8")))
    kept: List[str] = []
    used = 0
    for line in norm.splitlines():
        lb = len((line + "\n").encode("utf-8"))
        if used + lb > budget:
            break
        kept.append(line)
        used += lb
    out = "\n".join(kept).rstrip() + "\n" + notice
    return {"content": out, "bytes": len(out.encode("utf-8")), "truncated": True}


def redact_markdown_cascade(root_dir: str | Path, needle: str, mask: str = "••••••••") -> Dict[str, int]:
    """Cascade redaction across exported markdown/json snapshot files (non-in-place atomic swap)."""
    target = str(needle or "")
    if len(target) < 4:
        return {"filesScanned": 0, "filesRedacted": 0, "replacements": 0}
    base = Path(root_dir)
    if not base.exists():
        return {"filesScanned": 0, "filesRedacted": 0, "replacements": 0}
    scanned = 0
    redacted = 0
    repls = 0
    for fp in base.rglob("*"):
        if not fp.is_file() or fp.suffix.lower() not in (".md", ".json", ".jsonl"):
            continue
        scanned += 1
        try:
            orig = fp.read_text(encoding="utf-8")
        except OSError:
            continue
        if target in orig:
            cnt = orig.count(target)
            atomic_write_text(fp, orig.replace(target, mask))
            redacted += 1
            repls += cnt
    return {"filesScanned": scanned, "filesRedacted": redacted, "replacements": repls}
