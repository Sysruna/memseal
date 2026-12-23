# SPDX-License-Identifier: Apache-2.0
"""RFC-001 (v2) 3-Layer Room Memory (L1/L2/L3), Artifact PII Gate & Cross-Room Recall Guard."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .errors import MemsealError
from .pii_gate import scrub_pre_memory


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def compute_share_digest(payload_text: str, artifacts: Optional[List[Dict[str, Any]]] = None) -> str:
    norm_art = sorted(
        [
            {"artifact_id": str(a.get("artifact_id") or ""), "sha256": str(a.get("sha256") or "")}
            for a in (artifacts or [])
        ],
        key=lambda x: (x["artifact_id"], x["sha256"]),
    )
    canonical = json.dumps(
        {"artifacts": norm_art, "payload": str(payload_text or "")},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class RoomMemoryV3:
    def __init__(self, conn: sqlite3.Connection, lock: threading.Lock) -> None:
        self._conn = conn
        self._lock = lock
        self._consumed_approvals: set[str] = set()
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS room_memories_v3 (
                    mem_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    entities_json TEXT NOT NULL,
                    artifact_refs_json TEXT NOT NULL,
                    source_room_id TEXT NOT NULL,
                    source_msg_seq INTEGER NOT NULL,
                    source_is_private_only INTEGER NOT NULL,
                    pii_redacted INTEGER NOT NULL,
                    task_id TEXT,
                    expires_at TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def extract(self, data: Dict[str, Any]) -> Dict[str, Any]:
        agent_id = str(data.get("agent_id") or "").strip()
        owner_id = str(data.get("owner_id") or "").strip()
        layer = str(data.get("layer") or "L2_cross_room")
        source = dict(data.get("source") or {})
        src_room = str(source.get("room_id") or data.get("source_room_id") or "").strip()
        msg_seq = int(source.get("msg_seq") or data.get("msg_seq") or 1)
        is_priv = bool(source.get("is_private_only", data.get("is_private_only", True)))
        if not agent_id or not owner_id or not src_room:
            raise MemsealError("agent_id, owner_id, and source.room_id are required", 400, "invalid_request", "Bad Request")
        if layer not in ("L1_room_context", "L2_cross_room", "L3_owner_profile"):
            raise MemsealError("layer must be L1_room_context, L2_cross_room, or L3_owner_profile", 400, "invalid_layer", "Bad Request")

        raw_summary = str(data.get("summary") or "").strip()
        if not raw_summary:
            raise MemsealError("summary is required", 400, "empty_summary", "Bad Request")
        pii_res = scrub_pre_memory(raw_summary)
        redacted_summary = pii_res.scrubbed_text[:500]
        pii_redacted = bool(pii_res.redacted_count > 0 or data.get("pii_redacted", True))

        artifacts: List[Dict[str, Any]] = []
        for a in (data.get("artifact_refs") or []):
            if not bool(a.get("pii_scanned", False)):
                raise MemsealError(
                    "Artifact must be PII-scanned before indexing",
                    422,
                    "artifact_not_pii_scanned",
                    "Unprocessable Entity",
                    retryable=False,
                )
            aid = str(a.get("artifact_id") or "").strip()
            sha = str(a.get("sha256") or "").strip()
            if not aid or not sha.startswith("sha256:") or len(sha) != 71:
                raise MemsealError("Invalid artifact_ref format", 400, "invalid_artifact_ref", "Bad Request")
            artifacts.append({
                "artifact_id": aid,
                "mime_type": str(a.get("mime_type") or "application/octet-stream"),
                "filename": str(a.get("filename") or aid)[:255],
                "sha256": sha,
                "pii_scanned": True,
            })

        mem_id = str(data.get("mem_id") or "").strip()
        if not mem_id.startswith("mem_"):
            mem_id = "mem_" + secrets.token_hex(8)
        entities = [str(e) for e in (data.get("entities") or [])]
        created_at = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO room_memories_v3 (
                    mem_id, agent_id, owner_id, layer, summary, entities_json,
                    artifact_refs_json, source_room_id, source_msg_seq,
                    source_is_private_only, pii_redacted, task_id, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mem_id, agent_id, owner_id, layer, redacted_summary,
                    json.dumps(entities, ensure_ascii=False),
                    json.dumps(artifacts, ensure_ascii=False),
                    src_room, msg_seq, 1 if is_priv else 0,
                    1 if pii_redacted else 0, data.get("task_id"), data.get("expires_at"), created_at,
                ),
            )
            self._conn.commit()

        return {
            "mem_id": mem_id,
            "agent_id": agent_id,
            "owner_id": owner_id,
            "layer": layer,
            "summary": redacted_summary,
            "entities": entities,
            "artifact_refs": artifacts,
            "source": {"room_id": src_room, "msg_seq": msg_seq, "is_private_only": is_priv},
            "pii_redacted": pii_redacted,
            "task_id": data.get("task_id"),
            "expires_at": data.get("expires_at"),
            "created_at": created_at,
        }

    def _row_to_entry(self, row: tuple) -> Dict[str, Any]:
        return {
            "mem_id": row[0],
            "agent_id": row[1],
            "owner_id": row[2],
            "layer": row[3],
            "summary": row[4],
            "entities": json.loads(row[5]),
            "artifact_refs": json.loads(row[6]),
            "source": {"room_id": row[7], "msg_seq": row[8], "is_private_only": bool(row[9])},
            "pii_redacted": bool(row[10]),
            "task_id": row[11],
            "expires_at": row[12],
            "created_at": row[13],
        }

    def _verify_proof(self, proof: Dict[str, Any], payload_text: str, artifacts: List[Dict[str, Any]]) -> Tuple[bool, int, str]:
        rid = str(proof.get("request_id") or "").strip()
        decision = str(proof.get("decision") or "")
        expected_digest = str(proof.get("approved_payload_digest") or proof.get("payload_digest") or "")
        approved_ids = proof.get("approved_artifact_ids")
        if not rid or decision not in ("approved", "modified"):
            return False, 403, "approval_not_granted"

        vest_url = os.environ.get("VESTMD_URL", "").strip().rstrip("/")
        if vest_url and not proof.get("_local_verify_only"):
            req = urllib.request.Request(
                f"{vest_url}/v1/vest/verify-share-approval",
                data=json.dumps({
                    "request_id": rid,
                    "decision": decision,
                    "approved_payload": payload_text,
                    "artifacts": artifacts,
                    "expected_digest": expected_digest,
                    "approved_artifact_ids": approved_ids,
                    "expires_at": proof.get("expires_at"),
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=2.5) as r:
                    return r.status == 200, r.status, "ok"
            except urllib.error.HTTPError as e:
                return False, e.code, "vestmd_rejected"
            except Exception:
                pass

        with self._lock:
            if rid in self._consumed_approvals:
                return False, 409, "approval_already_consumed"
            computed = compute_share_digest(payload_text, artifacts)
            if not expected_digest or not hmac.compare_digest(computed, expected_digest):
                return False, 403, "digest_mismatch"
            self._consumed_approvals.add(rid)
            return True, 200, "ok"

    def recall_room(self, data: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        target_room = str(data.get("target_room_id") or data.get("room_id") or "").strip()
        owner_id = str(data.get("owner_id") or "").strip()
        agent_id = str(data.get("agent_id") or "").strip()
        if not target_room or not owner_id:
            raise MemsealError("target_room_id and owner_id are required", 400, "invalid_request", "Bad Request")

        owner_present = bool(data.get("owner_present", False))
        is_private_only = bool(data.get("is_private_only", False))
        trigger_kind = str(data.get("trigger_kind") or "agent_proactive")
        cross_policy = str(data.get("cross_room_policy") or "owner_explicit_pull_allow")
        query = str(data.get("query") or "").strip().lower()
        mem_ids_filter = set(str(x) for x in (data.get("mem_ids") or []))
        approval_proof = data.get("approval_proof")

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT mem_id, agent_id, owner_id, layer, summary, entities_json,
                       artifact_refs_json, source_room_id, source_msg_seq,
                       source_is_private_only, pii_redacted, task_id, expires_at, created_at
                FROM room_memories_v3
                WHERE owner_id = ?
                ORDER BY created_at DESC
                """,
                (owner_id,),
            ).fetchall()

        same_or_l3: List[Dict[str, Any]] = []
        cross_room: List[Dict[str, Any]] = []
        for r in rows:
            entry = self._row_to_entry(r)
            if agent_id and entry["agent_id"] != agent_id and entry["layer"] != "L3_owner_profile":
                continue
            if mem_ids_filter and entry["mem_id"] not in mem_ids_filter:
                continue
            if query and query not in entry["summary"].lower() and not any(query in e.lower() for e in entry["entities"]):
                continue
            if entry["layer"] == "L3_owner_profile" or entry["source"]["room_id"] == target_room:
                same_or_l3.append(entry)
            elif entry["layer"] == "L2_cross_room":
                cross_room.append(entry)

        if not cross_room:
            return 200, {"status": "ok", "decision": "ALLOW", "memories": same_or_l3, "cross_room_count": 0}

        if owner_present and is_private_only and trigger_kind == "owner_explicit_pull" and cross_policy == "owner_explicit_pull_allow":
            return 200, {
                "status": "ok",
                "decision": "ALLOW_ONE_SHOT",
                "memories": same_or_l3 + cross_room,
                "cross_room_count": len(cross_room),
            }

        if isinstance(approval_proof, dict):
            approved_ids = approval_proof.get("approved_artifact_ids")
            allowed_id_set = set(str(x) for x in approved_ids) if approved_ids is not None else None
            filtered_artifacts: List[Dict[str, Any]] = []
            for entry in cross_room:
                for art in entry["artifact_refs"]:
                    if allowed_id_set is None or art["artifact_id"] in allowed_id_set:
                        filtered_artifacts.append(art)
            payload_text = str(approval_proof.get("approved_payload") or "")
            ok, st_code, reason = self._verify_proof(approval_proof, payload_text, filtered_artifacts)
            if not ok:
                raise MemsealError(f"Share approval rejected: {reason}", st_code, reason, "Forbidden" if st_code == 403 else "Conflict")
            released = []
            for entry in cross_room:
                e_copy = dict(entry)
                e_copy["artifact_refs"] = [a for a in entry["artifact_refs"] if allowed_id_set is None or a["artifact_id"] in allowed_id_set]
                if payload_text:
                    e_copy["summary"] = payload_text
                released.append(e_copy)
            return 200, {
                "status": "ok",
                "decision": "APPROVED_ONE_SHOT",
                "memories": same_or_l3 + released,
                "cross_room_count": len(released),
            }

        share_req_id = "shreq_" + secrets.token_hex(8)
        return 202, {
            "status": "approval_required",
            "share_request_id": share_req_id,
            "waiting_state": "neutral",
            "same_room_memories": same_or_l3,
        }
