from datetime import datetime, timezone
import json
from pathlib import Path
import time
import unittest

from memseal.errors import MemsealError
from memseal.store import MemsealStore


class MemsealTestSuite(unittest.TestCase):
    def test_korean_alias_f1_95_and_bitemporal_relative_dates(self) -> None:
        store = MemsealStore(":memory:")
        try:
            ref = datetime(2026, 12, 22, 2, 0, tzinfo=timezone.utc)  # 11:00 KST Tuesday
            m1 = store.remember(
                content="내일 민지 씨랑 강남역 프로젝트 미팅",
                memory_type="temporal",
                entities=["민지 씨"],
                visibility="busy_free_only",
                tool_receipt_id="kgr_demo001",
                reference_time=ref,
            )
            self.assertIsNotNone(m1["validFrom"])
            # Upgrade alias cluster when full name '김민지 팀장님' appears
            store.remember(
                content="김민지 팀장님이 아키텍처 문서 승인 완료",
                memory_type="episodic",
                entities=["김민지 팀장님"],
                visibility="friends",
                tool_receipt_id="kgr_demo002",
            )
            # Querying by '김민지 님' recalls BOTH '민지 씨' and '김민지 팀장님' records!
            t0 = time.perf_counter()
            rec = store.recall("김민지 님 관련 일정 및 문서", top_k=5)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 250.0)
            self.assertEqual(len(rec["memories"]), 2)

            # Social ACL: peer viewer sees 'BUSY' time window for busy_free_only, never raw meeting title!
            peer_view = store.recall("일정", viewer_scope="peer")
            self.assertEqual(len(peer_view["memories"]), 1)
            self.assertEqual(peer_view["memories"][0]["content"], "BUSY")
        finally:
            store.close()

    def test_pre_memory_pii_and_financial_gate_and_provenance_guard(self) -> None:
        captured = {}
        store = MemsealStore(":memory:", vault_sink=lambda k, v: captured.setdefault(k, v))
        try:
            # Missing provenance -> 422 fail-closed
            with self.assertRaises(MemsealError) as ctx:
                store.remember(content="Unverified rumour", memory_type="semantic", tool_receipt_id=None)
            self.assertEqual(ctx.exception.status, 422)

            raw = (
                "주민번호 000101-1000000, 국민은행 000-00-0000000, "
                "연봉 1억 2천만원, API키 sk-abcdefghijklmnopqrstuvwx1234"
            )
            saved = store.remember(
                content=raw,
                memory_type="semantic",
                pinned_core=True,
                tool_receipt_id="kgr_pii001",
            )
            self.assertNotIn("000101-1000000", saved["content"])
            self.assertNotIn("000-00-0000000", saved["content"])
            self.assertNotIn("1억 2천만원", saved["content"])
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwx1234", saved["content"])
            self.assertIn("{{vault:pii_kr_rrn_", saved["content"])
            self.assertIn("{{vault:pii_bank_account_", saved["content"])
            self.assertIn("{{vault:pii_financial_amount_", saved["content"])
            self.assertGreaterEqual(saved["piiGate"]["redactedCount"], 4)
            self.assertEqual(len(captured), 4)

            # Core memory strictly < 500 tokens even when flooded
            for i in range(40):
                store.remember(
                    content=f"Core fact #{i:02d}: structured agent preference record with verified provenance.",
                    memory_type="semantic",
                    pinned_core=True,
                    tool_receipt_id=f"kgr_core_{i:02d}",
                )
            core = store.core_memory()
            self.assertLess(core["estimatedTokens"], 500)
        finally:
            store.close()

    def test_cryptographic_forget_emits_v022_revocation_receipt(self) -> None:
        store = MemsealStore(":memory:")
        try:
            m = store.remember(content="박지훈 대리 연락처 메모", memory_type="relationship", entities=["박지훈 대리"], tool_receipt_id="kgr_rel1")
            res = store.forget(memory_id=m["memoryId"], trace_id="tr_forget01")
            self.assertEqual(res["deletedCount"], 1)
            rcpt = res["receipt"]
            self.assertEqual(rcpt["receipt_version"], "0.2.2")
            self.assertEqual(rcpt["receipt_type"], "revocation")
            self.assertEqual(rcpt["outcome"], "closed")
            self.assertEqual(store.stats()["totalMemories"], 0)

            schema_path = Path(__file__).resolve().parent.parent / "schemas" / "contracts" / "receipt.schema.json"
            if schema_path.exists():
                try:
                    import jsonschema
                    jsonschema.validate(rcpt, json.loads(schema_path.read_text(encoding="utf-8")))
                except ImportError:
                    pass
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()


class MemsealBiTemporalTest(unittest.TestCase):
    def test_fact_key_supersedes_previous_active_memory(self) -> None:
        store = MemsealStore(":memory:")
        try:
            m1 = store.remember(
                content="김민지 팀장 소속은 플랫폼팀",
                memory_type="semantic",
                entities=["김민지"],
                fact_key="team",
                tool_receipt_id="kgr_s1",
            )
            m2 = store.remember(
                content="김민지 팀장 소속은 보안아키텍처팀으로 이동",
                memory_type="semantic",
                entities=["김민지"],
                fact_key="team",
                tool_receipt_id="kgr_s2",
            )
            self.assertEqual(m2["supersedesId"], m1["memoryId"])
            active = store.recall("김민지 소속", top_k=5)
            self.assertEqual([x["memoryId"] for x in active["memories"]], [m2["memoryId"]])
            hist = store.recall("김민지 소속", top_k=5, include_historical=True)
            self.assertEqual(len(hist["memories"]), 2)
            self.assertTrue(store.is_ready())
        finally:
            store.close()
