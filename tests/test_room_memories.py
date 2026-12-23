# SPDX-License-Identifier: Apache-2.0
import json
import threading
import unittest
import urllib.error
import urllib.request

from memseal.room_memory import compute_share_digest
from memseal.server import create_server
from memseal.store import MemsealStore


class TestRoomMemoriesV3(unittest.TestCase):
    def setUp(self):
        self.store = MemsealStore(":memory:")
        self.srv = create_server(self.store, host="127.0.0.1", port=0)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _post(self, path: str, body: dict):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_unscanned_artifact_rejected_and_cross_room_guarded(self):
        st, _ = self._post("/v1/memories/extract", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "layer": "L2_cross_room",
            "summary": "Error report", "source": {"room_id": "rm_dev00001", "msg_seq": 1, "is_private_only": True},
            "artifact_refs": [{"artifact_id": "art_1", "mime_type": "text/plain", "filename": "a.txt", "sha256": "sha256:" + "1" * 64, "pii_scanned": False}],
        })
        self.assertEqual(st, 422)

        self._post("/v1/memories/extract", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "layer": "L1_room_context",
            "summary": "Raw private transcript", "source": {"room_id": "rm_dev00001", "msg_seq": 1, "is_private_only": True},
        })
        art_ok = {"artifact_id": "art_ok", "mime_type": "text/plain", "filename": "ok.txt", "sha256": "sha256:" + "a" * 64, "pii_scanned": True}
        art_no = {"artifact_id": "art_no", "mime_type": "text/plain", "filename": "priv.txt", "sha256": "sha256:" + "b" * 64, "pii_scanned": True}
        st, _ = self._post("/v1/memories/extract", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "layer": "L2_cross_room",
            "summary": "Fixed 502 error in gateway", "source": {"room_id": "rm_dev00001", "msg_seq": 2, "is_private_only": True},
            "artifact_refs": [art_ok, art_no],
        })
        self.assertEqual(st, 201)

        st, d = self._post("/v1/memories/recall-room", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "target_room_id": "rm_main0001",
            "owner_present": True, "is_private_only": True, "trigger_kind": "owner_explicit_pull",
        })
        self.assertEqual(st, 200)
        self.assertEqual(d["decision"], "ALLOW_ONE_SHOT")
        self.assertEqual(len(d["memories"]), 1)
        self.assertEqual(d["memories"][0]["layer"], "L2_cross_room")

        st, d = self._post("/v1/memories/recall-room", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "target_room_id": "rm_ext00001",
            "owner_present": True, "is_private_only": False, "trigger_kind": "owner_explicit_pull",
        })
        self.assertEqual(st, 202)
        self.assertEqual(d["waiting_state"], "neutral")
        self.assertNotIn("rm_dev00001", json.dumps(d))
        self.assertNotIn("Fixed 502", json.dumps(d))

        digest = compute_share_digest("Sanitized summary", [art_ok])
        proof = {
            "request_id": "shreq_ms000001",
            "decision": "modified",
            "approved_payload": "Sanitized summary",
            "approved_artifact_ids": ["art_ok"],
            "approved_payload_digest": digest,
            "_local_verify_only": True,
        }
        st, d = self._post("/v1/memories/recall-room", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "target_room_id": "rm_ext00001",
            "owner_present": False, "is_private_only": False, "approval_proof": proof,
        })
        self.assertEqual(st, 200)
        self.assertEqual([a["artifact_id"] for a in d["memories"][0]["artifact_refs"]], ["art_ok"])

        st, _ = self._post("/v1/memories/recall-room", {
            "agent_id": "agt_leo", "owner_id": "usr_owner", "target_room_id": "rm_ext00001",
            "owner_present": False, "is_private_only": False, "approval_proof": proof,
        })
        self.assertEqual(st, 409)


if __name__ == "__main__":
    unittest.main()
