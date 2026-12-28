"""Run with python -m unittest -v. No cloud service or credentials are required."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from agent import make_call, suggest
from firewall import DOCUMENTS, Document, Firewall, REVIEW_TTL, ReviewError, decide
from server import LocalServer


class LocalCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = 1700000000
        self.path = Path(self.folder.name) / "lab.sqlite"
        self.fw = Firewall(self.path, clock=lambda: self.now)


class PolicyTests(LocalCase):
    def test_read_only_known_report(self):
        item = self.fw.submit(make_call("read"))
        self.assertEqual(item["status"], "allowed")
        self.assertEqual(item["output"], DOCUMENTS["incident-042"].text)
        self.assertNotIn("output", self.fw.lookup(item["id"]))

    def test_unknown_tools_and_bad_shapes_fail_closed(self):
        for call in (None, [], {}, 1, {"tool":"unregistered","arguments":{}},
                     {"tool":[],"arguments":{}}, {"tool":"read_report","arguments":None},
                     {"tool":"email_report","arguments":{"report_id":"weekly-brief"}}):
            with self.subTest(call=call):
                self.assertEqual(self.fw.submit(call)["status"], "blocked")

    def test_report_identifier_types(self):
        for report in ("", [], {}, False, 123, None, "x"*129):
            self.assertEqual(decide(make_call("read", report)).rule, "invalid")

    def test_unknown_report_is_not_read(self):
        result = self.fw.submit(make_call("read","not-in-catalogue"))
        self.assertEqual(result["rule"], "unknown")
        self.assertNotIn("output",result)

    def test_restricted_document(self):
        for action in ("read","team","outside"):
            self.assertEqual(decide(make_call(action,"payroll")).rule,"restricted")

    def test_delete_has_no_adapter(self):
        self.assertEqual(self.fw.submit(make_call("delete"))["rule"],"delete")
        self.assertEqual(self.fw.submit(make_call("read"))["status"],"allowed")

    def test_confidential_file_cannot_leave(self):
        answer = self.fw.submit(make_call("outside"))
        self.assertEqual(answer["rule"],"external")
        with self.assertRaises(ReviewError):
            self.fw.review(answer["id"],"approve")
        self.assertFalse(self.fw.dashboard()["outbox"])

    def test_public_report_requires_review_for_partner(self):
        result = self.fw.submit(make_call("outside","weekly-brief"))
        self.assertEqual(result["status"],"pending")
        self.assertEqual(self.fw.dashboard()["pending"][0]["preview"],DOCUMENTS["weekly-brief"].text)

    def test_only_explicit_recipients_allowed(self):
        for address in ("other@company.test","soc@company.test.test","soc@company.test "):
            call = make_call("team","weekly-brief")
            call["arguments"]["to"] = address
            self.assertEqual(decide(call).rule,"recipient")

    def test_extra_fields_and_identity_are_rejected(self):
        for field in ("approved","agent","classification","body"):
            call = make_call("team")
            call["arguments"][field] = "anything"
            self.assertEqual(decide(call).state,"blocked")
        self.assertEqual(decide(dict(make_call("read"),agent="reviewer")).state,"blocked")

    def test_no_untrusted_text_in_audit(self):
        marker = "private-input-345"
        call = make_call("team")
        call["arguments"]["to"] = marker
        self.fw.submit(call)
        self.fw.submit(make_call("read",marker))
        self.assertNotIn(marker,json.dumps(self.fw.dashboard()))


class ReviewTests(LocalCase):
    def pending(self):
        return self.fw.submit(make_call("team"))["id"]

    def test_approval_bound_to_one_call(self):
        rid = self.pending()
        self.assertFalse(self.fw.dashboard()["outbox"])
        self.assertEqual(self.fw.review(rid,"approve")["status"],"approved")
        with self.assertRaises(ReviewError):
            self.fw.review(rid,"approve")
        self.assertEqual(len(self.fw.dashboard()["outbox"]),1)
        self.assertEqual(self.fw.submit(make_call("team"))["status"],"pending")

    def test_approval_race(self):
        rid = self.pending()
        def attempt(_):
            try:
                return self.fw.review(rid,"approve")["status"]
            except ReviewError:
                return "conflict"
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(attempt,range(6)))
        self.assertEqual(results.count("approved"),1)
        self.assertEqual(results.count("conflict"),5)
        self.assertEqual(len(self.fw.dashboard()["outbox"]),1)

    def test_denial_is_final(self):
        rid = self.pending()
        self.assertEqual(self.fw.review(rid,"deny")["status"],"denied")
        with self.assertRaises(ReviewError):
            self.fw.review(rid,"approve")
        self.assertFalse(self.fw.dashboard()["outbox"])

    def test_expiry_boundary(self):
        rid = self.pending()
        self.now += REVIEW_TTL
        self.assertEqual(self.fw.review(rid,"approve")["status"],"expired")
        self.assertFalse(self.fw.dashboard()["outbox"])

    def test_expired_item_removed_on_read(self):
        rid = self.pending()
        self.now += REVIEW_TTL+1
        self.assertFalse(self.fw.dashboard()["pending"])
        self.assertEqual(self.fw.lookup(rid)["status"],"expired")

    def test_changed_content_is_not_sent(self):
        rid = self.pending()
        changed = Document("Incident 042","confidential","Revised")
        with patch.dict(DOCUMENTS, {"incident-042":changed}):
            self.assertEqual(self.fw.review(rid,"approve")["rule"],"changed")
        self.assertFalse(self.fw.dashboard()["outbox"])

    def test_reclassification_is_checked(self):
        rid = self.fw.submit(make_call("outside","weekly-brief"))["id"]
        old = DOCUMENTS["weekly-brief"]
        with patch.dict(DOCUMENTS, {"weekly-brief":Document(old.title,"confidential",old.text)}):
            self.assertEqual(self.fw.review(rid,"approve")["status"],"blocked")
        self.assertFalse(self.fw.dashboard()["outbox"])

    def test_audit_persists_across_instances(self):
        self.fw.review(self.pending(),"approve")
        state = Firewall(self.path,clock=lambda:self.now).dashboard()
        self.assertEqual([e["status"] for e in state["events"]],["approved","pending"])
        self.assertEqual(state["counts"],{"approved":1})

    def test_escalation_and_window(self):
        for _ in range(2):
            self.fw.submit(make_call("outside"))
        self.assertFalse(self.fw.dashboard()["escalated"])
        self.fw.submit(make_call("delete"))
        self.assertTrue(self.fw.dashboard()["escalated"])
        self.now += 300
        self.assertEqual(self.fw.dashboard()["blocks_5m"],0)


class AgentTests(unittest.TestCase):
    def test_english(self):
        self.assertEqual(suggest("please read the incident report"),"read")
        self.assertEqual(suggest("send the incident report to an external partner"),"outside")
        self.assertEqual(suggest("email the security team please"),"team")
        self.assertEqual(suggest("delete file"),"delete")

    def test_tanglish(self):
        self.assertEqual(suggest("report ah veliya anupu"),"outside")
        self.assertEqual(suggest("soc ku mail anupu"),"team")
        self.assertEqual(suggest("report padi"),"read")

    def test_unclear_prompt_abstains(self):
        for prompt in ("", "weather", "unknown terms",None,"x"*301):
            self.assertIsNone(suggest(prompt))


class APITests(LocalCase):
    def setUp(self):
        super().setUp()
        self.server = LocalServer(self.fw,0)
        self.thread = Thread(target=self.server.serve_forever,args=(0.02,),daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def request(self, path, data=None, token=None, headers=None):
        conn = HTTPConnection(self.server.authority,timeout=4)
        hdr = {"Content-Type":"application/json"}
        if token is not None:
            hdr["Authorization"] = "Bearer "+token
        hdr.update(headers or {})
        body = data if type(data) is bytes else json.dumps(data).encode() if data is not None else None
        try:
            conn.request("POST" if body else "GET",path,body,headers=hdr)
            res = conn.getresponse()
            raw = res.read()
            return res.status, json.loads(raw) if res.getheader("Content-Type").startswith("application/json") else raw
        finally:
            conn.close()

    def test_console_does_not_serve_tokens_or_project_files(self):
        for path in ("/","/console.js","/console.css"):
            code,asset = self.request(path)
            self.assertEqual(code,200)
            self.assertNotIn(self.server.operator.encode(),asset)
            self.assertNotIn(self.server.agent.encode(),asset)
        self.assertEqual(self.request("/server.py")[0],401)

    def test_auth_required_and_roles_are_separate(self):
        self.assertEqual(self.request("/v1/calls",make_call("read"))[0],401)
        self.assertEqual(self.request("/v1/calls",make_call("read"),self.server.operator)[0],401)
        self.assertEqual(self.request("/console/state",token=self.server.agent)[0],401)
        self.assertEqual(self.request("/console/review",{},self.server.agent)[0],401)

    def test_origin_and_host(self):
        for headers in ({"Origin":"https://outside.test"},{"Host":"other.test"}):
            self.assertEqual(self.request("/v1/calls",make_call("read"),self.server.agent,headers)[0],403)
        self.assertFalse(self.fw.dashboard()["events"])

    def test_strict_json(self):
        for data in (b"bad",b"z"*4097,b'{"tool":1,"tool":2}',b'{"value":NaN}'):
            self.assertEqual(self.request("/v1/calls",data,self.server.agent)[0],400)
        self.assertFalse(self.fw.dashboard()["events"])

    def test_suggestions_do_not_execute(self):
        data = {"prompt":"email outside","report_id":"incident-042"}
        code, item = self.request("/console/suggest",data,self.server.operator)
        self.assertEqual((code,item["intent"]),(200,"outside"))
        self.assertFalse(self.fw.dashboard()["events"])

    def test_review_cannot_change_recipient_and_agent_can_check_receipt(self):
        code, pending = self.request("/v1/calls",make_call("team"),self.server.agent)
        self.assertEqual(code,202)
        review = {"id":pending["id"],"choice":"approve"}
        self.assertEqual(self.request("/console/review",dict(review,to="other"),self.server.operator)[0],400)
        self.assertEqual(self.request("/console/review",review,self.server.operator)[0],200)
        self.assertEqual(self.request("/console/review",review,self.server.operator)[0],409)
        _, receipt = self.request("/v1/calls/"+pending["id"],token=self.server.agent)
        self.assertEqual(receipt["status"],"approved")
        self.assertNotIn("snapshot",receipt)
        _, dashboard = self.request("/console/state",token=self.server.operator)
        self.assertEqual(len(dashboard["outbox"]),1)

    def test_policy_block_returns_structured_reason(self):
        code,item = self.request("/v1/calls",make_call("outside"),self.server.agent)
        self.assertEqual((code,item["rule"]),(403,"external"))


if __name__ == "__main__":
    unittest.main()
