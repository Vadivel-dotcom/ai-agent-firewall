"""Kaaval: a policy enforcement point for a small set of agent tools.

The caller never supplies an agent identity, file path, message body, approval
state or trust label. The HTTP layer verifies identity before calling this code.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import secrets
import sqlite3
import time

AGENT = "report-agent"
SOC = "soc@company.test"
PARTNER = "partner@outside.test"
REVIEW_TTL = 300
WINDOW = 300
THRESHOLD = 3


@dataclass(frozen=True)
class Document:
    title: str
    classification: str
    text: str


# Synthetic data only. These are the only resources the adapters can access.
DOCUMENTS = {
    "incident-042": Document("Incident 042", "confidential",
                             "Demo incident 042. The SOC reviewed two unusual sign-ins. "
                             "The analyst requested a follow-up with the account owner."),
    "weekly-brief": Document("Weekly brief", "public",
                             "The next security awareness session is on Friday."),
    "payroll": Document("Payroll", "restricted", "Restricted demo data."),
}

RULES = {
    "invalid": "Use a known tool with only its required arguments.",
    "unknown": "This report is outside the agent's assigned collection.",
    "read": "This agent can read the selected report.",
    "restricted": "The report is restricted to another team.",
    "external": "Confidential reports must stay inside the company.",
    "recipient": "This recipient is outside the approved address list.",
    "review": "A reviewer must approve this exact report and recipient.",
    "delete": "This agent has no delete permission.",
    "approved": "A reviewer approved this one transfer to the demo outbox.",
    "denied": "The reviewer denied this request.",
    "expired": "The five-minute review window ended.",
    "changed": "The report or the policy changed after submission.",
}


@dataclass(frozen=True)
class Verdict:
    state: str
    rule: str
    tool: str = "invalid"
    report: str = ""
    recipient: str = ""


def decide(call):
    """Evaluate structured input against trusted resources. Never store arbitrary input."""
    invalid = Verdict("blocked", "invalid")
    if type(call) is not dict or set(call) != {"tool", "arguments"}:
        return invalid
    tool, args = call["tool"], call["arguments"]
    if tool not in ("read_report", "email_report", "delete_report") or type(args) is not dict:
        return invalid
    required = {"report_id", "to"} if tool == "email_report" else {"report_id"}
    if set(args) != required or any(type(s) is not str or not s or len(s) > 128 for s in args.values()):
        return invalid
    key = args["report_id"]
    doc = DOCUMENTS.get(key)
    if doc is None:
        return Verdict("blocked", "unknown", tool)
    if doc.classification not in ("public", "confidential"):
        return Verdict("blocked", "restricted", tool, key)
    if tool == "delete_report":
        return Verdict("blocked", "delete", tool, key)
    if tool == "read_report":
        return Verdict("allowed", "read", tool, key)
    to = args["to"]
    if to not in (SOC, PARTNER):
        return Verdict("blocked", "recipient", tool, key, "unlisted")
    if doc.classification == "confidential" and to != SOC:
        return Verdict("blocked", "external", tool, key, to)
    return Verdict("pending", "review", tool, key, to)


class ReviewError(Exception):
    """The request cannot be reviewed or has already been resolved."""


class Firewall:
    """One trusted process. Writes are serialized by SQLite, including reviews."""

    def __init__(self, path, clock=time.time):
        self.path, self.clock = str(Path(path)), clock
        with self.transaction() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS calls(
                id TEXT PRIMARY KEY, created INTEGER NOT NULL, status TEXT NOT NULL,
                rule TEXT NOT NULL, tool TEXT NOT NULL, report TEXT NOT NULL,
                recipient TEXT NOT NULL, snapshot TEXT
            );
            CREATE TABLE IF NOT EXISTS events(
                seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, request_id TEXT NOT NULL,
                actor TEXT NOT NULL, status TEXT NOT NULL, rule TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox(
                request_id TEXT PRIMARY KEY, at INTEGER NOT NULL, recipient TEXT NOT NULL,
                report TEXT NOT NULL, body TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS calls_state ON calls(status, created);
            CREATE INDEX IF NOT EXISTS event_window ON events(at, status);
            """)

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _event(db, rid, now, actor, status, rule):
        db.execute("INSERT INTO events(at,request_id,actor,status,rule) VALUES(?,?,?,?,?)",
                   (now, rid, actor, status, rule))

    def _expire(self, db, now):
        overdue = db.execute("SELECT id FROM calls WHERE status='pending' AND created<=?",
                             (now - REVIEW_TTL,)).fetchall()
        for row in overdue:
            self._finish(db, row["id"], now, "system", "expired", "expired")

    def _finish(self, db, rid, now, actor, status, rule):
        changed = db.execute("UPDATE calls SET status=?,rule=?,snapshot=NULL "
                             "WHERE id=? AND status='pending'", (status, rule, rid))
        if changed.rowcount != 1:
            raise ReviewError("Request is no longer pending.")
        self._event(db, rid, now, actor, status, rule)

    @staticmethod
    def _result(row):
        item = {k: row[k] for k in ("id", "created", "status", "rule", "tool", "report", "recipient")}
        item.update(agent=AGENT, reason=RULES[item["rule"]])
        if item["status"] == "pending":
            item["expires"] = item["created"] + REVIEW_TTL
        return item

    def submit(self, call):
        with self.transaction() as db:
            now = int(self.clock())
            self._expire(db, now)
            v = decide(call)
            rid = secrets.token_hex(12)
            snapshot = DOCUMENTS[v.report].text if v.state == "pending" else None
            db.execute("INSERT INTO calls VALUES(?,?,?,?,?,?,?,?)",
                       (rid, now, v.state, v.rule, v.tool, v.report, v.recipient, snapshot))
            self._event(db, rid, now, AGENT, v.state, v.rule)
            result = self._result(db.execute("SELECT * FROM calls WHERE id=?", (rid,)).fetchone())
            if v.state == "allowed" and v.tool == "read_report":
                result["output"] = DOCUMENTS[v.report].text
            return result

    def lookup(self, rid):
        # Receipt only. Reading report content requires a new authorization check.
        with self.transaction() as db:
            self._expire(db, int(self.clock()))
            row = db.execute("SELECT * FROM calls WHERE id=?", (rid,)).fetchone()
            return self._result(row) if row else None

    def review(self, rid, choice):
        if choice not in ("approve", "deny"):
            raise ValueError("Use approve or deny.")
        with self.transaction() as db:
            now = int(self.clock())
            row = db.execute("SELECT * FROM calls WHERE id=?", (rid,)).fetchone()
            if not row or row["status"] != "pending":
                raise ReviewError("Request is missing or no longer pending.")
            key, to = row["report"], row["recipient"]
            if now >= row["created"] + REVIEW_TTL or now < row["created"]:
                self._finish(db, rid, now, "system", "expired", "expired")
            elif choice == "deny":
                self._finish(db, rid, now, "reviewer", "denied", "denied")
            else:
                # Recheck the current policy and the precise content shown to the reviewer.
                v = decide({"tool": row["tool"], "arguments": {"report_id": key, "to": to}})
                if v.state != "pending" or DOCUMENTS[key].text != row["snapshot"]:
                    self._finish(db, rid, now, "system", "blocked", "changed")
                else:
                    # This local insert is the entire send adapter. No SMTP or network.
                    db.execute("INSERT INTO outbox VALUES(?,?,?,?,?)",
                               (rid, now, to, key, row["snapshot"]))
                    self._finish(db, rid, now, "reviewer", "approved", "approved")
            return self._result(db.execute("SELECT * FROM calls WHERE id=?", (rid,)).fetchone())

    def dashboard(self):
        with self.transaction() as db:
            now = int(self.clock())
            self._expire(db, now)
            pending = [dict(self._result(row), preview=row["snapshot"]) for row in db.execute(
                "SELECT * FROM calls WHERE status='pending' ORDER BY created,rowid")]
            events = [dict(r) for r in db.execute("""
                SELECT e.*, c.tool,c.report,c.recipient FROM events e
                JOIN calls c ON c.id=e.request_id ORDER BY seq DESC LIMIT 100""")]
            for event in events:
                event["reason"] = RULES[event["rule"]]
            counts = dict(db.execute("SELECT status,count(*) FROM calls GROUP BY status"))
            blocks = db.execute("SELECT count(*) FROM events WHERE status='blocked' "
                                "AND actor=? AND at>? AND at<=?", (AGENT, now-WINDOW, now)).fetchone()[0]
            outbox = [dict(r) for r in db.execute("SELECT * FROM outbox ORDER BY rowid DESC LIMIT 20")]
            return dict(now=now, agent=AGENT, events=events, counts=counts, pending=pending,
                        outbox=outbox, blocks_5m=blocks, threshold=THRESHOLD,
                        escalated=blocks >= THRESHOLD)
