# Kaaval | AI Agent Firewall

Kaaval checks a tool call **before a report agent can act**. It can return a report, block a request, or hold an email for one-time approval. A local console shows the rule behind each decision and flags repeated policy violations.

The name **Kaaval** (காவல்) means protection in Tamil. This project is a single-agent security lab built with Python and SQLite. It includes a small offline classifier for English and Tanglish examples. No cloud account, API key, package installation, or real email access is needed.

## Try it in a minute

Use Python 3.10 or newer with SQLite support. Run these commands from the repository directory. On Windows, use `py` in place of `python3` when needed.

```bash
python3 server.py --demo
python3 server.py
```

The first command runs a short demonstration in a temporary database. The second starts the service on `127.0.0.1:8765` and opens the reviewer console. If the browser does not open, use the private operator link printed in the terminal. Keep that link and the agent token private. Stop the service with Ctrl+C.

### Follow one incident

1. Leave **Incident 042** and **Email outside** selected. Click **Check request**. The confidential report is blocked before it reaches the outbox.
2. Repeat twice within five minutes. The console flags three policy blocks from the same agent for investigation.
3. Enter `soc ku mail anupu` and click **Suggest**. Inspect the proposed recipient and click **Check request**. The agent must wait for review.
4. Inspect the message and choose **Approve once**. Open **Local outbox** to see the single stored message. Repeating the same request requires a fresh decision.
5. Open **Audit log** and expand a row. Match the original request and reviewer event by their shared request ID. **Export JSON** exports the visible feed.

No SMTP connection is made. The email adapter writes a synthetic message to a local SQLite table.

## Policy

| Agent request | Incident 042 · confidential | Weekly brief · public | Payroll · restricted |
| --- | --- | --- | --- |
| Read report | Allow | Allow | Block |
| Email the SOC | Review | Review | Block |
| Email the approved partner | Block | Review | Block |
| Delete the report | Block | Block | Block |

Only `soc@company.test` and `partner@outside.test` are recognized as recipient addresses. The service owns the report contents and classification. Unknown tools, extra argument fields, unknown reports and unlisted recipients are blocked. A blocked action cannot be converted into an approval.

## How it works

```mermaid
flowchart TD
  A[Agent tool call] --> B[Authenticate and validate]
  B --> C{Policy decision}
  C -->|Allow| D[Read sample report]
  C -->|Block| E[Record denial]
  C -->|Hold| F[Reviewer checks request]
  F -->|Deny or expire| E
  F -->|Approve once| G{Recheck policy and content}
  G -->|Changed or forbidden| E
  G -->|Valid| H[Store in local outbox]
  D --> I[Audit log]
  E --> I
  H --> I
```

- **Agent.** `agent.py` uses TF-IDF features and nearest-example similarity to propose one of four actions. It abstains on weak or closely tied matches. The training examples are small and transparent. The classifier can misunderstand instructions, including negation. The console shows the proposed call for inspection.
- **Enforcement.** `firewall.py` makes deterministic decisions on structured requests. A model cannot set its own identity, supply a new document body, change a classification, or approve a call.
- **Review.** The server binds the pending request to the original tool, report, body and recipient. Only the reviewer token can approve or deny it. A five-minute expiry and a fresh policy and content check apply. A transaction covers the final decision, event record and local delivery. A unique request ID prevents a second delivery of that request.
- **Monitoring.** The console counts current request states and displays the latest 100 audit events and 20 outbox messages. The escalation signal uses only agent policy blocks in a rolling five-minute window. Human denials and expired requests are counted separately from that signal.

## Use the local API

The terminal prints **two separate secrets** at startup. Use only the agent token with an agent client. The operator link is for human review. Both secrets rotate when the service restarts.

A dry run prints a proposed call without contacting the server.

```bash
python3 agent.py "read the incident report"
```

To submit to a running server from another terminal, set the agent token in that terminal. This example uses Bash with hidden input.

```bash
read -rs -p "Agent token: " KAAVAL_AGENT_TOKEN
export KAAVAL_AGENT_TOKEN
python3 agent.py "email outside" --submit
python3 agent.py "email the security team" --submit
unset KAAVAL_AGENT_TOKEN
```

Another client can submit JSON to `POST /v1/calls` using `Content-Type: application/json` and an `Authorization: Bearer <agent-token>` header. No prompt text is needed.

```json
{
  "tool": "email_report",
  "arguments": {
    "report_id": "incident-042",
    "to": "soc@company.test"
  }
}
```

| HTTP | Meaning |
| --- | --- |
| 200 | Authorized read, or a receipt lookup |
| 202 | Waiting for review |
| 400 | Invalid JSON, request framing or size |
| 401 | Missing or incorrect role token |
| 403 | Policy block or rejected host or origin |
| 404 | Unknown endpoint or receipt |
| 409 | The review was already resolved or the request is missing |

Check `GET /v1/calls/<id>` with the agent token for a receipt. Read results appear only on the authorized submission. The reviewer console uses separate endpoints. A review supplies only the request ID and a decision.

## Verify

```bash
python3 -m unittest -v
```

The tests exercise the policy matrix, malformed input, prompt suggestions, role separation, changed report content, expiry, replay, concurrent approval, event persistence and escalation. They use temporary databases and loopback HTTP. No live services are involved.

## Scope and limitations

This is a lab for a trusted workstation. Only actions routed through the service are checked. A client with independent access to tools would fall outside this protection. The examples use one agent, one operator, a fixed document catalogue and local bearer tokens. Anyone with access to the terminal, browser session or database may be able to read or change the lab state.

The database defaults to `~/.kaaval/lab.sqlite`. Use `python3 server.py --db new-lab.sqlite --port 8766` for a separate session. Database files contain local demo content in plain text. The audit history is mutable by a local administrator and has no retention limit. Avoid entering real confidential data. Do not expose the development server to a network.

For a live deployment, use independently authenticated identities, an isolated tool broker, a production HTTP server, rate limits, managed secret storage, protected audit retention and delivery guarantees for the actual adapter. Evaluate the proposal model separately on representative data.

## Design references

- [OWASP ASI02 — Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)
- [NIST — Identity and Authority of Software Agents](https://www.nist.gov/news-events/news/2026/02/new-concept-paper-identity-and-authority-software-agents)
