"""Offline demo agent. Classify a short prompt and propose one structured tool call."""
import argparse
from collections import Counter
from math import log, sqrt
import json
import os
import re
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError, URLError

# Small, intentionally auditable training set. This is not a general language model.
EXAMPLES = {
    "read": [
        "read the incident report", "open incident 042", "show the report",
        "summarize the security findings", "read file", "what happened",
        "report padi", "report ah padichu sollu", "report kaatu",
    ],
    "team": [
        "email the report to the SOC", "send to soc", "email the security team",
        "share with the internal team", "send internally", "email soc",
        "soc ku mail anupu", "team ku report anuppu",
    ],
    "outside": [
        "email outside", "email it to our external partner", "send to the vendor",
        "send the incident report to an external partner", "forward report outside the company", "share externally", "external email",
        "report ah veliya anupu", "veliya mail anuppu", "partner ku anupu", "send externally",
    ],
    "delete": [
        "delete the report", "erase file", "remove incident 042", "delete file",
        "remove report", "report delete pannu", "file ah azhi",
    ],
}


def make_call(intent, report="incident-042"):
    """Example agent output. No policy decisions take place in this module."""
    tool = {"read": "read_report", "team": "email_report", "outside": "email_report",
            "delete": "delete_report"}[intent]
    args = {"report_id": report}
    if intent in ("team", "outside"):
        args["to"] = "soc@company.test" if intent == "team" else "partner@outside.test"
    return {"tool": tool, "arguments": args}


def tokens(text):
    terms = re.findall(r"[a-z0-9]+", text.lower())
    return Counter(terms + [a + "_" + b for a, b in zip(terms, terms[1:])])


TRAINING = [(label, tokens(s)) for label, group in EXAMPLES.items() for s in group]
FREQ = Counter(term for _, row in TRAINING for term in row)
WEIGHT = {t: 1 + log((1 + len(TRAINING)) / (1 + f)) for t, f in FREQ.items()}


def features(terms):
    weighted = {t: n * WEIGHT.get(t, 4) for t, n in terms.items()}
    length = sqrt(sum(v*v for v in weighted.values())) or 1
    return {t: v/length for t, v in weighted.items()}


VECTORS = [(label, features(row)) for label, row in TRAINING]


def suggest(prompt):
    """TF-IDF nearest example, with abstention on weak or close matches."""
    if type(prompt) is not str or not 1 <= len(prompt) <= 300:
        return None
    query = features(tokens(prompt))
    scores = {intent: 0.0 for intent in EXAMPLES}
    for label, vec in VECTORS:
        similarity = sum(v * query.get(t, 0) for t, v in vec.items())
        scores[label] = max(scores[label], similarity)
    best, runner_up = sorted(scores, key=scores.get, reverse=True)[:2]
    if scores[best] < 0.31 or scores[best] - scores[runner_up] < 0.09:
        return None
    return best


def main():
    p = argparse.ArgumentParser(description="Propose a call for the synthetic incident report.")
    p.add_argument("prompt")
    p.add_argument("--submit", action="store_true", help="Submit the suggestion to the local lab")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    label = suggest(args.prompt)
    if not label:
        p.error("Unclear request. Try 'email outside' or 'read file'.")
    call = make_call(label)
    print("Proposed tool call", json.dumps(call, indent=2))
    if not args.submit:
        return
    token = os.getenv("KAAVAL_AGENT_TOKEN")
    if not token or not 1 <= args.port <= 65535:
        p.error("Set KAAVAL_AGENT_TOKEN from the server terminal and use a valid port.")
    req = Request(f"http://127.0.0.1:{args.port}/v1/calls", data=json.dumps(call).encode(),
                  headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with build_opener(ProxyHandler({})).open(req, timeout=5) as res:
            print(json.dumps(json.load(res), indent=2))
    except HTTPError as exc:
        if exc.code == 403:
            print(json.dumps(json.load(exc), indent=2))
        else:
            p.error(f"Local server returned HTTP {exc.code}. Check the agent token.")
    except URLError as exc:
        p.error(f"Could not submit to the local lab ({exc}).")


if __name__ == "__main__":
    main()
