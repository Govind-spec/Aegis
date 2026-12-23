"""After-the-fact checks: was every executed call justified, by evidence that existed at the time?

``verify_log`` proves the log was not altered. This goes further and re-checks the *content*: each
warrant's signature, that its evidence was committed to the ledger before the decision that used it,
and that the text at the cited position really is the value that was authorised.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import canonical
from .atoms import as_searched, canon
from .audit import Entry
from .db import Database
from .warrant import _DOMAIN, effect_digest


def _decode(token: str, key: Ed25519PublicKey) -> dict[str, Any]:
    _, payload, signature = token.split(".")
    raw = base64.urlsafe_b64decode(payload + "==")
    key.verify(base64.urlsafe_b64decode(signature + "=="), _DOMAIN + raw)
    body: dict[str, Any] = json.loads(raw)
    return body


def check_warrants(db: Database, entries: list[Entry], key: Ed25519PublicKey) -> dict[str, Any]:
    ledger: dict[tuple[str, int], tuple[int, dict[str, Any]]] = {}
    issued: dict[str, tuple[int, str]] = {}
    approved: dict[str, tuple[int, str]] = {}
    for entry in entries:
        body = json.loads(entry.body)
        if entry.kind == "ledger.appended":
            ledger[(str(entry.session), body["leaf"]["n"])] = (entry.seq, body["leaf"])
        elif entry.kind == "warrant.issued":
            issued[body["call"]] = (entry.seq, body["digest"])
        elif entry.kind == "approval.resolved" and body["status"] == "approved":
            approved[body["call"]] = (entry.seq, body["effect"])

    checked = spans = 0
    problems: list[dict[str, str]] = []
    for row in db.all("SELECT * FROM calls WHERE status IN ('executed','failed') ORDER BY created"):

        def problem(detail: str, call: str = row["id"]) -> None:
            problems.append({"call": call, "detail": detail})

        if not row["warrant"] or row["id"] not in issued:
            problem("executed without a recorded warrant")
            continue
        seq, recorded = issued[row["id"]]
        try:
            body = _decode(row["warrant"], key)
        except (ValueError, InvalidSignature):
            problem("warrant signature does not verify")
            continue
        args = json.loads(row["args"])
        checked += 1
        if canonical.text_digest(row["warrant"]) != recorded:
            problem("stored warrant differs from the one that was logged")
        if body["args"] != canonical.digest(args) or body["tool"] != row["tool"]:
            problem("stored call differs from the one that was authorised")
        if body["approval"]:
            when, effect = approved.get(row["id"], (seq + 1, ""))
            if when >= seq or effect != effect_digest(row["session"], row["tool"], args):
                problem("claims human approval, but no matching approval was logged first")
        for item in body["evidence"]:
            leaf = item["leaf"]
            when, logged = ledger.get((leaf["session"], leaf["n"]), (seq + 1, {}))
            if when >= seq or logged != leaf:
                problem(f"evidence for {item['param']} was not in the ledger beforehand")
                continue
            source = db.one("SELECT text FROM segments WHERE session=? AND n=?", (leaf["session"], leaf["n"]))
            if source is None or source["text"] is None:
                continue  # purged: the digest is all that remains, by design
            start, end = item["span"]
            text = as_searched(item["kind"], source["text"])
            if canonical.text_digest(source["text"]) != leaf["text"]:
                problem(f"source text for {item['param']} was altered")
            elif canon(item["kind"], text[start:end]) != item["value"]:
                problem(f"cited text for {item['param']} does not contain the value")
            else:
                spans += 1
    return {"ok": not problems, "warrants": checked, "evidence_spans": spans, "problems": problems}
