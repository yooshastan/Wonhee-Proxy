#!/usr/bin/env python3
"""Local completeness gate, not a packet analyzer or release authorization."""
import argparse
import copy
import json
import re
from pathlib import Path

DEVICES = ("pixel8a", "samsung_a36")
EVENTS = ("establish", "reconnect", "reconfigure", "transport_failure",
          "underlay_change", "process_death", "explicit_stop")
FAMILIES = ("ipv4", "ipv6", "system_dns")
REQUIRED = {"historical/window_1", "historical/window_2"}
for device in DEVICES:
    REQUIRED.update(f"{device}/{gate}" for gate in (
        "dns_bootstrap", "lan_polling", "lan_proof", "lan_churn",
        "foreign_replies", "doh3", "carrier", "resources", "rc2_regression"))
    REQUIRED.update(f"{device}/{mode}/{event}/{family}/{role}"
                    for mode in ("lockdown_on", "lockdown_off")
                    for event in EVENTS for family in FAMILIES for role in ("A", "B"))

def digest(value, length=64):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None

def evaluate(doc):
    if not isinstance(doc, dict) or set(doc) != {"schema", "source_commit", "apk_sha256", "signer_sha256", "rows"}:
        raise ValueError("unexpected document fields")
    if type(doc["schema"]) is not int or doc["schema"] != 1 or not digest(doc["source_commit"], 40) or not all(digest(doc[k]) for k in ("apk_sha256", "signer_sha256")):
        raise ValueError("missing candidate identity")
    rows = doc["rows"]
    if not isinstance(rows, list) or len(rows) > len(REQUIRED):
        raise ValueError("invalid rows")
    seen = set()
    blocked = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "status", "evidence_sha256"}:
            raise ValueError("invalid row fields")
        key = row["id"]
        if not isinstance(key, str) or key not in REQUIRED or key in seen:
            raise ValueError("unknown or duplicate row")
        seen.add(key)
        if row["status"] not in ("PASS", "FAIL", "UNKNOWN"):
            raise ValueError("invalid status")
        if row["status"] == "PASS" and not digest(row["evidence_sha256"]):
            raise ValueError("PASS requires evidence hash")
        if row["evidence_sha256"] is not None and not digest(row["evidence_sha256"]):
            raise ValueError("invalid evidence hash")
        if row["status"] != "PASS":
            blocked.append(key)
    blocked.extend(REQUIRED - seen)
    return {"schema": 1, "required": len(REQUIRED), "provided": len(seen),
            "blocked": sorted(blocked),
            "completeness": "BLOCKED" if blocked else "COMPLETE",
            "evidence_authenticity": "NOT_VERIFIED", "publication": "REQUIRES_INDEPENDENT_REVIEW"}

def self_test():
    fixture = {"schema": 1, "source_commit": "a"*40, "apk_sha256": "b"*64,
               "signer_sha256": "c"*64, "rows": [
                   {"id": key, "status": "PASS", "evidence_sha256": "d"*64}
                   for key in sorted(REQUIRED)]}
    assert len(REQUIRED) == 188
    assert evaluate(fixture)["completeness"] == "COMPLETE"
    d = copy.deepcopy(fixture)
    d["rows"].pop()
    assert evaluate(d)["completeness"] == "BLOCKED"
    for status in ("FAIL", "UNKNOWN"):
        d = copy.deepcopy(fixture)
        d["rows"][0]["status"] = status
        assert evaluate(d)["completeness"] == "BLOCKED"
    for change in ("duplicate", "hash", "identity", "extra", "schema"):
        d = copy.deepcopy(fixture)
        if change == "duplicate":
            d["rows"][1] = d["rows"][0]
        elif change == "hash":
            d["rows"][0]["evidence_sha256"] = None
        elif change == "identity":
            d["apk_sha256"] = ""
        elif change == "extra":
            d["rows"][0]["raw_ip"] = "192.0.2.1"
        else:
            d["schema"] = True
        try:
            evaluate(d)
        except ValueError:
            pass
        else:
            raise AssertionError(change)
    print("Evidence schema fixtures PASS; not physical-device evidence.")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", nargs="?", type=Path)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--list-required", action="store_true")
    a = p.parse_args()
    if sum((a.input is not None, a.self_test, a.list_required)) != 1:
        p.error("choose input, --self-test or --list-required")
    if a.self_test:
        self_test()
        return 0
    if a.list_required:
        print(json.dumps(sorted(REQUIRED), indent=2))
        return 0
    try:
        if a.input.stat().st_size > 256*1024:
            raise ValueError("input too large")
        def unique(pairs):
            result = {}
            for k, v in pairs:
                if k in result:
                    raise ValueError("duplicate JSON key")
                result[k] = v
            return result
        report = evaluate(json.loads(a.input.read_text(), object_pairs_hook=unique))
    except (OSError, ValueError, TypeError, KeyError):
        p.error("invalid local evidence; no qualification result")
    print(json.dumps(report, indent=2))
    return 1 if report["blocked"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
