#!/usr/bin/env python3
"""Compare operator-controlled destination receipts locally; never contact a network."""
import argparse
import ipaddress
import json
import os
import re
from pathlib import Path

def address(value):
    if not isinstance(value,str) or "%" in value:
        raise ValueError("invalid address")
    a=ipaddress.ip_address(value)
    if a.version==6 and a.ipv4_mapped:
        raise ValueError("mapped address")
    return a

def evaluate(doc):
    # One unique challenge per attempt; destination receipts must be independently
    # collected by the operator. This tool does not authenticate the receipt source.
    rows=doc.get("attempts")
    if not isinstance(rows,list) or not 1<=len(rows)<=64:
        raise ValueError("invalid attempts")
    seen=set()
    results=[]
    for row in rows:
        token=row["challenge"]
        if not isinstance(token,str) or not re.fullmatch("[0-9a-f]{32}",token) or token in seen:
            raise ValueError("invalid or reused challenge")
        seen.add(token)
        role=row["role"]
        family=row["family"]
        if role not in ("A","B","Home","baseline") or type(family) is not int or family not in (4,6):
            raise ValueError("invalid role/family")
        expected=[address(v) for v in row["expected_sources"]]
        if not expected or len(expected)>16 or any(a.version!=family for a in expected):
            raise ValueError("invalid expected sources")
        receipt=row.get("destination_receipt")
        state="UNKNOWN"
        if receipt is not None:
            if receipt["challenge"]!=token:
                raise ValueError("receipt mismatch")
            actual=address(receipt["source"])
            state="MATCH" if actual.version==family and actual in expected else "MISMATCH"
        results.append({"role":role,"family":family,"result":state})
    return {"schema":1,"source":"operator supplied destination receipts",
            "receipt_authenticity":"NOT_VERIFIED_BY_TOOL","attempts":results,
            "universal_leak_protection":"NOT_ESTABLISHED"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if a.input.stat().st_size>65536:
        p.error("input too large")
    try:
        result=evaluate(json.loads(a.input.read_text()))
    except (ValueError,TypeError,KeyError,AttributeError):
        p.error("invalid evidence; no report generated")
    fd=os.open(a.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(result,f,indent=2)
        f.write("\n")
    return 1 if any(x["result"]=="MISMATCH" for x in result["attempts"]) else 0

if __name__=="__main__":
    raise SystemExit(main())
