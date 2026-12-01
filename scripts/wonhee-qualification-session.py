#!/usr/bin/env python3
"""Interactive, non-destructive qualification session; never changes device settings."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

spec = importlib.util.spec_from_file_location("qualification", Path(__file__).with_name("wonhee-qualification.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

STAGES = (
    ("off", "Disconnect normally; confirm Android lockdown is OFF only if you intend ordinary networking. Do not disable protection merely to run this test."),
    ("standard", "Connect Standard Mode using your existing profiles."),
    ("recovered", "If safe, exercise a normal Wi-Fi/cellular transition with the VPN active. Otherwise skip."),
    ("stopped", "Disconnect normally. If Android lockdown is enabled, blocked networking may be expected."),
)
CHECKS = {
    "profile_preservation": "Previously saved profiles and routing choices retained",
    "backup_restore": "Local backup/restore exercised without losing settings",
    "three_tunnel_authentication": "All intended tunnels authenticate",
    "navigation_import": "A/B/Home import results stay on Tunnels",
    "lockdown": "Persistent connection and expected lockdown behavior",
    "migration": "Recovery after normal network transition",
    "disconnect_reconnect": "Normal disconnect/reconnect and expected networking",
    "home_access": "Authorized private service reachable",
    "helper_absence": "Standard works without Core",
    "helper_failure": "Healthy VPN survives optional helper loss (integrated builds only)",
}
def manual_answer(label):
    while True:
        s = input(label+" [p=pass/f=fail/s=skip]: ").strip().lower()
        if s in ("p","f","s"):
            return {"p":"PASS","f":"FAIL","s":"NOT_TESTED"}[s]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--serial", required=True)
    p.add_argument("--expect-version",type=int,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--enhanced",action="store_true",help="Include optional already-configured Enhanced mode")
    a=p.parse_args()
    model=q.adb(a.serial,"shell","getprop","ro.product.model").strip()
    if a.enhanced and model.startswith("SM-A366"):
        p.error("Samsung acceptance is Standard only")
    actual=q.parse_version(q.adb(a.serial,"shell","dumpsys","package",q.PKG))
    if actual!=a.expect_version:
        p.error("installed version mismatch; no tests started")
    stages=list(STAGES)
    if a.enhanced:
        stages.insert(2,("enhanced","Only if already configured, connect Enhanced normally. Do not install root tooling or alter firewall rules for this suite."))
    report={"schema":1,"version_code":actual,"phases":[],"operator_checks":{},
            "independent_egress":"NOT_TESTED",
            "qualification":"NOT_ESTABLISHED"}
    for phase, instruction in stages:
        print("\n"+instruction)
        if input("Press Enter when ready or type skip: ").strip().lower()=="skip":
            report["phases"].append({"phase":phase,"tests":{"capture":"NOT_TESTED"}})
            continue
        try:
            result=q.capture(a.serial,phase,actual,5,2)
        except (OSError,subprocess.SubprocessError,ValueError):
            result={"phase":phase,"tests":{"capture":"FAIL"}}
        report["phases"].append(result)
        if "FAIL" in result["tests"].values():
            print("Capture failed. Stop and inspect the device.")
            break
    else:
        for key,label in CHECKS.items():
            report["operator_checks"][key]=manual_answer(label)
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(report,f,indent=2,allow_nan=False)
        f.write("\n")
    print("Report written; no independent egress or release acceptance inferred.")
    return 1 if "FAIL" in report["operator_checks"].values() or any("FAIL" in x["tests"].values() for x in report["phases"]) else 0

if __name__=="__main__":
    raise SystemExit(main())
