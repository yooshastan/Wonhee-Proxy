#!/usr/bin/env python3
"""Local, read-only qualification collector. No root, network probes or raw log export."""
import argparse
import json
import math
import os
import re
import statistics
import subprocess
import time
from pathlib import Path

PKG = "com.yooshastan.wonheeproxy.rootlab01562triple1native160"
PHASES = ("off", "standard", "enhanced", "recovered", "stopped")
MANUAL = ("profile_preservation", "backup_restore", "three_tunnel_authentication",
          "navigation_import", "lockdown", "migration", "disconnect_reconnect",
          "external_ipv4", "external_ipv6", "external_dns", "home_access",
          "helper_absence", "helper_failure")

def adb(serial, *args):
    return subprocess.check_output(["adb", "-s", serial, *args], text=True,
                                   timeout=20, stderr=subprocess.DEVNULL)

def parse_version(raw):
    m = re.search(r"\bversionCode=(\d+)", raw)
    return int(m.group(1)) if m else None

def parse_pss(raw):
    m = re.search(r"\bTOTAL PSS:\s*(\d+)", raw)
    if not m:
        m = re.search(r"^\s*TOTAL\s+(\d+)\s+", raw, re.M)
    return int(m.group(1)) if m else None

def parse_ticks(raw, pid):
    # /proc/PID/stat comm may contain spaces or parentheses.
    end = raw.rfind(")")
    if end < 0 or not raw.startswith(str(pid) + " ("):
        return None
    fields = raw[end+2:].split()
    try:
        return int(fields[11]) + int(fields[12]), int(fields[19])
    except (ValueError, IndexError):
        return None

def summary(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"n": len(values), "min": ordered[0], "median": statistics.median(ordered),
            "p95": ordered[math.ceil(.95*len(ordered))-1], "max": ordered[-1]}

def optional(serial, *args):
    try:
        return adb(serial, *args)
    except (OSError, subprocess.SubprocessError):
        return ""

def capture(serial, phase, expected, samples, interval):
    model = adb(serial, "shell", "getprop", "ro.product.model").strip()
    family = "Samsung A36" if model.startswith("SM-A366") else "Pixel 8a" if model == "Pixel 8a" else "other"
    version = parse_version(adb(serial, "shell", "dumpsys", "package", PKG))
    report = {"schema": 1, "device_family": family, "phase": phase,
              "phase_source": "operator declaration", "version_code": version,
              "tests": {"version": "PASS" if version == expected else "FAIL"},
              "metrics": {}, "manual_evidence": {k: "NOT_TESTED" for k in MANUAL}}
    if version != expected:
        return report
    ps, ticks = [], []
    prior = None
    hz_raw = optional(serial, "shell", "getconf", "CLK_TCK").strip()
    hz = int(hz_raw) if hz_raw.isdecimal() and 0 < int(hz_raw) <= 10000 else None
    for i in range(samples):
        pid = optional(serial, "shell", "pidof", PKG).strip()
        now = time.monotonic()
        current = parse_ticks(optional(serial, "shell", "cat", "/proc/"+pid+"/stat"), pid) if pid.isdecimal() else None
        if prior and current and hz and prior[0] == pid and prior[1][1] == current[1]:
            elapsed = now-prior[2]
            delta = current[0]-prior[1][0]
            if elapsed > 0 and delta >= 0:
                ticks.append(round(100*delta/hz/elapsed, 3))
        prior = (pid, current, now) if current else None
        pss = parse_pss(optional(serial, "shell", "dumpsys", "meminfo", PKG))
        if pss is not None:
            ps.append(pss)
        if i+1 < samples:
            time.sleep(interval)
    report["metrics"]["pss_kib"] = summary(ps)
    report["metrics"]["cpu_percent_one_core"] = summary(ticks)
    report["tests"]["memory_capture"] = "PASS" if ps else "UNAVAILABLE"
    report["tests"]["cpu_capture"] = "PASS" if ticks else "UNAVAILABLE"
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--serial", required=True)
    p.add_argument("--expect-version", type=int, required=True)
    p.add_argument("--phase", choices=PHASES, required=True)
    p.add_argument("--samples", type=int, default=5)
    p.add_argument("--interval", type=float, default=2)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if not 2 <= a.samples <= 60 or not 1 <= a.interval <= 30:
        p.error("samples 2..60; interval 1..30 seconds")
    try:
        report = capture(a.serial, a.phase, a.expect_version, a.samples, a.interval)
    except (OSError, subprocess.SubprocessError, ValueError):
        report = {"schema":1,"phase":a.phase,"tests":{"capture":"FAIL"}}
    # Refuse overwrites and use private permissions regardless of umask.
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2, allow_nan=False)
        out.write("\n")
    print(json.dumps(report, indent=2, allow_nan=False))
    return 1 if "FAIL" in report["tests"].values() else 0

if __name__ == "__main__":
    raise SystemExit(main())
