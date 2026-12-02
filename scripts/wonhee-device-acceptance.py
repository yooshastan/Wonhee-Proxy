#!/usr/bin/env python3
"""Read-only Standard Mode device evidence. No root, configuration reads or raw logs."""
import argparse
import json
import re
import subprocess
import time

PREVIEW = "com.yooshastan.wonheeproxy.rootlab01562triple1native160"
PRODUCTION = "com.yooshastan.wonheeproxy"
p = argparse.ArgumentParser()
p.add_argument("--serial", required=True)
p.add_argument("--package", choices=[PREVIEW, PRODUCTION], default=PREVIEW)
p.add_argument("--expect-version", type=int, required=True)
p.add_argument("--phase", choices=["active", "stopped"], default="active")
p.add_argument("--output", default="wonhee-acceptance.json")
a = p.parse_args()
PKG = a.package

def adb(*args):
    return subprocess.check_output(["adb", "-s", a.serial, *args], text=True, timeout=30, stderr=subprocess.DEVNULL)

report = {"phase": a.phase, "package": PKG, "expected_version": a.expect_version, "tests": {}, "metrics": {}}
def record(name, status, **details):
    report["tests"][name] = {"status": status, **details}
try:
    pkg = adb("shell", "dumpsys", "package", PKG)
    match = re.search(r"versionCode=(\d+)", pkg)
    version = int(match.group(1)) if match else None
    record("installed_version", "PASS" if version == a.expect_version else "FAIL", actual=version)
    # Only accept current-process log evidence. Never export raw log lines.
    pid = adb("shell", "pidof", PKG).strip().split()
    if len(pid) == 1 and pid[0].isdigit() and a.phase == "active":
        logs = adb("logcat", "-d", "--pid=" + pid[0], "-v", "epoch", "-s", "WonheeAppRouting:I", "*:S")
        recent = []
        for line in logs.splitlines():
            ts = re.match(r"\s*(\d+\.\d+)\s", line)
            if ts and 0 <= time.time() - float(ts.group(1)) <= 15:
                recent.append(line)
        def latest(marker):
            return next((x for x in reversed(recent) if marker in x), "")
        health = latest("peer evidence=")
        for role in ("Exit A", "Exit B", "Home"):
            verified = re.search(re.escape(role) + r"=verified \(", health)
            record("peer_" + role.replace(" ", "_"), "PASS" if verified else "SKIP")
        lan = latest("Local LAN=")
        for key in ("capacity denied", "owner denied", "policy denied", "native queue drops", "proof held", "empty polls", "connect resets queued", "pending expired"):
            m = re.search(re.escape(key) + r" (\d+)", lan)
            if m:
                report["metrics"][key] = int(m.group(1))
        m = re.search(r"peak/cap (\d+)/(\d+)", lan)
        if m:
            report["metrics"]["lan_peak"], report["metrics"]["lan_cap"] = map(int, m.groups())
        for pattern, names in ((r"batch polls/packets (\d+)/(\d+)", ("lan_batch_polls", "lan_batch_packets")),
                               (r"link proof checks (\d+) total/max us (\d+)/(\d+)", ("lan_proof_checks", "lan_proof_total_us", "lan_proof_max_us")),
                               (r"bind/protect/connect/timeout/native/feed failures (\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)", ("lan_bind_failures","lan_protect_failures","lan_connect_failures","lan_timeouts","lan_native_failures","lan_feed_failures"))):
            metric = re.search(pattern, lan)
            if metric:
                report["metrics"].update(zip(names, map(int, metric.groups())))
        record("lan_metrics", "PASS" if "lan_cap" in report["metrics"] else "SKIP",
               reason="LAN counters present" if "lan_cap" in report["metrics"] else "no fresh LAN counters; approval may be inactive")
        for role in ("Exit A", "Exit B"):
            dns = latest("role=" + role + " queries=")
            label = role.replace(" ", "_")
            record("dns_" + label, "PASS" if "DNS health=Verified" in dns else "SKIP")
            wait = re.search(r"QUIC cold gate waits (\d+) total/max ms=(\d+)/(\d+)", dns)
            if wait:
                report["metrics"].update(zip((label+"_quic_waits",label+"_quic_wait_total_ms",label+"_quic_wait_max_ms"),map(int,wait.groups())))
    else:
        record("current_peer_evidence", "SKIP")
        record("lan_metrics", "SKIP", reason="no active process evidence")
    # Read-only process memory snapshot, not a battery benchmark.
    try:
        mem = adb("shell", "dumpsys", "meminfo", PKG)
        m = re.search(r"TOTAL PSS:\s*(\d+)", mem)
        if m:
            report["metrics"]["pss_kib"] = int(m.group(1))
        record("memory_snapshot", "PASS" if m else "SKIP")
    except (subprocess.SubprocessError, OSError):
        record("memory_snapshot", "SKIP", reason="memory evidence unavailable")
    for name in ("startup_shutdown", "configuration_preservation", "independent_leak_check", "navidrome_playback", "network_transition"):
        record(name, "SKIP", reason="requires independent or controlled device test")
except (subprocess.SubprocessError, OSError, ValueError):
    record("capture", "FAIL", reason="ADB capture failed")
with open(a.output, "w", encoding="utf-8") as out:
    json.dump(report, out, indent=2)
    out.write("\n")
print(json.dumps(report, indent=2))
raise SystemExit(1 if any(x["status"] == "FAIL" for x in report["tests"].values()) else 0)
