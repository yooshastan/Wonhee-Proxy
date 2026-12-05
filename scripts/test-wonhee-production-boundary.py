#!/usr/bin/env python3
"""Static production boundary checks + conservative dependency inventory.

Not a Java parser, reachability proof, or APK audit. Packaging CI independently
compiles the production source set and checks its merged manifest and DEX.
"""
import re
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
ANDROID = "{http://schemas.android.com/apk/res/android}"
TOOLS = "{http://schemas.android.com/tools}"
SRC = ROOT / "app/src"
MANIFEST = SRC / "releaseCandidate/AndroidManifest.xml"

def retired(name):
    return (name.startswith(("Rootlab", "RootlessNativePeer", "RootlessNativeTransport",
                             "RootlessNativeTunPump"))
            or name == "RootlessTunTestPacketRouter")

def main():
    overlay = ET.parse(MANIFEST).getroot().find("application")
    assert overlay is not None and overlay.get(ANDROID+"name") == "android.app.Application"
    active = {(node.tag, node.get(ANDROID+"name")) for node in overlay
              if node.tag in ("activity", "activity-alias", "service", "receiver", "provider")
              and node.get(TOOLS+"node") != "remove"}
    assert active == {("activity", ".NativeAppRoutingActivity"),
                      ("service", ".NativeAppRoutingService"),
                      ("receiver", ".NativeLockdownBootReceiver"),
                      ("receiver", ".NativeRecoveryMonitor")}, active
    main_app = ET.parse(SRC / "main/AndroidManifest.xml").getroot().find("application")
    removed = {(node.tag, node.get(ANDROID+"name")) for node in overlay
               if node.get(TOOLS+"node") == "remove"}
    inherited = {(node.tag, node.get(ANDROID+"name")) for node in main_app
                 if node.tag in ("activity", "activity-alias", "service", "receiver", "provider")}
    assert inherited <= removed, inherited - removed

    gradle = (ROOT / "app/build.gradle").read_text()
    for pattern in ("**/Rootlab*.java", "**/RootlessNativePeer*.java",
                    "**/RootlessNativeTransport*.java", "**/RootlessNativeTunPump*.java",
                    "**/RootlessTunTestPacketRouter.java"):
        assert pattern in gradle
    assert "**/RootlessNativeBridge.java" not in gradle
    files = {p.stem: p for kind in ("main", "debug", "releaseCandidate")
             for p in (SRC / kind / "java").rglob("*.java")}
    source = {name: p.read_text() for name, p in files.items()}
    retired_names = {name for name in files if retired(name)}
    assert not retired_names, sorted(retired_names)
    # Token-level inventory deliberately overestimates dependency closure.
    graph = {name: (set(re.findall(r"\b[A-Z][A-Za-z0-9_]*\b", data)) & files.keys()) - {name}
             for name, data in source.items()}
    roots = {"NativeAppRoutingActivity", "NativeAppRoutingService",
             "NativeLockdownBootReceiver", "NativeRecoveryMonitor", "RootlessNativeBridge"}
    reachable = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name not in reachable:
            assert name in graph, name
            reachable.add(name)
            pending.extend(graph[name] - reachable)
    # Any lexical references into retired families require review. Comments and
    # string literals can create false positives, so print rather than infer proof.
    print("Legacy manifest registrations removed:", len(inherited))
    print("Retired standalone source classes:", len(retired_names))
    print("References requiring review:", sorted(reachable & retired_names))
    print("Conservative product dependency closure:", len(reachable))
    print("Potential next retirement candidates (not a deletion list):")
    for name in sorted(files.keys() - reachable - retired_names):
        print(" ", files[name].relative_to(ROOT))
    # These explicit paths are a checked-in production compilation denylist;
    # fail if a later dependency makes one reachable. Never infer safe deletion.
    excluded = set(re.findall(r"'(com/yooshastan/wonheeproxy/[A-Za-z0-9_/]+\.java)'", gradle))
    if excluded:
        assert len(excluded) >= 140
        excluded_names = {Path(p).stem for p in excluded}
        assert excluded_names <= files.keys()
        assert not excluded_names & reachable, sorted(excluded_names & reachable)
        assert 'assets.setSrcDirs([])' in gradle
        print("Explicit common-source production exclusions:", len(excluded))
        if len(__import__("sys").argv) == 2:
            dex = Path(__import__("sys").argv[1]).read_text()
            # apkanalyzer dex packages --defined-only names, including nested classes.
            present = [p for p in excluded if re.search(r"(?<![\w.$])" +
                       re.escape(p[:-5].replace("/", ".")) + r"(?![\w.])", dex)]
            assert not present, present
            print("Explicit retired common-source DEX class absence PASS")
    for retired_file in ("NativeValidationDnsBridge", "NativeGuardProof"):
        assert retired_file not in files, retired_file + " must remain archived"
    assert "NativeEgressGuard" in reachable, "legacy journal safety must remain"
    print("Production boundary source checks PASS; APK absence requires packaging CI.")

if __name__ == "__main__":
    main()
