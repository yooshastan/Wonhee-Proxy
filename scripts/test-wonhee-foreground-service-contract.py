#!/usr/bin/env python3
"""Check source overlays and, when supplied, the actual packaged manifest."""
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
A = "{http://schemas.android.com/apk/res/android}"
SRC = ROOT / "app/src"
SERVICE = "com.yooshastan.wonheeproxy.NativeAppRoutingService"
LOCATION = "android.permission.FOREGROUND_SERVICE_LOCATION"

def validate(path):
    root = ET.parse(path).getroot()
    permissions = {p.get(A + "name") for p in root.findall("uses-permission")}
    assert LOCATION in permissions, (path, "missing location foreground permission")
    assert "android.permission.ACCESS_BACKGROUND_LOCATION" not in permissions, path
    services = [s for s in root.findall("application/service")
                if s.get(A + "name") in (SERVICE, ".NativeAppRoutingService")]
    assert len(services) == 1, (path, "VPN service count")
    service = services[0]
    assert set(service.get(A + "foregroundServiceType", "").split("|")) == {"specialUse", "location"}, (path, "foreground types")
    assert service.get(A + "permission") == "android.permission.BIND_VPN_SERVICE", path
    assert service.get(A + "exported") == "false", path

for variant in ("debug", "releaseCandidate"):
    validate(SRC / variant / "AndroidManifest.xml")
if len(sys.argv) == 2:
    validate(Path(sys.argv[1]))
elif len(sys.argv) != 1:
    raise SystemExit("Usage: test-wonhee-foreground-service-contract.py [packaged-manifest.xml]")

source = (SRC / "debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingService.java").read_text()
assert "catch(SecurityException|IllegalArgumentException e)" in source
assert "lanForegroundRecognition=true;" in source
assert "if(lanForegroundRecognition&&!persistentSession&&!rootGuard" in source
assert "startForeground(8402,n,baseType);" in source
print("Foreground service declaration and optional LAN fallback contract PASS")
