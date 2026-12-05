#!/usr/bin/env python3
"""Check source overlays and, when supplied, the actual packaged manifest."""
import sys
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
A = "{http://schemas.android.com/apk/res/android}"
SRC = ROOT / "app/src"
SERVICE = "com.yooshastan.wonheeproxy.NativeAppRoutingService"
LOCATION = "android.permission.FOREGROUND_SERVICE_LOCATION"

EXPECTED_MASK = 0x40000008
TYPE_MASKS = {"specialUse": 0x40000000, "location": 0x8}

def foreground_mask(value):
    mask = 0
    for token in value.split("|"):
        token = token.strip()
        if token in TYPE_MASKS:
            mask |= TYPE_MASKS[token]
        elif re.fullmatch(r"0[xX][0-9a-fA-F]+", token):
            mask |= int(token, 16)
        elif re.fullmatch(r"[0-9]+", token):
            mask |= int(token, 10)
        else:
            raise ValueError("Unknown foreground service type: " + repr(token))
    return mask

def validate_binary_tree(path):
    # aapt xmltree exposes the actual compiled integer, independent of
    # apkanalyzer's XML rendering. Match attributes only within the service.
    stack = []
    matching = []
    for line in path.read_text().splitlines():
        element = re.match(r"^(\s*)E: (\S+)", line)
        if element:
            indent = len(element.group(1))
            while stack and stack[-1][0] >= indent:
                stack.pop()
            attrs = {}
            if element.group(2) == "service" and stack and stack[-1][1] == "application":
                matching.append(attrs)
            stack.append((indent, element.group(2), attrs))
            continue
        attr = re.match(r"^\s*A: android:(\w+)\([^)]*\)=(.*)$", line)
        if attr and stack:
            stack[-1][2][attr.group(1)] = attr.group(2)
    services = [a for a in matching if a.get("name", "").startswith('"'+SERVICE+'"')
                or a.get("name", "").startswith('".NativeAppRoutingService"')]
    assert len(services) == 1, (path, "compiled VPN service count", len(services))
    raw = services[0].get("foregroundServiceType", "")
    match = re.fullmatch(r"\(type 0x[0-9a-fA-F]+\)\s*(0x[0-9a-fA-F]+|[0-9]+)\s*", raw)
    assert match is not None, (path, "unrecognized compiled foreground mask", raw)
    mask = foreground_mask(match.group(1))
    print("Compiled VPN foreground mask:", hex(mask), flush=True)
    assert mask == EXPECTED_MASK, (path, "wrong compiled foreground mask", hex(mask))

# Regression fixtures include both renderer formats and the exact RC5.4 mask.
for value in ("specialUse|location", "location|specialUse", "0x40000008", "1073741832"):
    assert foreground_mask(value) == EXPECTED_MASK
for value in ("specialUse", "0x40000000", "0x40000009", "location"):
    assert foreground_mask(value) != EXPECTED_MASK

def validate(path):
    root = ET.parse(path).getroot()
    permissions = {p.get(A + "name") for p in root.findall("uses-permission")}
    assert LOCATION in permissions, (path, "missing location foreground permission")
    assert "android.permission.ACCESS_BACKGROUND_LOCATION" not in permissions, path
    services = [s for s in root.findall("application/service")
                if s.get(A + "name") in (SERVICE, ".NativeAppRoutingService")]
    assert len(services) == 1, (path, "VPN service count")
    service = services[0]
    raw = service.get(A + "foregroundServiceType", "")
    print("VPN foreground declaration:", path, repr(raw), flush=True)
    assert foreground_mask(raw) == EXPECTED_MASK, (path, "foreground types", raw)
    assert service.get(A + "permission") == "android.permission.BIND_VPN_SERVICE", path
    assert service.get(A + "exported") == "false", path

for variant in ("debug", "releaseCandidate"):
    validate(SRC / variant / "AndroidManifest.xml")
if len(sys.argv) == 3:
    validate_binary_tree(Path(sys.argv[2]))
    validate(Path(sys.argv[1]))
elif len(sys.argv) != 1:
    raise SystemExit("Usage: test-wonhee-foreground-service-contract.py [packaged-manifest.xml aapt-xmltree.txt]")

source = (SRC / "debug/java/com/yooshastan/wonheeproxy/NativeAppRoutingService.java").read_text()
assert "catch(SecurityException|IllegalArgumentException e)" in source
assert "lanForegroundRecognition=true;" in source
assert "if(lanForegroundRecognition&&!persistentSession&&!rootGuard" in source
assert "startForeground(8402,n,baseType);" in source
print("Foreground service declaration and optional LAN fallback contract PASS")
