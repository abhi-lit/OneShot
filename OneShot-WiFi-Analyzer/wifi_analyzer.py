#!/usr/bin/env python3
"""Passive Wi-Fi survey using iw. No association, authentication or WPS attempts."""
import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

def channel_for(freq):
    if freq == 2484: return 14
    if 2412 <= freq <= 2472: return (freq - 2407) // 5
    if 5000 <= freq < 5900: return (freq - 5000) // 5
    if 5955 <= freq <= 7115: return (freq - 5950) // 5
    return None

def parse_scan(output):
    networks = []
    current = None
    for line in output.splitlines():
        match = re.match(r"^BSS ([0-9a-fA-F:]{17})\b", line.strip())
        if match:
            if current: networks.append(current)
            current = {"bssid": match.group(1).lower(), "ssid": "<hidden>", "signal_dbm": None,
                       "frequency_mhz": None, "channel": None, "security": "Open/unknown"}
            continue
        if current is None: continue
        stripped = line.strip()
        if stripped.startswith("SSID:"):
            current["ssid"] = stripped[5:].strip() or "<hidden>"
        elif stripped.startswith("signal:"):
            found = re.search(r"(-?\d+(?:\.\d+)?)", stripped[7:])
            if found: current["signal_dbm"] = float(found.group(1))
        elif stripped.startswith("freq:"):
            found = re.search(r"\d+", stripped[5:])
            if found:
                current["frequency_mhz"] = int(found.group())
                current["channel"] = channel_for(current["frequency_mhz"])
        elif stripped.startswith("RSN:"):
            current["security"] = "WPA2/WPA3 (RSN)"
        elif stripped.startswith("WPA:") and current["security"] == "Open/unknown":
            current["security"] = "WPA"
        elif "Authentication suites:" in stripped and "SAE" in stripped:
            current["security"] = "WPA3-capable (SAE)"
        elif stripped.startswith("Privacy:") and current["security"] == "Open/unknown":
            current["security"] = "Protected (unspecified)"
    if current: networks.append(current)
    return sorted(networks, key=lambda n: (n["signal_dbm"] is None, -(n["signal_dbm"] or -999)))

def scan(interface, timeout):
    if not shutil.which("iw"):
        raise RuntimeError("'iw' is missing. Install it using your system package manager.")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", interface):
        raise ValueError("Invalid interface name")
    cmd = ["iw", "dev", interface, "scan"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Scan timed out") from exc
    if result.returncode:
        raise RuntimeError((result.stderr or "Scan failed").strip())
    return parse_scan(result.stdout)

def main():
    parser = argparse.ArgumentParser(description="Passive Wi-Fi survey for networks you are permitted to inspect")
    parser.add_argument("-i", "--interface", default="wlan0")
    parser.add_argument("--input", help="Parse a saved 'iw dev INTERFACE scan' text output instead of scanning")
    parser.add_argument("--format", choices=["table", "json", "csv"], default="table")
    parser.add_argument("--output", help="Optional output file")
    parser.add_argument("--timeout", type=int, default=25)
    args = parser.parse_args()
    try:
        if args.input:
            with open(args.input, encoding="utf-8", errors="replace") as source:
                networks = parse_scan(source.read())
        else:
            networks = scan(args.interface, args.timeout)
        if args.format == "json":
            rendered = json.dumps({"scanned_at": datetime.now(timezone.utc).isoformat(),
                                   "networks": networks}, indent=2, ensure_ascii=False)
        elif args.format == "csv":
            import io
            buffer = io.StringIO()
            writer = csv.DictWriter(buffer, fieldnames=["ssid", "bssid", "signal_dbm", "frequency_mhz", "channel", "security"])
            writer.writeheader()
            writer.writerows(networks)
            rendered = buffer.getvalue()
        else:
            rendered = "SSID | BSSID | SIGNAL(dBm) | MHz | CH | SECURITY\n" + "-" * 90 + "\n"
            rendered += "\n".join(f'{n["ssid"][:32]} | {n["bssid"]} | {n["signal_dbm"]} | {n["frequency_mhz"]} | {n["channel"]} | {n["security"]}' for n in networks)
            rendered += f"\nTotal access points: {len(networks)}"
        if args.output:
            with open(args.output, "w", encoding="utf-8") as target: target.write(rendered + "\n")
            print(f"Saved to {args.output}")
        else:
            print(rendered)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
