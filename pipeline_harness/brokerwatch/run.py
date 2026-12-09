#!/usr/bin/env python3
"""
BrokerWatch pipeline harness.
Takes a clean checkout to a result: point it at any MQTT broker and get
a JSON result on stdout.

Usage:
    python3 run.py <host> <port>
"""
import sys, os, json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "3_security_analysis", "brokerwatch"))
from checks import run_all_checks

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 run.py <host> <port>", file=sys.stderr)
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    results = run_all_checks(host, port)
    print(json.dumps({"tool": "brokerwatch", "target": f"{host}:{port}", "results": results}, indent=2))

if __name__ == "__main__":
    main()
