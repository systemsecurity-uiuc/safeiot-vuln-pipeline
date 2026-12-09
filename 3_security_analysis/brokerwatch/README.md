# Security analysis — BrokerWatch

`checks.py` connects to an MQTT broker over its raw wire protocol (not via a
client library, so it can send packets a well-behaved client wouldn't) and
tests specific, named failure classes:

- **Anonymous access** — sends a CONNECT packet and checks the CONNACK
  return code. A code of `0` means the broker accepted the connection
  without credentials.

Each check returns the check name, a PASS/FAIL/ERROR result, and the exact
protocol bytes that produced it, so a result can be independently verified
rather than trusted.
