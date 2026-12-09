# Security analysis — BrokerWatch

`checks.py` connects to an MQTT broker over its raw wire protocol (not via a
client library, so it can send packets a well-behaved client wouldn't) and
tests specific, named failure classes:

- **Anonymous access** — sends a CONNECT packet with no credentials and
  checks the CONNACK return code. A code of `0` means the broker accepted
  the connection without authentication.
- **Default credentials** — attempts a short list of widely-used default
  username/password pairs (`admin:admin`, `admin:password`, etc.) and
  reports which one succeeded, if any.

Each check returns the check name, a PASS/FAIL/ERROR result, and the exact
protocol bytes or credential pair that produced it, so a result can be
independently verified rather than trusted.

We also attempted to reproduce CVE-2021-34434 (a dynamic ACL revocation
logic flaw) against a known-vulnerable Mosquitto 2.0.11 build, using two
different trigger orderings (revoke-then-publish and publish-then-revoke)
with real persistent sessions and ACL reloads. Neither reproduced the bug
in the time available, so it is not included as a check — we are naming
this attempt rather than omitting it.
