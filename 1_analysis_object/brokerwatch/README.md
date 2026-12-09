# Analysis object — BrokerWatch

BrokerWatch analyzes a **live MQTT broker**, reachable over TCP, rather than a
static artifact checked into this repo. No firmware image or binary is
required.

To try it against a broker you don't have to set up yourself, use the public
test broker `test.mosquitto.org` on port `1883` (unauthenticated, read the
[test broker's own usage notes](https://test.mosquitto.org/) before using it).
To test a specific CVE or misconfiguration, point it at a broker version you
control — see `3_security_analysis/brokerwatch/README.md` for which versions
our checks currently cover.
