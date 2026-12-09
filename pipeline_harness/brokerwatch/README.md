# Harness — BrokerWatch

Runs BrokerWatch end to end against any reachable MQTT broker.

## Prerequisites
- Python 3.9+, no external dependencies.

## Run
Example against the public test broker:
Prints a JSON result to stdout. See `4_analysis_output/brokerwatch/example_run.json`
for a worked example captured against a known-vulnerable and a known-patched
Mosquitto broker.
