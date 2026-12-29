# Project Aegis

I built Aegis to see how much of a security investigation I could reconstruct from the logs alone. In one test, five pings produced five Suricata alerts. Zeek had a possible match for each alert, but the records left room for disagreement about what I could verify.

[Read the full report](docs/Aegis.md) · [Open the PDF](docs/Aegis.pdf)

## Inside the report

- [How I set up the lab](docs/Aegis.md#system-configuration)
- [What the sensors recorded](docs/Aegis.md#verifying-network-and-endpoint-activity)
- [How the three agents reviewed the pings](docs/Aegis.md#agent-roles-and-alert-review)
- [When the Python rules escalate an alert](docs/Aegis.md#testing-the-python-triage-rules)
- [How I tested response authorization](docs/Aegis.md#response-authorization)
- [How long the backup review took](docs/Aegis.md#timing-a-three-agent-investigation)

## Run the triage checks

From the repository root, run the [Python script](tests/triage.py) with Python 3.10 or newer.

```sh
python3 tests/triage.py
```

Compare the output with the [13 expected results](tests/results.txt). The script uses a fixed clock, synthetic inputs and the Python standard library. It runs offline and covers the triage rules only. The sensor readings and model timings came from separate runs on my lab hardware.
