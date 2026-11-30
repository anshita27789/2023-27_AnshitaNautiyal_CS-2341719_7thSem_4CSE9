# OSINT Toolkit — Domain & IP Footprint

A command-line helper for collecting basic, publicly available domain and IP registration/network metadata.

## Features
- Domain A and AAAA resolution.
- MX and NS record lookup (requires dnspython).
- RDAP registration summary via the public rdap.org bootstrap service.
- IP reverse DNS lookup.
- JSON output option for evidence notes.

## Run
```bash
python -m venv .venv
# Activate the environment
pip install -r requirements.txt
python osint_tool.py example.com
python osint_tool.py 8.8.8.8 --json
``

## Responsible use
Use only for lawful, authorised research. This tool performs basic DNS/RDAP lookups only; it does not scan ports, exploit systems, bypass access controls or collect private information. Public registration data can be incomplete or privacy-redacted.
