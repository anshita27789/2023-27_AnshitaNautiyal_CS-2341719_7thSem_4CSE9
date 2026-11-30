# SOC Sentinel — Authentication Log Monitor

A small SOC-style dashboard that parses Linux SSH authentication logs, flags repeated failed logins and highlights successful access after failures.

## Features
- Upload a standard SSH auth log or analyse the included sample.
- Group failed attempts by source IP.
- Configurable threshold for repeated failures.
- Highlight successful logins from IPs that also generated failures.
- Summary cards and an alert table.

## Run locally
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
``
Open http://127.0.0.1:5000.

## Notes
This is a lightweight educational log-analysis demo, not a replacement for a SIEM. It analyses the uploaded text in memory and does not retain log files.
