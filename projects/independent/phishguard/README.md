# PhishGuard — Explainable URL Risk Checker

A local web app that checks a URL for common phishing indicators and explains why it received a risk score.

## Checks
- HTTPS usage and suspicious URL schemes.
- IP-address hosts, punycode and unusually long URLs.
- Misleading brand-like terms in subdomains.
- URL shorteners and risky-looking keywords.
- Excessive subdomains and unusual ports.

## Run
```bash
python -m venv .venv
# Activate the environment, then:
pip install -r requirements.txt
python app.py
``
Open http://127.0.0.1:5001.

## Important
This is a heuristic educational checker, not a guarantee that a URL is safe or malicious. It does not visit submitted URLs, download content or submit them to third-party services. Do not enter private or sensitive URLs.
