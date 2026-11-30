"""PhishGuard: explainable, non-fetching URL risk analysis."""
from urllib.parse import urlparse
import ipaddress
import re
from flask import Flask, request, render_template_string

app = Flask(__name__)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly"}
SUSPICIOUS_WORDS = {"login", "verify", "update", "secure", "account", "password", "wallet", "confirm"}
BRAND_WORDS = {"paypal", "microsoft", "google", "apple", "amazon", "netflix"}
PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PhishGuard</title><style>
body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:30px}main{max-width:760px;margin:auto}h1{color:#67e8f9}.card{background:#142238;padding:22px;border:1px solid #2c405b;border-radius:14px;margin:18px 0}input{width:100%;box-sizing:border-box;padding:13px;background:#091321;color:white;border:1px solid #48607d;border-radius:8px}button{margin-top:14px;padding:12px 18px;background:#0891b2;color:white;border:0;border-radius:8px;font-weight:bold}.score{font-size:42px;font-weight:bold}.low{color:#86efac}.medium{color:#fde68a}.high{color:#fca5a5}.muted{color:#9fb0c7}</style></head><body><main><h1>🛡 PhishGuard</h1><p class="muted">Explainable URL risk checker · submitted URLs are not opened</p><div class="card"><form method="post"><label>URL to inspect</label><p><input name="url" value="{{url}}" placeholder="https://example.com" required maxlength="2048"></p><button>Check URL</button></form></div>
{% if result %}<div class="card"><div class="score {{result.level}}">{{result.score}}/100</div><h2>{{result.label}}</h2><p>{{result.host}}</p><h3>Signals</h3><ul>{% for item in result.reasons %}<li>{{item}}</li>{% endfor %}</ul><p class="muted">A low score does not prove a URL is safe. Confirm the domain independently before signing in or sharing information.</p></div>{% endif %}</main></body></html>"""

def score_url(raw):
    candidate = raw.strip()
    if not re.match(r"^https?://", candidate, re.I):
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if not host or any(ch.isspace() for ch in candidate):
        raise ValueError("Enter a valid URL with a hostname.")
    score, reasons = 0, []
    def add(points, message):
        nonlocal score
        score += points
        reasons.append(message)
    if parsed.scheme != "https":
        add(15, "The URL does not use HTTPS.")
    try:
        ipaddress.ip_address(host)
        add(25, "The hostname is an IP address rather than a domain name.")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        add(20, "The hostname contains punycode, which can be used in look-alike domains.")
    if len(candidate) > 100:
        add(10, "The URL is unusually long.")
    if host in SHORTENERS:
        add(20, "The domain is a URL-shortening service, which hides the destination.")
    if sum(1 for part in host.split(".") if part) > 4:
        add(10, "The hostname has many subdomain levels.")
    if parsed.port and parsed.port not in (80, 443):
        add(10, "The URL uses a non-standard web port.")
    words = set(re.findall(r"[a-z]+", (host + " " + parsed.path + " " + parsed.query).lower()))
    if words & SUSPICIOUS_WORDS:
        add(10, "The URL contains account or verification-related terms.")
    if any(brand in host and not host.endswith(brand + ".com") and host != brand + ".com" for brand in BRAND_WORDS):
        add(20, "A familiar brand name appears in a non-matching hostname.")
    score = min(score, 100)
    level = "low" if score < 30 else ("medium" if score < 60 else "high")
    label = {"low":"Lower risk signals", "medium":"Caution — review manually", "high":"High-risk indicators"}[level]
    if not reasons:
        reasons.append("No configured heuristic signals were triggered.")
    return {"score":score, "level":level, "label":label, "host":host, "reasons":reasons}

@app.route("/", methods=["GET", "POST"])
def index():
    raw, result = "", None
    if request.method == "POST":
        raw = request.form.get("url", "")[:2048]
        try:
            result = score_url(raw)
        except ValueError as exc:
            result = {"score":100,"level":"high","label":str(exc),"host":"Invalid input","reasons":[]}
    return render_template_string(PAGE, url=raw, result=result)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
