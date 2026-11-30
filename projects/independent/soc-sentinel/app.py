"""SOC Sentinel: educational SSH authentication-log analyser."""
from collections import Counter, defaultdict
from datetime import datetime
import re
from flask import Flask, request, render_template_string

app = Flask(__name__)
MAX_BYTES = 1_000_000
IP_RE = re.compile(r"(?:from|rhost=)(\d{1,3}(?:\.\d{1,3}){3})")
FAIL_RE = re.compile(r"Failed password|authentication failure|Invalid user", re.I)
SUCCESS_RE = re.compile(r"Accepted (?:password|publickey)", re.I)
TIME_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")

SAMPLE = """Nov 30 09:12:01 server sshd[1001]: Failed password for invalid user admin from 203.0.113.20 port 5111 ssh2
Nov 30 09:12:08 server sshd[1002]: Failed password for invalid user admin from 203.0.113.20 port 5112 ssh2
Nov 30 09:12:15 server sshd[1003]: Failed password for root from 203.0.113.20 port 5113 ssh2
Nov 30 09:14:02 server sshd[1004]: Accepted publickey for analyst from 198.51.100.8 port 2200 ssh2
Nov 30 09:16:42 server sshd[1005]: Failed password for guest from 198.51.100.9 port 2222 ssh2
"""

PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC Sentinel</title>
<style>body{font:15px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:32px}main{max-width:1000px;margin:auto}h1{color:#67e8f9}.muted{color:#9fb0c7}.panel{background:#131f32;border:1px solid #26364d;border-radius:14px;padding:20px;margin:18px 0}.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{background:#1b2b42;padding:16px;border-radius:10px;min-width:140px}.num{font-size:26px;font-weight:700}textarea{width:100%;min-height:180px;background:#08111e;color:#dbeafe;border:1px solid #3b506d;border-radius:8px;padding:12px;box-sizing:border-box}button{background:#0891b2;color:white;border:0;border-radius:8px;padding:11px 18px;font-weight:700;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #2a3b52}.high{color:#fca5a5}.ok{color:#86efac}</style></head><body><main><h1>◈ SOC Sentinel</h1><p class="muted">SSH authentication log monitoring · local educational demo</p>
<div class="panel"><form method="post" enctype="multipart/form-data"><label>Upload auth.log (max 1 MB)</label><p><input type="file" name="logfile" accept=".log,.txt"></p><label>Or paste log lines</label><p><textarea name="logtext" placeholder="Paste SSH authentication log lines here...">{{ logtext }}</textarea></p><label>Failed attempts threshold <input type="number" name="threshold" min="2" max="50" value="{{ threshold }}"></label><p><button>Analyse logs</button> <a href="/" style="color:#67e8f9;margin-left:12px">Reset</a></p></form></div>
{% if analysed %}<div class="stats"><div class="stat"><div class="num">{{ total }}</div>Lines analysed</div><div class="stat"><div class="num">{{ failures }}</div>Failed events</div><div class="stat"><div class="num">{{ successes }}</div>Successful logins</div><div class="stat"><div class="num">{{ alerts|length }}</div>Alerts</div></div>
<div class="panel"><h2>Source IP summary</h2><table><tr><th>Source IP</th><th>Failures</th><th>Successes</th><th>Assessment</th></tr>{% for row in rows %}<tr><td>{{row.ip}}</td><td>{{row.fail}}</td><td>{{row.success}}</td><td class="{{'high' if row.alert else 'ok'}}">{{row.status}}</td></tr>{% endfor %}</table></div>
<div class="panel"><h2>Alerts</h2>{% if alerts %}<ul>{% for a in alerts %}<li class="high">{{a}}</li>{% endfor %}</ul>{% else %}<p class="ok">No threshold-based alerts detected.</p>{% endif %}</div>{% endif %}
<footer class="muted">SOC Sentinel · Demo data uses documentation-only IP ranges.</footer></main></body></html>"""

def analyse(text, threshold=5):
    by_ip = defaultdict(lambda: {"fail": 0, "success": 0, "last": ""})
    total = failures = successes = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        total += 1
        match = IP_RE.search(line)
        if not match:
            continue
        ip = match.group(1)
        if FAIL_RE.search(line):
            by_ip[ip]["fail"] += 1
            failures += 1
        if SUCCESS_RE.search(line):
            by_ip[ip]["success"] += 1
            successes += 1
        time_match = TIME_RE.search(line)
        if time_match:
            by_ip[ip]["last"] = time_match.group(1)
    alerts, rows = [], []
    for ip, data in sorted(by_ip.items(), key=lambda item: item[1]["fail"], reverse=True):
        alert = data["fail"] >= threshold or (data["fail"] > 0 and data["success"] > 0)
        status = "Review: repeated failures" if data["fail"] >= threshold else ("Review: failures and success" if alert else "No rule triggered")
        if alert:
            alerts.append(f"{ip}: {data['fail']} failed and {data['success']} successful event(s). Verify whether this activity is expected.")
        rows.append({"ip": ip, **data, "alert": alert, "status": status})
    return total, failures, successes, rows, alerts

@app.route("/", methods=["GET", "POST"])
def index():
    logtext, threshold, analysed = SAMPLE, 3, False
    result = (0, 0, 0, [], [])
    if request.method == "POST":
        threshold = max(2, min(50, int(request.form.get("threshold", 5))))
        upload = request.files.get("logfile")
        if upload and upload.filename:
            raw = upload.stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return "File too large (1 MB limit).", 413
            logtext = raw.decode("utf-8", errors="replace")
        else:
            logtext = request.form.get("logtext", "")[:MAX_BYTES]
        result = analyse(logtext, threshold)
        analysed = True
    return render_template_string(PAGE, logtext=logtext, threshold=threshold, analysed=analysed,
                                  total=result[0], failures=result[1], successes=result[2],
                                  rows=result[3], alerts=result[4])

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
