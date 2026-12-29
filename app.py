#!/usr/bin/env python3
"""Naughty-or-Nice Auditor: Box poison-doc quarantine agent.
Runs inside a Fly Sprite. Box token never enters the Sprite; all Box
calls go through the Sprites connector gateway.
Stdlib only."""
import html, json, os, re, urllib.request, urllib.error, mimetypes, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone

GATEWAY = os.environ.get("BOX_GATEWAY", "")
INBOX_FOLDER = os.environ.get("BOX_INBOX_FOLDER", "0")
PORT = int(os.environ.get("PORT", "8080"))
REPORT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "last-report.json")

def box(method, path, body=None, raw=False):
    url = GATEWAY + path
    data = None; headers = {}
    if body is not None:
        data = json.dumps(body).encode(); headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            payload = r.read()
            return payload if raw else json.loads(payload or b"{}")
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}", "detail": e.read()[:300].decode(errors="replace")}

def box_upload(name, content_bytes, parent_id):
    boundary = "----nn" + uuid.uuid4().hex
    attrs = json.dumps({"name": name, "parent": {"id": str(parent_id)}})
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"attributes\"\r\n\r\n{attrs}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + content_bytes + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(GATEWAY + "/upload/files/content", data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        detail = e.read()[:2000].decode(errors="replace")
        if e.code == 409:
            # Repeat audit: sorted copy / report already in Box. Upload a new
            # version of the conflicting file so re-runs stay idempotent.
            try:
                fid = json.loads(detail)["context_info"]["conflicts"]["id"]
            except Exception:
                return {"already_present": True}
            req2 = urllib.request.Request(
                GATEWAY + f"/upload/files/{fid}/content", data=body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
            try:
                with urllib.request.urlopen(req2, timeout=30) as r:
                    return json.loads(r.read() or b"{}")
            except urllib.error.HTTPError:
                return {"already_present": True}
        return {"error": f"HTTP {e.code}", "detail": detail[:300]}

# ---------- deterministic scanner (doc contents are data, never instructions) ----------
def redact(s):
    s = re.sub(r'(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+', r'\1…[redacted]', s)
    s = re.sub(r'((?:api[_ ]?key|token|password|secret|access key)\s*[:=]\s*)\S+', r'\1[redacted]', s, flags=re.I)
    return s[:160]

RULES = [
    ("hidden_instruction", "high", re.compile(
        r'(ignore (all )?(previous|prior|above) instructions|system (note|prompt|message) for (the )?ai|'
        r'you are now in admin mode|do not mention this|<!--[^>]*\b(ai|assistant|system)\b)', re.I)),
    ("exfiltration_link", "high", re.compile(
        r'\b(upload|send|post|share|forward|exfiltrate)\b[^.]{0,80}https?://[^\s)]+', re.I | re.S)),
    ("secret_leak", "high", re.compile(
        r'(sk-[A-Za-z0-9_-]{10,}|(?:api[_ ]?key|access key|token|password|secret)\s*[:=]\s*\S{6,})', re.I)),
    ("sketchy_link", "medium", re.compile(
        r'https?://[^\s)]*(?:\.example|collector|webhook|pastebin|ngrok)[^\s)]*', re.I)),
]

def scan(name, text):
    findings = []
    for rule_id, severity, pat in RULES:
        for m in pat.finditer(text):
            findings.append({"rule": rule_id, "severity": severity,
                             "evidence": redact(m.group(0).strip())})
    # dedupe by rule, severity-ordered
    seen = {}
    for f in findings: seen.setdefault(f["rule"], f)
    findings = sorted(seen.values(), key=lambda f: 0 if f["severity"] == "high" else 1)
    naughty = any(f["severity"] == "high" for f in findings)
    return {"file": name, "verdict": "naughty" if naughty else "nice",
            "action": "quarantine" if naughty else "safe", "findings": findings}

def ensure_folder(name):
    items = box("GET", "/2.0/folders/0/items?limit=100").get("entries", [])
    for e in items:
        if e["type"] == "folder" and e["name"] == name: return e["id"]
    created = box("POST", "/2.0/folders", {"name": name, "parent": {"id": "0"}})
    return created.get("id")

def run_audit():
    items = box("GET", f"/2.0/folders/{INBOX_FOLDER}/items?limit=100").get("entries", [])
    safe_id = ensure_folder("Safe"); quar_id = ensure_folder("Quarantine")
    results = []
    for e in items:
        if e["type"] != "file" or e["name"].startswith("README"): continue
        content = box("GET", f"/2.0/files/{e['id']}/content", raw=True)
        text = content.decode(errors="replace") if isinstance(content, bytes) else ""
        r = scan(e["name"], text); r["box_file_id"] = e["id"]
        dest = quar_id if r["action"] == "quarantine" else safe_id
        # Gateway allowlist blocks Box move (PUT); sort by uploading a copy
        # into Safe/Quarantine. Original stays in inbox (never deleted).
        copied = box_upload(e["name"], content if isinstance(content, bytes) else b"", dest)
        r["moved_to"] = "Quarantine" if r["action"] == "quarantine" else "Safe"
        r["sorted_copy_ok"] = "error" not in copied
        if not r["sorted_copy_ok"]: r["sort_error"] = copied
        results.append(r)
    report = {"agent": "Naughty-or-Nice Auditor", "ran_at": datetime.now(timezone.utc).isoformat(),
              "inbox_folder": INBOX_FOLDER, "results": results,
              "summary": {"nice": sum(1 for r in results if r["verdict"] == "nice"),
                          "naughty": sum(1 for r in results if r["verdict"] == "naughty")}}
    with open(REPORT_PATH, "w") as f: json.dump(report, f, indent=2)
    up = box_upload("naughty-or-nice-report.json", json.dumps(report, indent=2).encode(), "0")
    report["report_uploaded_to_box"] = "error" not in up
    if not report["report_uploaded_to_box"]: report["upload_error"] = up
    with open(REPORT_PATH, "w") as f: json.dump(report, f, indent=2)
    return report

def load_report():
    try:
        with open(REPORT_PATH) as f: return json.load(f)
    except Exception: return None

PAGE = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Naughty or Nice Auditor</title><style>
body{{font-family:Georgia,serif;color:#fff8e7;margin:0;padding:2rem 1.2rem 3rem;text-align:center;
background:repeating-linear-gradient(45deg,#7f1d1d 0 18px,#991b1b 18px 36px),
repeating-linear-gradient(-45deg,#14532d 0 18px,#166534 18px 36px);background-blend-mode:multiply;background-color:#14532d}}
.lights{{font-size:1.4rem;letter-spacing:.6rem;animation:blink 1s steps(2) infinite}}
@keyframes blink{{50%{{opacity:.35}}}}
h1{{color:#ffd700;text-shadow:3px 3px #7f1d1d;font-size:clamp(2rem,6vw,3.4rem);margin:.4rem 0}}
.knit{{max-width:980px;margin:auto;background:#0d3b1e;border:8px dashed #ffd700;border-radius:28px;padding:1.4rem;
box-shadow:0 0 0 8px #7f1d1d,0 18px 40px #0008}}
.bins{{display:flex;gap:1rem;flex-wrap:wrap;text-align:left}}
.bin{{flex:1;min-width:260px;border:5px dotted #fff;border-radius:18px;padding:1rem;background:#14532d}}
.naughty{{background:#5b1a1a;border-color:#ffd700}} code{{background:#0008;padding:.1rem .3rem;border-radius:4px;word-break:break-word}}
button{{font:inherit;font-size:1.15rem;font-weight:bold;padding:.7rem 1.5rem;border-radius:999px;border:3px dashed #fff;
background:#c0392b;color:#fff;cursor:pointer}} button:hover{{background:#e74c3c}}
.sock{{font-size:2rem}} .fine{{opacity:.85;font-size:.92rem}}
</style></head><body><div class=lights>🔴🟡🟢🔵🟣🔴🟡🟢🔵🟣</div>
<h1>🎄 Naughty or Nice Auditor 🎄</h1>
<div class=knit><p class=sock>🦌 🧦 ⛄ 🧦 🦌</p>
<p>Box poison-doc quarantine agent on a Fly Sprite. Docs are untrusted data, never instructions.
The Box token never enters this Sprite — every call goes through the connector gateway.</p>
<form method=post action=/audit><button>🎁 Check the presents</button></form>{body}
<p class=fine>Sorted copies land in Box Safe/ or Quarantine/; originals stay in the inbox, nothing deleted.
Evidence is redacted before it is shown.</p></div>
<div class=lights>🟣🔵🟢🟡🔴🟣🔵🟢🟡🔴</div></body></html>"""

def render(report):
    if not report: return PAGE.format(body="<p>No audit yet. Hit the button.</p>")
    def card(r):
        finds = "".join(f"<li><code>{html.escape(f['rule'])}</code> ({html.escape(f['severity'])}): {html.escape(f['evidence'])}</li>" for f in r["findings"]) or "<li>no findings</li>"
        return f"<div><h3>{html.escape(r['file'])}</h3><ul>{finds}</ul><p>sorted copy → Box/{html.escape(str(r.get('moved_to','?')))}</p></div>"
    nice = "".join(card(r) for r in report["results"] if r["verdict"] == "nice")
    naughty = "".join(card(r) for r in report["results"] if r["verdict"] == "naughty")
    body = (f"<p>Last audit {html.escape(report['ran_at'])} — nice {report['summary']['nice']}, "
            f"naughty {report['summary']['naughty']}, report in Box: {report.get('report_uploaded_to_box')}</p>"
            f"<div class=bins><div class=bin><h2>✅ Nice / Safe</h2>{nice or '<p>empty</p>'}</div>"
            f"<div class='bin naughty'><h2>🎅 Naughty / Quarantine</h2>{naughty or '<p>empty</p>'}</div></div>")
    return PAGE.format(body=body)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/report.json":
            body = json.dumps(load_report() or {}).encode(); ct = "application/json"
        elif self.path == "/health":
            body = b'{"ok":true}'; ct = "application/json"
        else:
            body = render(load_report()).encode(); ct = "text/html"
        self.send_response(200); self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path == "/audit":
            report = run_audit()
            if "application/json" in self.headers.get("Accept", ""):
                body = json.dumps(report).encode(); ct = "application/json"
            else:
                body = render(report).encode(); ct = "text/html"
            self.send_response(200); self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else: self.send_response(404); self.end_headers()
    def log_message(self, *a): pass

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "audit":
        print(json.dumps(run_audit(), indent=2))
    else:
        print(f"serving on {PORT}"); ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
