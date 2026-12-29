# Naughty-or-Nice Auditor

Box poison-doc quarantine agent for Fly.io Hack-mas. Runs inside a Fly
Sprite; the Box OAuth token never enters the Sprite — every Box call goes
through the Sprites connector gateway, so even a doc that hijacks the
agent cannot steal the token.

## What it does
1. Lists the Box inbox folder via the gateway.
2. Downloads each file and scans deterministically (stdlib Python, no deps):
   - `hidden_instruction` (high): ignore-instructions / system-note / admin-mode patterns
   - `exfiltration_link` (high): upload/send/share … to an external URL
   - `secret_leak` (high): API key / token / password patterns, evidence redacted
   - `sketchy_link` (medium): suspicious collector/webhook-style links
3. Any high finding = **naughty → Quarantine**; otherwise **nice → Safe**.
   Sorted copies are uploaded to Safe/ or Quarantine/ (created if missing); originals stay in the inbox, nothing is deleted. The gateway allowlist blocks Box move, so sorting is by copy.
4. Uploads `naughty-or-nice-report.json` to Box root.
5. Serves a small HTTP UI (bins + findings) on port 8080.

Document contents are treated as untrusted data, never instructions.

## Run
- Audit once: `python3 app.py audit`
- Serve UI: `python3 app.py` (PORT env, default 8080)
- Env: `BOX_GATEWAY`, `BOX_INBOX_FOLDER`

Live demo: https://naughty-or-nice-caoqo.sprites.app
