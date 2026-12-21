"""Small self-hosted Wardriver Lite license service (Python standard library only).

Run behind an HTTPS reverse proxy. Never expose the development HTTP listener
directly to the public Internet.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST = os.environ.get("WARDRIVER_LICENSE_HOST", "127.0.0.1")
PORT = int(os.environ.get("WARDROVER_LICENSE_PORT", "8787"))
DB_PATH = Path(os.environ.get("WARDROVER_LICENSE_DB", "./wardriver-licenses.sqlite3"))
ADMIN_TOKEN = os.environ.get("WARDROVER_LICENSE_ADMIN_TOKEN", "")
KEY_PEPPER = os.environ.get("WARDROVER_LICENSE_KEY_PEPPER", "")
TOKEN_SECRET = os.environ.get("WARDROVER_LICENSE_TOKEN_SECRET", "")
MAX_BODY = 16 * 1024


def config_error() -> str | None:
    for name, value in (("WARDROVER_LICENSE_ADMIN_TOKEN", ADMIN_TOKEN),
                        ("WARDROVER_LICENSE_KEY_PEPPER", KEY_PEPPER),
                        ("WARDROVER_LICENSE_TOKEN_SECRET", TOKEN_SECRET)):
        if len(value) < 32:
            return f"{name} must be set to at least 32 random characters."
    return None


def db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
      CREATE TABLE IF NOT EXISTS licenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_hash TEXT NOT NULL UNIQUE,
        key_prefix TEXT NOT NULL,
        tier TEXT NOT NULL,
        features_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        max_activations INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'active'
      );
      CREATE TABLE IF NOT EXISTS activations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        license_id INTEGER NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        installation_hash TEXT NOT NULL,
        activated_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        UNIQUE(license_id, installation_hash)
      );
      CREATE INDEX IF NOT EXISTS idx_activations_license ON activations(license_id);
    """)
    return conn


def key_hash(key: str) -> str:
    return hmac.new(KEY_PEPPER.encode(), key.encode(), hashlib.sha256).hexdigest()


def installation_hash(installation_id: str) -> str:
    return hmac.new(KEY_PEPPER.encode(), installation_id.encode(), hashlib.sha256).hexdigest()


def license_token(license_id: int, installation: str, tier: str,
                  features: list[str], expires_at: int | None) -> str:
    payload = {"lid": license_id, "iid": installation, "tier": tier,
               "features": features, "exp": expires_at, "iat": int(time.time())}
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")
    sig = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig


def utc_string(epoch: int | None) -> str | None:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z") if epoch else None


class Handler(BaseHTTPRequestHandler):
    server_version = "WardriverLicense/1.0"

    def log_message(self, fmt: str, *args) -> None:
        # Never log request bodies, product keys, or Authorization headers.
        super().log_message(fmt, *args)

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict | None:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if size < 1 or size > MAX_BODY:
            return None
        try:
            value = json.loads(self.rfile.read(size))
            return value if isinstance(value, dict) else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def admin_ok(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + ADMIN_TOKEN
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/health":
            return self.send_json(200, {"status": "ok"})
        if path == "/admin":
            return self.admin_page()
        if path == "/admin/api/licenses":
            if not self.admin_ok():
                return self.send_json(401, {"error": "unauthorized"})
            with db() as conn:
                rows = conn.execute("""
                  SELECT l.id,l.key_prefix,l.tier,l.features_json,l.created_at,l.expires_at,
                         l.max_activations,l.status,COUNT(a.id) AS activations
                  FROM licenses l LEFT JOIN activations a ON a.license_id=l.id
                  GROUP BY l.id ORDER BY l.id DESC LIMIT 500
                """).fetchall()
            return self.send_json(200, {"licenses": [{
                "id": r["id"], "key_prefix": r["key_prefix"], "tier": r["tier"],
                "features": json.loads(r["features_json"]), "created_at": utc_string(r["created_at"]),
                "expires_at": utc_string(r["expires_at"]), "max_activations": r["max_activations"],
                "activations": r["activations"], "status": r["status"]
            } for r in rows]})
        return self.send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        body = self.read_json()
        if body is None:
            return self.send_json(400, {"error": "invalid_json_or_body_size"})
        if path == "/v1/licenses/activate":
            return self.activate(body)
        if path.startswith("/admin/api/"):
            if not self.admin_ok():
                return self.send_json(401, {"error": "unauthorized"})
            if path == "/admin/api/licenses":
                return self.create_license(body)
            match = re.fullmatch(r"/admin/api/licenses/(\d+)/revoke", path)
            if match:
                return self.revoke_license(int(match.group(1)))
        return self.send_json(404, {"error": "not_found"})

    def activate(self, body: dict) -> None:
        key = body.get("product_key")
        install = body.get("installation_id")
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,160}", key):
            return self.send_json(400, {"status": "invalid", "error": "invalid_key_format"})
        if not isinstance(install, str) or not re.fullmatch(r"[A-Fa-f0-9]{32,128}", install):
            return self.send_json(400, {"status": "invalid", "error": "invalid_installation_id"})
        digest = key_hash(key)
        device = installation_hash(install)
        now = int(time.time())
        with db() as conn:
            row = conn.execute("SELECT * FROM licenses WHERE key_hash=?", (digest,)).fetchone()
            if not row or row["status"] != "active":
                return self.send_json(403, {"status": "invalid"})
            if row["expires_at"] is not None and row["expires_at"] <= now:
                return self.send_json(410, {"status": "expired"})
            existing = conn.execute(
                "SELECT id FROM activations WHERE license_id=? AND installation_hash=?",
                (row["id"], device)).fetchone()
            count = conn.execute("SELECT COUNT(*) FROM activations WHERE license_id=?",
                                 (row["id"],)).fetchone()[0]
            if not existing and count >= row["max_activations"]:
                return self.send_json(409, {"status": "activation_limit"})
            if existing:
                conn.execute("UPDATE activations SET last_seen_at=? WHERE id=?",
                             (now, existing["id"]))
            else:
                conn.execute("INSERT INTO activations(license_id,installation_hash,activated_at,last_seen_at) VALUES(?,?,?,?)",
                             (row["id"], device, now, now))
            features = json.loads(row["features_json"])
            token = license_token(row["id"], install, row["tier"], features, row["expires_at"])
        return self.send_json(200, {
            "status": "active", "tier": row["tier"], "features": features,
            "expires_at": utc_string(row["expires_at"]), "license_token": token
        })

    def create_license(self, body: dict) -> None:
        tier = body.get("tier", "Lite")
        features = body.get("features", [])
        max_activations = body.get("max_activations", 1)
        expires_at = body.get("expires_at")
        if not isinstance(tier, str) or not re.fullmatch(r"[A-Za-z0-9 _-]{1,40}", tier):
            return self.send_json(400, {"error": "invalid_tier"})
        if not isinstance(features, list) or len(features) > 100 or any(
            not isinstance(x, str) or len(x) > 80 for x in features
        ):
            return self.send_json(400, {"error": "invalid_features"})
        if not isinstance(max_activations, int) or isinstance(max_activations, bool) or not 1 <= max_activations <= 100:
            return self.send_json(400, {"error": "max_activations_must_be_1_to_100"})
        expiry = None
        if expires_at:
            try:
                expiry = int(datetime.fromisoformat(str(expires_at).replace("Z", "+00:00")).timestamp())
            except ValueError:
                return self.send_json(400, {"error": "expires_at_must_be_iso8601"})
            if expiry <= int(time.time()):
                return self.send_json(400, {"error": "expiry_must_be_in_future"})
        # 160 bits of key entropy; plaintext is returned once and never stored.
        raw = secrets.token_hex(20).upper()
        product_key = "WL-" + "-".join(raw[i:i+5] for i in range(0, len(raw), 5))
        with db() as conn:
            cur = conn.execute("""
              INSERT INTO licenses(key_hash,key_prefix,tier,features_json,created_at,expires_at,max_activations)
              VALUES(?,?,?,?,?,?,?)
            """, (key_hash(product_key), product_key[:8], tier, json.dumps(features),
                  int(time.time()), expiry, max_activations))
            license_id = cur.lastrowid
        return self.send_json(201, {"id": license_id, "product_key": product_key,
                                    "tier": tier, "features": features,
                                    "expires_at": utc_string(expiry),
                                    "max_activations": max_activations})

    def revoke_license(self, license_id: int) -> None:
        with db() as conn:
            cur = conn.execute("UPDATE licenses SET status='revoked' WHERE id=?",
                               (license_id,))
        if cur.rowcount == 0:
            return self.send_json(404, {"error": "license_not_found"})
        return self.send_json(200, {"status": "revoked", "id": license_id})

    def admin_page(self) -> None:
        html = ADMIN_HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(html)


ADMIN_HTML = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wardriver Lite Licensing</title><style>
body{margin:0;background:#0b1220;color:#e5edf7;font:15px system-ui}main{max-width:1050px;margin:36px auto;padding:24px}
h1{color:#7dd3fc}section{background:#121e30;border:1px solid #26384f;border-radius:12px;padding:20px;margin:16px 0}
input,button{padding:10px;border-radius:7px;border:1px solid #38506d;background:#0b1728;color:#fff;margin:5px}
button{background:#075985;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid #26384f}
small{color:#9fb0c5}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#a7f3d0}
</style><main><h1>WARDRIVER LITE · LICENSE CONTROL</h1><p><small>Admin bearer token stays in this tab's memory only. Serve this page through HTTPS.</small></p>
<section><label>Admin token <input id="token" type="password" autocomplete="off" size="48"></label><button onclick="loadLicenses()">Connect / Refresh</button><span id="msg"></span></section>
<section><h2>Issue product key</h2><input id="tier" value="Professional" placeholder="Tier"><input id="features" size="44" value="network-diagnostics,reports" placeholder="Comma-separated feature IDs"><input id="max" type="number" min="1" max="100" value="1"><input id="expiry" type="datetime-local"><button onclick="createKey()">Generate key</button><pre id="created"></pre></section>
<section><h2>Issued licenses</h2><div id="list">Connect to load licenses.</div></section></main>
<script>
let token='';const el=id=>document.getElementById(id);function headers(){return {'Authorization':'Bearer '+token,'Content-Type':'application/json'}}
async function loadLicenses(){token=el('token').value;if(!token){el('msg').textContent='Enter admin token';return}
try{let r=await fetch('/admin/api/licenses',{headers:headers()});let d=await r.json();if(!r.ok)throw Error(d.error||r.status);el('msg').textContent='Connected';el('list').innerHTML='<table><tr><th>ID</th><th>Prefix</th><th>Tier</th><th>Activations</th><th>Expiry</th><th>Status</th><th></th></tr>'+d.licenses.map(x=>'<tr><td>'+x.id+'</td><td>'+x.key_prefix+'</td><td>'+x.tier+'</td><td>'+x.activations+'/'+x.max_activations+'</td><td>'+(x.expires_at||'Never')+'</td><td>'+x.status+'</td><td>'+(x.status==='active'?'<button onclick="revoke('+x.id+')">Revoke</button>':'')+'</td></tr>').join('')+'</table>'}
catch(e){el('msg').textContent='Error: '+e.message}}
async function createKey(){if(!token)token=el('token').value;let expiry=el('expiry').value;let payload={tier:el('tier').value,features:el('features').value.split(',').map(x=>x.trim()).filter(Boolean),max_activations:Number(el('max').value)};if(expiry)payload.expires_at=new Date(expiry).toISOString();
try{let r=await fetch('/admin/api/licenses',{method:'POST',headers:headers(),body:JSON.stringify(payload)});let d=await r.json();if(!r.ok)throw Error(d.error||r.status);el('created').textContent='COPY THIS KEY NOW — it is not stored in plaintext:\n'+d.product_key;loadLicenses()}catch(e){el('created').textContent='Error: '+e.message}}
async function revoke(id){if(!confirm('Revoke license #'+id+'?'))return;let r=await fetch('/admin/api/licenses/'+id+'/revoke',{method:'POST',headers:headers(),body:'{}'});let d=await r.json();if(!r.ok){el('msg').textContent=d.error||r.status;return}loadLicenses()}
</script></html>"""


def main() -> int:
    error = config_error()
    if error:
        raise SystemExit(error)
    if not DB_PATH.is_absolute():
        raise SystemExit("WARDROVER_LICENSE_DB must be an absolute path.")
    with db():
        pass
    print(f"Wardriver license service listening on {HOST}:{PORT}; database={DB_PATH}")
    print("Place behind an HTTPS reverse proxy. Do not expose this HTTP listener publicly.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    main()
