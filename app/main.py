from __future__ import annotations

import asyncio
import json
import secrets
import time
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from app.config import ALLOWED_TARGET_ENVS, TIERS, load_settings
from app.db import Database
from app.emailer import send_api_key_email
from app.security import (
    ClaimCipher,
    SlidingWindowRateLimiter,
    mint_api_key,
    sha256_bytes,
    sha256_text,
    verify_bearer_or_header_secret,
    verify_lemon_signature,
    verify_stripe_signature,
)
from app.spirv_engine import (
    MAX_ARCHIVE_BYTES,
    MAX_SPV_BYTES,
    audit_spv_bytes,
    extract_spirv_from_archive,
    probe_tools,
    render_html,
    render_sarif,
)

APP_VERSION = "3.1.0"
MAX_WEBHOOK_BYTES = 2 * 1024 * 1024

settings = load_settings()
db = Database(settings.database_url)
rate_limiter = SlidingWindowRateLimiter(window_sec=60.0)
start_mono = time.monotonic()
tools_info: dict[str, str] = {}
claim_cipher: ClaimCipher | None = None


LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exocortex SPIR-V CI/CD Security Gateway</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --ok:#22c55e; --err:#ef4444; --acc:#3b82f6; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; max-width:1120px; margin-inline:auto; }
  h1 { margin:0 0 8px 0; font-size:24px; }
  h2 { margin:0 0 10px 0; font-size:16px; color:#93c5fd; }
  .muted { color:var(--muted); font-size:13px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; margin:20px 0; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; }
  .price { font-size:28px; font-weight:700; margin:8px 0; }
  input, select { width:100%; background:#0b1220; color:var(--fg); border:1px solid #374151; border-radius:6px; padding:9px 10px; margin-top:8px; font-size:13px; }
  button { background:var(--acc); color:#fff; border:none; border-radius:6px; padding:9px 14px; font-weight:600; font-size:13px; cursor:pointer; margin-top:10px; }
  button.sec { background:#1f2937; border:1px solid #374151; }
  pre { background:#060911; border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; max-height:280px; font-size:12px; white-space:pre-wrap; word-break:break-word; }
</style>
</head>
<body>
  <div class="card">
    <h1>Exocortex SPIR-V / Vulkan CFG Audit API</h1>
    <div class="muted">Automated binary shader (.spv) and Android package (.apk/.zip) validation for CI/CD pipelines. Outputs GitHub-ready SARIF 2.1.0 and HTML reports.</div>
    <div class="muted" id="healthText" style="margin-top:6px;">Checking service status...</div>
  </div>

  <div class="card" style="margin-top:16px;">
    <h2>Automated Checkout</h2>
    <input id="buyerEmail" type="email" placeholder="Work email for API key delivery (optional for Stripe)">
    <div class="grid" id="plansGrid"></div>
    <div class="muted" id="checkoutMsg"></div>
  </div>

  <div class="card" style="margin-top:16px;">
    <h2>Authenticated Audit Console</h2>
    <div class="grid" style="margin:8px 0;">
      <div><input id="apiKeyInput" type="password" placeholder="X-API-Key (exocortex_spv_...)"></div>
      <div>
        <select id="envSelect">
          <option value="vulkan1.3">vulkan1.3</option>
          <option value="vulkan1.4">vulkan1.4</option>
          <option value="vulkan1.2">vulkan1.2</option>
          <option value="spv1.6">spv1.6</option>
        </select>
      </div>
      <div><input id="fileInput" type="file" accept=".spv,.apk,.zip"></div>
    </div>
    <button onclick="runAudit()">Upload &amp; Validate</button>
    <button class="sec" onclick="downloadLatest('sarif')" id="btnSarif" disabled>Download SARIF</button>
    <button class="sec" onclick="downloadLatest('html')" id="btnHtml" disabled>Download HTML</button>
    <pre id="auditOut">Ready.</pre>
  </div>

<script>
let lastSarifUrl = '';
let lastHtmlUrl = '';

async function init() {
  const h = await (await fetch('/health')).json();
  document.getElementById('healthText').textContent =
    'ONLINE v' + h.version + ' | DB: ' + h.db_backend + ' | spirv-val: ' + h.spirv_val_sha256.slice(0, 16);

  const plans = await (await fetch('/v1/plans')).json();
  const grid = document.getElementById('plansGrid');
  for (const p of plans.tiers) {
    const box = document.createElement('div');
    box.className = 'card';
    const title = document.createElement('h2');
    title.textContent = p.name;
    const price = document.createElement('div');
    price.className = 'price';
    price.textContent = '$' + (p.price_cents / 100).toFixed(0);
    const desc = document.createElement('div');
    desc.className = 'muted';
    desc.textContent = p.description;
    box.appendChild(title);
    box.appendChild(price);
    box.appendChild(desc);

    if (p.stripe_enabled) {
      const b = document.createElement('button');
      b.textContent = 'Buy with Stripe';
      b.onclick = () => startStripe(p.id);
      box.appendChild(b);
    }
    if (p.lemon_checkout_url) {
      const a = document.createElement('a');
      a.href = p.lemon_checkout_url;
      a.style.marginLeft = '8px';
      const b2 = document.createElement('button');
      b2.className = 'sec';
      b2.textContent = 'Buy via Lemon Squeezy';
      a.appendChild(b2);
      box.appendChild(a);
    }
    if (!p.stripe_enabled && !p.lemon_checkout_url) {
      const na = document.createElement('div');
      na.className = 'muted';
      na.style.marginTop = '10px';
      na.textContent = 'Configure STRIPE_* or LEMON_* env vars to enable checkout.';
      box.appendChild(na);
    }
    grid.appendChild(box);
  }
}

async function startStripe(tier) {
  const msg = document.getElementById('checkoutMsg');
  msg.textContent = 'Creating Stripe Checkout session...';
  const email = document.getElementById('buyerEmail').value.trim();
  const r = await fetch('/v1/checkout/stripe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tier, customer_email: email || null })
  });
  const data = await r.json();
  if (r.ok && data.checkout_url) {
    window.location.href = data.checkout_url;
  } else {
    msg.textContent = 'Checkout error: ' + (data.detail || r.status);
  }
}

async function runAudit() {
  const key = document.getElementById('apiKeyInput').value.trim();
  const files = document.getElementById('fileInput').files;
  const out = document.getElementById('auditOut');
  if (!key || !files.length) {
    out.textContent = 'Provide API key and select a .spv, .apk, or .zip file.';
    return;
  }
  const f = files[0];
  const isArc = f.name.toLowerCase().endsWith('.apk') || f.name.toLowerCase().endsWith('.zip');
  const url = isArc ? '/v1/audit/archive' : '/v1/audit';
  const r = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-API-Key': key,
      'X-Artifact-Name': f.name,
      'X-Target-Env': document.getElementById('envSelect').value
    },
    body: await f.arrayBuffer()
  });
  const txt = await r.text();
  out.textContent = txt;
  if (r.ok) {
    const j = JSON.parse(txt);
    lastSarifUrl = j.sarif_url || '';
    lastHtmlUrl = j.html_url || '';
    document.getElementById('btnSarif').disabled = !lastSarifUrl;
    document.getElementById('btnHtml').disabled = !lastHtmlUrl;
  }
}

async function downloadLatest(kind) {
  const key = document.getElementById('apiKeyInput').value.trim();
  const url = kind === 'sarif' ? lastSarifUrl : lastHtmlUrl;
  if (!key || !url) return;
  const r = await fetch(url, { headers: { 'X-API-Key': key } });
  if (!r.ok) {
    document.getElementById('auditOut').textContent = 'Download error HTTP ' + r.status;
    return;
  }
  const blob = await r.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = kind === 'sarif' ? 'exocortex-spirv.sarif.json' : 'exocortex-spirv-report.html';
  a.click();
  URL.revokeObjectURL(a.href);
}

init();
</script>
</body>
</html>
"""

SUCCESS_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Order Confirmed - Exocortex SPIR-V API</title>
<style>
  body { margin:0; padding:24px; background:#090d16; color:#e5e7eb; font-family:system-ui,-apple-system,sans-serif; max-width:760px; margin-inline:auto; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:10px; padding:20px; }
  input { width:100%; background:#0b1220; color:#e5e7eb; border:1px solid #374151; border-radius:6px; padding:10px; margin:8px 0; }
  button { background:#3b82f6; color:#fff; border:none; border-radius:6px; padding:10px 16px; font-weight:600; cursor:pointer; }
  pre { background:#060911; border:1px solid #1f2937; border-radius:6px; padding:12px; overflow:auto; white-space:pre-wrap; word-break:break-all; }
</style>
</head>
<body>
  <div class="card">
    <h1>Payment Received</h1>
    <p>Click below to reveal your API key once. Save it immediately in your GitHub Actions secrets as <code>EXOCORTEX_SPIRV_API_KEY</code>.</p>
    <input id="emailField" type="email" placeholder="Purchase email (required for Lemon Squeezy orders)" style="display:none;">
    <button onclick="claim()">Reveal One-Time API Key</button>
    <pre id="out">Waiting for user confirmation...</pre>
  </div>
<script>
const params = new URLSearchParams(window.location.search);
const sessionId = params.get('session_id');
const orderId = params.get('order_id');
const externalId = sessionId ? ('stripe_' + sessionId) : (orderId ? ('ls_' + orderId) : '');
if (orderId) document.getElementById('emailField').style.display = 'block';

async function claim() {
  const out = document.getElementById('out');
  if (!externalId) {
    out.textContent = 'Missing session_id or order_id parameter.';
    return;
  }
  const email = document.getElementById('emailField').value.trim();
  const r = await fetch('/v1/checkout/claim', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ external_order_id: externalId, email: email || null })
  });
  out.textContent = await r.text();
}
</script>
</body>
</html>
"""


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global tools_info, claim_cipher
    tools_info = probe_tools()
    claim_cipher = ClaimCipher(settings.claim_encryption_key)
    db.init_schema()
    yield


app = FastAPI(title="Exocortex SPIR-V SaaS Gateway", version=APP_VERSION, lifespan=lifespan)


class CheckoutRequest(BaseModel):
    tier: str
    customer_email: str | None = None


class ClaimRequest(BaseModel):
    external_order_id: str
    email: str | None = None


class TopUpRequest(BaseModel):
    units: int


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(bucket: str, limit: int) -> None:
    allowed, retry_after = rate_limiter.allow(bucket, limit)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )


async def _read_body_limited(request: Request, max_bytes: int) -> bytes:
    cl_header = request.headers.get("content-length")
    if cl_header:
        try:
            if int(cl_header) > max_bytes:
                raise HTTPException(status_code=413, detail=f"Payload exceeds {max_bytes} bytes")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header") from exc

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise HTTPException(status_code=413, detail=f"Payload exceeds {max_bytes} bytes")
    if not buf:
        raise HTTPException(status_code=400, detail="Empty request body")
    return bytes(buf)


def _extract_api_key(request: Request) -> str:
    k = request.headers.get("x-api-key", "").strip()
    if k:
        return k
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _authenticate_api_key_sync(raw_key: str) -> dict[str, Any]:
    if not raw_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    kh = sha256_text(raw_key)
    with db.tx() as t:
        row = t.fetchone(
            "SELECT key_id, label, key_prefix, quota_limit, quota_used, revoked FROM api_keys WHERE key_hash = ?",
            (kh,),
        )
    if not row or int(row["revoked"]) != 0:
        raise HTTPException(status_code=401, detail="Invalid or revoked API key")
    _enforce_rate_limit(f"key:{row['key_id']}", settings.rate_limit_audit_per_min)
    return row


def _require_admin(request: Request) -> None:
    if not settings.admin_token:
        raise HTTPException(status_code=503, detail="ADMIN_TOKEN not configured")
    provided = request.headers.get("x-admin-token")
    if not provided:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    if not verify_bearer_or_header_secret(provided, settings.admin_token):
        raise HTTPException(status_code=401, detail="Unauthorized admin access")


def _validate_target_env(request: Request) -> str:
    env = request.headers.get("x-target-env", settings.default_target_env).strip()
    if env not in ALLOWED_TARGET_ENVS:
        raise HTTPException(status_code=400, detail=f"Unsupported X-Target-Env: {env}")
    return env


def _consume_quota_sync(key_id: int, units: int) -> int:
    with db.tx() as t:
        cur = t.execute(
            "UPDATE api_keys SET quota_used = quota_used + ? WHERE key_id = ? AND revoked = 0 AND (quota_used + ?) <= quota_limit",
            (units, key_id, units),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=429, detail=f"Insufficient API quota for {units} audit unit(s)")
        krow = t.fetchone(
            "SELECT quota_limit, quota_used FROM api_keys WHERE key_id = ?",
            (key_id,),
        )
        return max(0, int(krow["quota_limit"]) - int(krow["quota_used"])) if krow else 0


def _fulfill_paid_order_tx(
    provider: str,
    event_id: str,
    event_type: str,
    payload_sha: str,
    external_order_id: str,
    payment_intent_id: str,
    customer_email: str,
    tier: str,
    amount_cents: int,
    currency: str,
) -> dict[str, Any]:
    assert claim_cipher is not None
    now = int(time.time())
    tier_cfg = TIERS[tier]
    quota = int(tier_cfg["quota"])
    raw_key, key_prefix, key_hash = mint_api_key()
    ciphertext = claim_cipher.encrypt(raw_key)
    order_code = f"EXO-{time.strftime('%Y%m%d%H%M%S', time.gmtime(now))}-{secrets.token_hex(3).upper()}"

    with db.tx() as t:
        ev_inserted = t.fetchone(
            """
            INSERT INTO webhook_events (
                provider, event_id, event_type, payload_sha256, received_utc, processing_status, note
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (provider, event_id) DO NOTHING
            RETURNING event_id
            """,
            (provider, event_id, event_type, payload_sha, now, "PROCESSED", external_order_id),
        )
        if ev_inserted is None:
            return {"status": "duplicate", "external_order_id": external_order_id}

        existing = t.fetchone(
            "SELECT order_id, order_code FROM orders WHERE external_order_id = ?",
            (external_order_id,),
        )
        if existing is not None:
            return {"status": "duplicate_order", "order_code": existing["order_code"]}

        key_row = t.fetchone(
            """
            INSERT INTO api_keys (label, key_prefix, key_hash, quota_limit, quota_used, created_utc, revoked)
            VALUES (?, ?, ?, ?, 0, ?, 0)
            RETURNING key_id
            """,
            (f"{provider}:{customer_email[:40] or 'buyer'}:{tier}", key_prefix, key_hash, quota, now),
        )
        assert key_row is not None
        key_id = int(key_row["key_id"])

        ord_row = t.fetchone(
            """
            INSERT INTO orders (
                order_code, provider, external_order_id, payment_intent_id, customer_email,
                tier, amount_cents, currency, quota_granted, key_id, key_prefix,
                payment_status, claim_ciphertext, claim_expires_utc, email_status,
                created_utc, updated_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING order_id
            """,
            (
                order_code,
                provider,
                external_order_id,
                payment_intent_id,
                customer_email.lower().strip(),
                tier,
                int(amount_cents),
                currency.lower(),
                quota,
                key_id,
                key_prefix,
                "PAID",
                ciphertext,
                now + settings.claim_ttl_seconds,
                "PENDING",
                now,
                now,
            ),
        )
        assert ord_row is not None
        order_id = int(ord_row["order_id"])
        t.execute("UPDATE api_keys SET order_id = ? WHERE key_id = ?", (order_id, key_id))

    email_status = send_api_key_email(settings, customer_email, order_code, tier, quota, raw_key)
    with db.tx() as t:
        t.execute(
            "UPDATE orders SET email_status = ?, updated_utc = ? WHERE order_id = ?",
            (email_status, int(time.time()), order_id),
        )

    return {
        "status": "fulfilled",
        "order_id": order_id,
        "order_code": order_code,
        "key_prefix": key_prefix,
        "quota": quota,
        "email_status": email_status,
    }


def _record_rejected_webhook_tx(
    provider: str,
    event_id: str,
    event_type: str,
    payload_sha: str,
    note: str,
) -> None:
    with db.tx() as t:
        t.execute(
            """
            INSERT INTO webhook_events (
                provider, event_id, event_type, payload_sha256, received_utc, processing_status, note
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (provider, event_id) DO NOTHING
            """,
            (provider, event_id, event_type, payload_sha, int(time.time()), "REJECTED_AMOUNT_MISMATCH", note),
        )


def _refund_order_tx(
    provider: str,
    event_id: str,
    event_type: str,
    payload_sha: str,
    external_order_id: str | None = None,
    payment_intent_id: str | None = None,
) -> dict[str, Any]:
    now = int(time.time())
    with db.tx() as t:
        ev_inserted = t.fetchone(
            """
            INSERT INTO webhook_events (
                provider, event_id, event_type, payload_sha256, received_utc, processing_status, note
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (provider, event_id) DO NOTHING
            RETURNING event_id
            """,
            (provider, event_id, event_type, payload_sha, now, "REFUND_EVENT", external_order_id or payment_intent_id or ""),
        )
        if ev_inserted is None:
            return {"status": "duplicate"}

        order = None
        if external_order_id:
            order = t.fetchone(
                f"SELECT order_id, order_code, key_id FROM orders WHERE external_order_id = ?{t.for_update}",
                (external_order_id,),
            )
        if order is None and payment_intent_id:
            order = t.fetchone(
                f"SELECT order_id, order_code, key_id FROM orders WHERE payment_intent_id = ?{t.for_update}",
                (payment_intent_id,),
            )
        if order is None:
            return {"status": "order_not_found"}

        t.execute(
            "UPDATE orders SET payment_status = 'REFUNDED', claim_ciphertext = NULL, updated_utc = ? WHERE order_id = ?",
            (now, int(order["order_id"])),
        )
        if order["key_id"] is not None:
            t.execute("UPDATE api_keys SET revoked = 1 WHERE key_id = ?", (int(order["key_id"]),))
        return {"status": "refunded_and_revoked", "order_code": order["order_code"]}


def _persist_audit_run(
    key_id: int,
    source_type: str,
    source_label: str,
    target_env: str,
    entries: list[dict[str, object]],
    duration_ms: float,
) -> int:
    valid_cnt = sum(1 for e in entries if bool(e["valid"]))
    invalid_cnt = len(entries) - valid_cnt
    with db.tx() as t:
        row = t.fetchone(
            """
            INSERT INTO audit_runs (
                timestamp_utc, key_id, source_type, source_label, target_env,
                total_spv, valid_count, invalid_count, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING run_id
            """,
            (
                int(time.time()),
                int(key_id),
                source_type,
                source_label,
                target_env,
                len(entries),
                valid_cnt,
                invalid_cnt,
                round(duration_ms, 2),
            ),
        )
        assert row is not None
        run_id = int(row["run_id"])
        for e in entries:
            t.execute(
                """
                INSERT INTO audit_findings (
                    run_id, artifact_uri, sha256, size_bytes, valid,
                    exit_code, cfg_blocks, cfg_edges, diagnostic
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(e["artifact_uri"]),
                    str(e["sha256"]),
                    int(e["size_bytes"]),
                    1 if bool(e["valid"]) else 0,
                    int(e["exit_code"]),
                    int(e["cfg_blocks"]),
                    int(e["cfg_edges"]),
                    str(e["diagnostic"]),
                ),
            )
    return run_id


def _execute_single_spv_sync(
    key_id: int,
    raw: bytes,
    artifact_name: str,
    target_env: str,
) -> dict[str, Any]:
    remaining = _consume_quota_sync(key_id, 1)
    t0 = time.monotonic()
    rec = audit_spv_bytes(raw, artifact_name, tools_info, target_env)
    dur_ms = (time.monotonic() - t0) * 1000.0
    run_id = _persist_audit_run(key_id, "api_spv", artifact_name, target_env, [rec], dur_ms)
    return {
        "run_id": run_id,
        "quota_remaining": remaining,
        "sarif_url": f"/v1/reports/{run_id}.sarif",
        "html_url": f"/v1/reports/{run_id}.html",
        "result": rec,
    }


def _execute_archive_sync(
    key_id: int,
    raw: bytes,
    archive_name: str,
    target_env: str,
) -> dict[str, Any]:
    try:
        members = extract_spirv_from_archive(raw, archive_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    units = max(1, len(members))
    remaining = _consume_quota_sync(key_id, units)

    t0 = time.monotonic()
    entries = [audit_spv_bytes(buf, uri, tools_info, target_env) for uri, buf in members]
    dur_ms = (time.monotonic() - t0) * 1000.0
    run_id = _persist_audit_run(key_id, "api_archive", archive_name, target_env, entries, dur_ms)
    valid_cnt = sum(1 for e in entries if bool(e["valid"]))
    return {
        "run_id": run_id,
        "quota_remaining": remaining,
        "sarif_url": f"/v1/reports/{run_id}.sarif",
        "html_url": f"/v1/reports/{run_id}.html",
        "total_spv": len(entries),
        "valid_count": valid_cnt,
        "invalid_count": len(entries) - valid_cnt,
        "duration_ms": round(dur_ms, 2),
        "entries": entries,
    }


@app.get("/", response_class=HTMLResponse)
def landing() -> HTMLResponse:
    return HTMLResponse(LANDING_HTML)


@app.get("/success", response_class=HTMLResponse)
def success_page() -> HTMLResponse:
    return HTMLResponse(SUCCESS_HTML)


@app.get("/health")
def health() -> dict[str, Any]:
    db_ok = db.ping()
    if not db_ok:
        raise HTTPException(status_code=503, detail="Database unreachable")
    return {
        "status": "ONLINE",
        "version": APP_VERSION,
        "db_backend": "postgresql" if db.is_postgres else "sqlite_wal",
        "db_warning": db.fallback_warning or None,
        "spirv_val_sha256": tools_info.get("spirv_val_sha256", ""),
        "uptime_sec": round(time.monotonic() - start_mono, 1),
    }


@app.get("/v1/plans")
def list_plans() -> dict[str, Any]:
    tiers_out = []
    for tier_id, cfg in TIERS.items():
        stripe_enabled = bool(settings.stripe_secret_key and settings.stripe_price_ids.get(tier_id))
        tiers_out.append(
            {
                "id": tier_id,
                "name": cfg["name"],
                "quota": cfg["quota"],
                "price_cents": cfg["price_cents"],
                "currency": cfg["currency"],
                "description": cfg["description"],
                "stripe_enabled": stripe_enabled,
                "lemon_checkout_url": settings.lemon_checkout_urls.get(tier_id, "") or None,
            }
        )
    return {"tiers": tiers_out}


@app.post("/v1/checkout/stripe")
async def create_stripe_checkout(payload: CheckoutRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(f"pub:{_client_ip(request)}", settings.rate_limit_public_per_min)
    tier = payload.tier.strip().lower()
    if tier not in TIERS:
        raise HTTPException(status_code=400, detail="Unknown plan tier")
    price_id = settings.stripe_price_ids.get(tier, "")
    if not settings.stripe_secret_key or not price_id:
        raise HTTPException(status_code=503, detail="Stripe checkout not configured for this tier")

    form_data: dict[str, str] = {
        "mode": "payment",
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
        "success_url": f"{settings.public_base_url}/success?session_id={{CHECKOUT_SESSION_ID}}",
        "cancel_url": f"{settings.public_base_url}/",
        "metadata[tier]": tier,
    }
    if settings.stripe_allow_discounts:
        form_data["allow_promotion_codes"] = "true"
    if payload.customer_email:
        form_data["customer_email"] = payload.customer_email.strip()

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://api.stripe.com/v1/checkout/sessions",
            data=form_data,
            headers={
                "Authorization": f"Bearer {settings.stripe_secret_key}",
                "Idempotency-Key": f"exo_cs_{secrets.token_hex(12)}",
            },
        )
    if resp.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"Stripe session error HTTP {resp.status_code}")
    session = resp.json()
    return {"session_id": session["id"], "checkout_url": session["url"]}


@app.post("/webhooks/stripe")
async def webhook_stripe(request: Request) -> JSONResponse:
    if not settings.stripe_webhook_secret:
        raise HTTPException(status_code=503, detail="STRIPE_WEBHOOK_SECRET not configured")
    raw_body = await _read_body_limited(request, MAX_WEBHOOK_BYTES)
    sig_header = request.headers.get("stripe-signature", "")
    if not verify_stripe_signature(
        raw_body, sig_header, settings.stripe_webhook_secret, settings.stripe_sig_tolerance_sec
    ):
        raise HTTPException(status_code=401, detail="Invalid Stripe-Signature")

    try:
        event = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    event_id = str(event.get("id") or "")
    event_type = str(event.get("type") or "")
    obj = (event.get("data") or {}).get("object") or {}
    payload_sha = sha256_bytes(raw_body)
    if not event_id or not event_type:
        raise HTTPException(status_code=400, detail="Missing event id or type")

    if event_type in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        if str(obj.get("payment_status") or "") != "paid":
            return JSONResponse(status_code=200, content={"status": "ignored_unpaid"})

        tier = str((obj.get("metadata") or {}).get("tier") or "").strip().lower()
        if tier not in TIERS:
            return JSONResponse(status_code=200, content={"status": "ignored_unknown_tier"})

        amount_total = int(obj.get("amount_total") or 0)
        currency = str(obj.get("currency") or "").lower()
        expected_cents = int(TIERS[tier]["price_cents"])
        if currency != "usd" or ((not settings.stripe_allow_discounts) and amount_total < expected_cents):
            await asyncio.to_thread(
                _record_rejected_webhook_tx,
                "stripe",
                event_id,
                event_type,
                payload_sha,
                f"tier={tier} amount={amount_total} currency={currency}",
            )
            return JSONResponse(status_code=200, content={"status": "rejected_amount_mismatch"})

        session_id = str(obj.get("id") or "")
        pi_id = str(obj.get("payment_intent") or "")
        customer_email = str(
            (obj.get("customer_details") or {}).get("email") or obj.get("customer_email") or ""
        )
        res = await asyncio.to_thread(
            _fulfill_paid_order_tx,
            "stripe",
            event_id,
            event_type,
            payload_sha,
            f"stripe_{session_id}",
            pi_id,
            customer_email,
            tier,
            amount_total,
            currency,
        )
        return JSONResponse(status_code=200, content=res)

    if event_type == "charge.refunded":
        pi_id = str(obj.get("payment_intent") or "")
        if not pi_id:
            return JSONResponse(status_code=200, content={"status": "ignored_no_payment_intent"})
        res = await asyncio.to_thread(
            _refund_order_tx,
            "stripe",
            event_id,
            event_type,
            payload_sha,
            None,
            pi_id,
        )
        return JSONResponse(status_code=200, content=res)

    return JSONResponse(status_code=200, content={"status": "ignored_event_type"})


@app.post("/webhooks/lemonsqueezy")
async def webhook_lemonsqueezy(request: Request) -> JSONResponse:
    if not settings.lemon_webhook_secret:
        raise HTTPException(status_code=503, detail="LEMON_WEBHOOK_SECRET not configured")
    raw_body = await _read_body_limited(request, MAX_WEBHOOK_BYTES)
    sig_header = request.headers.get("x-signature", "")
    if not verify_lemon_signature(raw_body, sig_header, settings.lemon_webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid X-Signature")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    meta = payload.get("meta") or {}
    data = payload.get("data") or {}
    attrs = data.get("attributes") or {}
    event_name = str(request.headers.get("x-event-name") or meta.get("event_name") or "")
    data_id = str(data.get("id") or "")
    payload_sha = sha256_bytes(raw_body)
    if not event_name or not data_id:
        raise HTTPException(status_code=400, detail="Missing event_name or data.id")

    webhook_id = str(meta.get("webhook_id") or "")
    event_id = webhook_id or f"{event_name}:{data_id}:{attrs.get('updated_at', '')}"

    if event_name == "order_created":
        if str(attrs.get("status") or "").lower() != "paid":
            return JSONResponse(status_code=200, content={"status": "ignored_unpaid"})

        first_item = attrs.get("first_order_item") or {}
        variant_id = str(first_item.get("variant_id") or "")
        tier = settings.lemon_variant_to_tier.get(variant_id, "")
        if not tier:
            custom_tier = str((meta.get("custom_data") or {}).get("tier") or "").strip().lower()
            if custom_tier in TIERS and not settings.lemon_variant_to_tier:
                tier = custom_tier
        if tier not in TIERS:
            return JSONResponse(status_code=200, content={"status": "ignored_unknown_variant"})

        total_usd = int(attrs.get("total_usd") if attrs.get("total_usd") is not None else (attrs.get("total") or 0))
        if total_usd < int(TIERS[tier]["price_cents"]):
            await asyncio.to_thread(
                _record_rejected_webhook_tx,
                "lemonsqueezy",
                event_id,
                event_name,
                payload_sha,
                f"tier={tier} total_usd={total_usd}",
            )
            return JSONResponse(status_code=200, content={"status": "rejected_amount_mismatch"})

        res = await asyncio.to_thread(
            _fulfill_paid_order_tx,
            "lemonsqueezy",
            event_id,
            event_name,
            payload_sha,
            f"ls_{data_id}",
            str(attrs.get("order_number") or data_id),
            str(attrs.get("user_email") or ""),
            tier,
            total_usd,
            str(attrs.get("currency") or "usd").lower(),
        )
        return JSONResponse(status_code=200, content=res)

    if event_name == "order_refunded":
        res = await asyncio.to_thread(
            _refund_order_tx,
            "lemonsqueezy",
            event_id,
            event_name,
            payload_sha,
            f"ls_{data_id}",
            None,
        )
        return JSONResponse(status_code=200, content=res)

    return JSONResponse(status_code=200, content={"status": "ignored_event_type"})


@app.post("/v1/checkout/claim")
def claim_api_key(payload: ClaimRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(f"claim:{_client_ip(request)}", settings.rate_limit_public_per_min)
    assert claim_cipher is not None
    ext_id = payload.external_order_id.strip()
    if not ext_id:
        raise HTTPException(status_code=400, detail="external_order_id is required")

    now = int(time.time())
    with db.tx() as t:
        row = t.fetchone(
            f"""
            SELECT order_id, order_code, provider, customer_email, tier, quota_granted,
                   key_prefix, payment_status, claim_ciphertext, claim_expires_utc, claimed_utc
            FROM orders
            WHERE external_order_id = ?{t.for_update}
            """,
            (ext_id,),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Order not found or webhook still pending")
        if row["provider"] == "lemonsqueezy":
            provided_email = (payload.email or "").strip().lower()
            stored_email = str(row["customer_email"] or "").strip().lower()
            if not provided_email or not stored_email or not verify_bearer_or_header_secret(provided_email, stored_email):
                raise HTTPException(status_code=403, detail="Matching purchase email required")
        if row["payment_status"] != "PAID":
            raise HTTPException(status_code=409, detail=f"Order status is {row['payment_status']}")
        if row["claimed_utc"] is not None or not row["claim_ciphertext"]:
            raise HTTPException(status_code=410, detail="API key was already revealed once")
        if now > int(row["claim_expires_utc"]):
            t.execute(
                "UPDATE orders SET claim_ciphertext = NULL, updated_utc = ? WHERE order_id = ?",
                (now, int(row["order_id"])),
            )
            raise HTTPException(status_code=410, detail="Claim window expired; contact support")

        raw_key = claim_cipher.decrypt(str(row["claim_ciphertext"]))
        cur = t.execute(
            "UPDATE orders SET claim_ciphertext = NULL, claimed_utc = ?, updated_utc = ? WHERE order_id = ? AND claim_ciphertext IS NOT NULL",
            (now, now, int(row["order_id"])),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=410, detail="API key already claimed")

    return {
        "order_code": row["order_code"],
        "tier": row["tier"],
        "quota_limit": int(row["quota_granted"]),
        "key_prefix": row["key_prefix"],
        "api_key": raw_key,
        "gateway_url": settings.public_base_url,
    }


@app.post("/v1/audit")
async def audit_single_spv(request: Request) -> dict[str, Any]:
    raw_key = _extract_api_key(request)
    caller = await asyncio.to_thread(_authenticate_api_key_sync, raw_key)
    target_env = _validate_target_env(request)
    raw = await _read_body_limited(request, MAX_SPV_BYTES)
    artifact_name = request.headers.get("x-artifact-name", "upload.spv").strip()[:180] or "upload.spv"
    return await asyncio.to_thread(
        _execute_single_spv_sync,
        int(caller["key_id"]),
        raw,
        artifact_name,
        target_env,
    )


@app.post("/v1/audit/archive")
async def audit_archive(request: Request) -> dict[str, Any]:
    raw_key = _extract_api_key(request)
    caller = await asyncio.to_thread(_authenticate_api_key_sync, raw_key)
    target_env = _validate_target_env(request)
    raw = await _read_body_limited(request, MAX_ARCHIVE_BYTES)
    archive_name = request.headers.get("x-artifact-name", "upload.apk").strip()[:180] or "upload.apk"
    return await asyncio.to_thread(
        _execute_archive_sync,
        int(caller["key_id"]),
        raw,
        archive_name,
        target_env,
    )


@app.get("/v1/stats")
def tenant_stats(request: Request) -> dict[str, Any]:
    caller = _authenticate_api_key_sync(_extract_api_key(request))
    kid = int(caller["key_id"])
    with db.tx() as t:
        agg = t.fetchone(
            """
            SELECT COUNT(*) AS runs,
                   COALESCE(SUM(total_spv), 0) AS total_spv,
                   COALESCE(SUM(valid_count), 0) AS valid_count,
                   COALESCE(SUM(invalid_count), 0) AS invalid_count
            FROM audit_runs WHERE key_id = ?
            """,
            (kid,),
        )
    assert agg is not None
    return {
        "runs": int(agg["runs"]),
        "total_spv": int(agg["total_spv"]),
        "valid_count": int(agg["valid_count"]),
        "invalid_count": int(agg["invalid_count"]),
        "caller": {
            "key_prefix": caller["key_prefix"],
            "quota_limit": int(caller["quota_limit"]),
            "quota_used": int(caller["quota_used"]),
            "quota_remaining": max(0, int(caller["quota_limit"]) - int(caller["quota_used"])),
        },
    }


@app.get("/v1/runs")
def tenant_runs(request: Request) -> dict[str, Any]:
    caller = _authenticate_api_key_sync(_extract_api_key(request))
    with db.tx() as t:
        rows = t.fetchall(
            """
            SELECT run_id, timestamp_utc, source_type, source_label, target_env,
                   total_spv, valid_count, invalid_count, duration_ms
            FROM audit_runs
            WHERE key_id = ?
            ORDER BY run_id DESC LIMIT 25
            """,
            (int(caller["key_id"]),),
        )
    return {"runs": rows}


def _fetch_tenant_run(key_id: int, run_id: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with db.tx() as t:
        run = t.fetchone(
            "SELECT * FROM audit_runs WHERE run_id = ? AND key_id = ?",
            (run_id, key_id),
        )
        if not run:
            raise HTTPException(status_code=404, detail="Report not found")
        findings = t.fetchall(
            "SELECT * FROM audit_findings WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        )
    return run, findings


@app.get("/v1/reports/{run_id}.sarif")
def report_sarif(run_id: int, request: Request) -> JSONResponse:
    caller = _authenticate_api_key_sync(_extract_api_key(request))
    run, findings = _fetch_tenant_run(int(caller["key_id"]), run_id)
    return JSONResponse(
        content=render_sarif(run, findings, tools_info.get("spirv_val_sha256", ""))
    )


@app.get("/v1/reports/{run_id}.html", response_class=HTMLResponse)
def report_html(run_id: int, request: Request) -> HTMLResponse:
    caller = _authenticate_api_key_sync(_extract_api_key(request))
    run, findings = _fetch_tenant_run(int(caller["key_id"]), run_id)
    return HTMLResponse(content=render_html(run, findings))


@app.get("/v1/admin/orders")
def admin_orders(request: Request) -> dict[str, Any]:
    _require_admin(request)
    with db.tx() as t:
        rows = t.fetchall(
            """
            SELECT o.order_id, o.order_code, o.provider, o.external_order_id, o.customer_email,
                   o.tier, o.amount_cents, o.currency, o.quota_granted, o.payment_status,
                   o.email_status, o.claimed_utc, o.created_utc, k.quota_used, k.revoked
            FROM orders o
            LEFT JOIN api_keys k ON k.key_id = o.key_id
            ORDER BY o.order_id DESC LIMIT 100
            """
        )
    paid_cents = sum(int(r["amount_cents"]) for r in rows if r["payment_status"] == "PAID")
    return {"paid_revenue_cents": paid_cents, "orders_count": len(rows), "orders": rows}


@app.post("/v1/admin/keys/{key_id}/revoke")
def admin_revoke_key(key_id: int, request: Request) -> dict[str, Any]:
    _require_admin(request)
    with db.tx() as t:
        cur = t.execute("UPDATE api_keys SET revoked = 1 WHERE key_id = ?", (key_id,))
        if cur.rowcount != 1:
            raise HTTPException(status_code=404, detail="API key not found")
    return {"key_id": key_id, "revoked": True}


@app.post("/v1/admin/keys/{key_id}/topup")
def admin_topup_key(key_id: int, payload: TopUpRequest, request: Request) -> dict[str, Any]:
    _require_admin(request)
    if payload.units <= 0:
        raise HTTPException(status_code=400, detail="units must be positive")
    with db.tx() as t:
        cur = t.execute(
            "UPDATE api_keys SET quota_limit = quota_limit + ? WHERE key_id = ? AND revoked = 0",
            (payload.units, key_id),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=404, detail="Active API key not found")
        row = t.fetchone("SELECT quota_limit, quota_used FROM api_keys WHERE key_id = ?", (key_id,))
    assert row is not None
    return {
        "key_id": key_id,
        "quota_limit": int(row["quota_limit"]),
        "quota_used": int(row["quota_used"]),
        "quota_remaining": max(0, int(row["quota_limit"]) - int(row["quota_used"])),
    }
