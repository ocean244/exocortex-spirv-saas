from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import struct
import tempfile
import time
import unittest
import zipfile


def _spv_str(text: str) -> list[int]:
    raw = text.encode("utf-8") + b"\x00"
    raw += b"\x00" * ((-len(raw)) % 4)
    return list(struct.unpack(f"<{len(raw) // 4}I", raw))


def _inst(op: int, *ops: int) -> list[int]:
    return [((1 + len(ops)) << 16) | (op & 0xFFFF), *ops]


def _build_valid_spv() -> bytes:
    words = [
        0x07230203, 0x00010300, 0, 5, 0,
        *_inst(17, 1),
        *_inst(14, 0, 1),
        *_inst(15, 5, 1, *_spv_str("main")),
        *_inst(16, 1, 17, 1, 1, 1),
        *_inst(19, 2),
        *_inst(33, 3, 2),
        *_inst(54, 2, 1, 0, 3),
        *_inst(248, 4),
        *_inst(253),
        *_inst(56),
    ]
    return struct.pack(f"<{len(words)}I", *words)


def _build_broken_spv() -> bytes:
    words = [
        0x07230203, 0x00010300, 0, 9, 0,
        *_inst(17, 1),
        *_inst(14, 0, 1),
        *_inst(15, 5, 1, *_spv_str("main")),
        *_inst(16, 1, 17, 1, 1, 1),
        *_inst(19, 2),
        *_inst(20, 5),
        *_inst(41, 5, 6),
        *_inst(33, 3, 2),
        *_inst(54, 2, 1, 0, 3),
        *_inst(248, 4),
        *_inst(250, 6, 7, 8),
        *_inst(248, 7),
        *_inst(253),
        *_inst(248, 8),
        *_inst(253),
        *_inst(56),
    ]
    return struct.pack(f"<{len(words)}I", *words)


def _stripe_sig(body: bytes, secret: str, ts: int) -> str:
    signed = str(ts).encode("ascii") + b"." + body
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def _lemon_sig(body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class SaasWebhookAndAuditTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="spv_saas_test_")
        os.environ["DATABASE_URL"] = f"sqlite:///{self._td.name}/ledger.db"
        os.environ["PUBLIC_BASE_URL"] = "https://spirv.test"
        # Intentionally test Render-style generated secret (non-Fernet raw string >= 24 chars)
        os.environ["CLAIM_ENCRYPTION_KEY"] = "render_generated_high_entropy_secret_32bytes"
        os.environ["ADMIN_TOKEN"] = "adm_test_secret_token"
        os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_test_stripe_123"
        os.environ["STRIPE_ALLOW_DISCOUNTS"] = "0"
        os.environ["LEMON_WEBHOOK_SECRET"] = "ls_test_secret_456"
        os.environ["LEMON_VARIANT_PILOT"] = "9911"
        os.environ["SMTP_HOST"] = ""

        import importlib
        import app.config as cfg_mod
        import app.main as main_mod

        importlib.reload(cfg_mod)
        self.main = importlib.reload(main_mod)
        from fastapi.testclient import TestClient

        self.client_ctx = TestClient(self.main.app)
        self.client = self.client_ctx.__enter__()

    def tearDown(self) -> None:
        self.client_ctx.__exit__(None, None, None)
        self._td.cleanup()

    def test_full_stripe_and_lemon_lifecycle(self) -> None:
        now = int(time.time())
        valid_spv = _build_valid_spv()
        broken_spv = _build_broken_spv()

        # 1. Health check
        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["status"], "ONLINE")

        # 2. Stripe bad signature + expired timestamp rejected
        stripe_event = {
            "id": "evt_stripe_001",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_abc123",
                    "payment_status": "paid",
                    "payment_intent": "pi_test_xyz789",
                    "amount_total": 4900,
                    "currency": "usd",
                    "metadata": {"tier": "pilot"},
                    "customer_details": {"email": "dev@studio-a.test"},
                }
            },
        }
        raw_stripe = json.dumps(stripe_event).encode("utf-8")
        r_bad = self.client.post("/webhooks/stripe", content=raw_stripe, headers={"Stripe-Signature": "t=1,v1=deadbeef"})
        self.assertEqual(r_bad.status_code, 401)
        r_old = self.client.post(
            "/webhooks/stripe",
            content=raw_stripe,
            headers={"Stripe-Signature": _stripe_sig(raw_stripe, "whsec_test_stripe_123", now - 900)},
        )
        self.assertEqual(r_old.status_code, 401)

        # 3. Valid Stripe webhook fulfills order & replays idempotently
        good_hdr = {"Stripe-Signature": _stripe_sig(raw_stripe, "whsec_test_stripe_123", now)}
        r_ok = self.client.post("/webhooks/stripe", content=raw_stripe, headers=good_hdr)
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.json()["status"], "fulfilled")
        r_dup = self.client.post("/webhooks/stripe", content=raw_stripe, headers=good_hdr)
        self.assertEqual(r_dup.status_code, 200)
        self.assertEqual(r_dup.json()["status"], "duplicate")

        # 4. One-time claim works once, second attempt returns 410 Gone
        c1 = self.client.post("/v1/checkout/claim", json={"external_order_id": "stripe_cs_test_abc123"})
        self.assertEqual(c1.status_code, 200)
        key_a = c1.json()["api_key"]
        c2 = self.client.post("/v1/checkout/claim", json={"external_order_id": "stripe_cs_test_abc123"})
        self.assertEqual(c2.status_code, 410)

        # 5. Lemon Squeezy webhook fulfills order + enforces email match on claim
        ls_event = {
            "meta": {"event_name": "order_created", "webhook_id": "ls_wh_001"},
            "data": {
                "id": "42",
                "attributes": {
                    "status": "paid",
                    "user_email": "buyer@studio-b.test",
                    "total_usd": 4900,
                    "currency": "USD",
                    "order_number": 10042,
                    "first_order_item": {"variant_id": 9911},
                },
            },
        }
        raw_ls = json.dumps(ls_event).encode("utf-8")
        r_ls_bad = self.client.post("/webhooks/lemonsqueezy", content=raw_ls, headers={"X-Signature": "00" * 32})
        self.assertEqual(r_ls_bad.status_code, 401)
        r_ls_ok = self.client.post(
            "/webhooks/lemonsqueezy",
            content=raw_ls,
            headers={"X-Signature": _lemon_sig(raw_ls, "ls_test_secret_456"), "X-Event-Name": "order_created"},
        )
        self.assertEqual(r_ls_ok.status_code, 200)
        self.assertEqual(r_ls_ok.json()["status"], "fulfilled")

        c_ls_bad = self.client.post("/v1/checkout/claim", json={"external_order_id": "ls_42", "email": "wrong@evil.test"})
        self.assertEqual(c_ls_bad.status_code, 403)
        c_ls_ok = self.client.post("/v1/checkout/claim", json={"external_order_id": "ls_42", "email": "buyer@studio-b.test"})
        self.assertEqual(c_ls_ok.status_code, 200)
        key_b = c_ls_ok.json()["api_key"]
        c_ls_again = self.client.post("/v1/checkout/claim", json={"external_order_id": "ls_42", "email": "buyer@studio-b.test"})
        self.assertEqual(c_ls_again.status_code, 410)

        # 6. Audit APK archive with Key A, verify SARIF 2.1.0 & multi-tenant isolation vs Key B
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("assets/ok.spv", valid_spv)
            zf.writestr("assets/bad.spv", broken_spv)
        apk = buf.getvalue()

        aud = self.client.post(
            "/v1/audit/archive",
            content=apk,
            headers={"X-API-Key": key_a, "X-Artifact-Name": "test.apk", "X-Target-Env": "vulkan1.3"},
        )
        self.assertEqual(aud.status_code, 200)
        aud_json = aud.json()
        self.assertEqual(aud_json["total_spv"], 2)
        self.assertEqual(aud_json["valid_count"], 1)
        self.assertEqual(aud_json["invalid_count"], 1)
        self.assertEqual(aud_json["quota_remaining"], 498)

        # Empty APK archive still consumes 1 unit to prevent free extraction DoS
        empty_buf = io.BytesIO()
        with zipfile.ZipFile(empty_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"stub")
        aud_empty = self.client.post(
            "/v1/audit/archive",
            content=empty_buf.getvalue(),
            headers={"X-API-Key": key_a, "X-Artifact-Name": "empty.apk", "X-Target-Env": "vulkan1.3"},
        )
        self.assertEqual(aud_empty.status_code, 200)
        self.assertEqual(aud_empty.json()["quota_remaining"], 497)

        sarif_a = self.client.get(aud_json["sarif_url"], headers={"X-API-Key": key_a})
        self.assertEqual(sarif_a.status_code, 200)
        self.assertEqual(sarif_a.json()["version"], "2.1.0")
        self.assertEqual(len(sarif_a.json()["runs"][0]["results"]), 1)

        sarif_b = self.client.get(aud_json["sarif_url"], headers={"X-API-Key": key_b})
        self.assertEqual(sarif_b.status_code, 404)

        # 7. Stripe refund automatically revokes Key A
        refund_ev = {
            "id": "evt_stripe_ref_001",
            "type": "charge.refunded",
            "data": {"object": {"payment_intent": "pi_test_xyz789"}},
        }
        raw_ref = json.dumps(refund_ev).encode("utf-8")
        r_ref = self.client.post(
            "/webhooks/stripe",
            content=raw_ref,
            headers={"Stripe-Signature": _stripe_sig(raw_ref, "whsec_test_stripe_123", now)},
        )
        self.assertEqual(r_ref.status_code, 200)
        self.assertEqual(r_ref.json()["status"], "refunded_and_revoked")
        self.assertEqual(self.client.get("/v1/stats", headers={"X-API-Key": key_a}).status_code, 401)

        # 8. Lemon Squeezy refund automatically revokes Key B
        ls_ref = {
            "meta": {"event_name": "order_refunded", "webhook_id": "ls_wh_ref_001"},
            "data": {"id": "42", "attributes": {"status": "refunded"}},
        }
        raw_ls_ref = json.dumps(ls_ref).encode("utf-8")
        r_ls_ref = self.client.post(
            "/webhooks/lemonsqueezy",
            content=raw_ls_ref,
            headers={"X-Signature": _lemon_sig(raw_ls_ref, "ls_test_secret_456"), "X-Event-Name": "order_refunded"},
        )
        self.assertEqual(r_ls_ref.status_code, 200)
        self.assertEqual(r_ls_ref.json()["status"], "refunded_and_revoked")
        self.assertEqual(self.client.get("/v1/stats", headers={"X-API-Key": key_b}).status_code, 401)

        # 9. Admin ledger auth & accounting
        self.assertEqual(self.client.get("/v1/admin/orders").status_code, 401)
        adm_ok = self.client.get("/v1/admin/orders", headers={"X-Admin-Token": "adm_test_secret_token"})
        self.assertEqual(adm_ok.status_code, 200)
        self.assertEqual(adm_ok.json()["orders_count"], 2)
        self.assertEqual(adm_ok.json()["paid_revenue_cents"], 0)



    def test_bad_database_url_fallback_and_psql_strip(self) -> None:
        from app.db import Database

        d_bad = Database("https://console.neon.tech/")
        self.assertFalse(d_bad.is_postgres)
        self.assertTrue(bool(d_bad.fallback_warning))
        d_bad.init_schema()
        self.assertTrue(d_bad.ping())

        d_psql = Database(f"psql 'sqlite:///{self._td.name}/psql_cleaned.db'")
        self.assertFalse(d_psql.is_postgres)
        self.assertEqual(d_psql.fallback_warning, "")
        d_psql.init_schema()
        self.assertTrue(d_psql.ping())


if __name__ == "__main__":
    unittest.main()
