from __future__ import annotations

import os
from dataclasses import dataclass, field


ALLOWED_TARGET_ENVS = frozenset(
    {
        "vulkan1.0",
        "vulkan1.1",
        "vulkan1.2",
        "vulkan1.3",
        "vulkan1.4",
        "spv1.0",
        "spv1.1",
        "spv1.2",
        "spv1.3",
        "spv1.4",
        "spv1.5",
        "spv1.6",
        "opencl2.2",
    }
)

TIERS: dict[str, dict[str, object]] = {
    "pilot": {
        "name": "Pilot",
        "quota": 500,
        "price_cents": 4900,
        "currency": "usd",
        "description": "500 SPIR-V shader audits + SARIF 2.1.0 & HTML reports",
    },
    "studio": {
        "name": "Studio",
        "quota": 5000,
        "price_cents": 24900,
        "currency": "usd",
        "description": "5,000 SPIR-V shader audits + GitHub Actions PR gate",
    },
    "enterprise": {
        "name": "Enterprise",
        "quota": 50000,
        "price_cents": 99900,
        "currency": "usd",
        "description": "50,000 SPIR-V shader audits + priority capacity",
    },
}


@dataclass(frozen=True)
class Settings:
    public_base_url: str
    database_url: str
    default_target_env: str
    claim_encryption_key: str
    claim_ttl_seconds: int
    admin_token: str
    rate_limit_audit_per_min: int
    rate_limit_public_per_min: int
    stripe_secret_key: str
    stripe_webhook_secret: str
    stripe_allow_discounts: bool
    stripe_sig_tolerance_sec: int
    stripe_price_ids: dict[str, str] = field(default_factory=dict)
    lemon_webhook_secret: str = ""
    lemon_checkout_urls: dict[str, str] = field(default_factory=dict)
    lemon_variant_to_tier: dict[str, str] = field(default_factory=dict)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    smtp_from: str = "no-reply@example.com"
    smtp_use_tls: bool = True


def load_settings() -> Settings:
    stripe_prices = {
        "pilot": os.environ.get("STRIPE_PRICE_PILOT", "").strip(),
        "studio": os.environ.get("STRIPE_PRICE_STUDIO", "").strip(),
        "enterprise": os.environ.get("STRIPE_PRICE_ENTERPRISE", "").strip(),
    }
    lemon_urls = {
        "pilot": os.environ.get("LEMON_CHECKOUT_URL_PILOT", "").strip(),
        "studio": os.environ.get("LEMON_CHECKOUT_URL_STUDIO", "").strip(),
        "enterprise": os.environ.get("LEMON_CHECKOUT_URL_ENTERPRISE", "").strip(),
    }
    lemon_variant_map: dict[str, str] = {}
    for tier_name, env_key in (
        ("pilot", "LEMON_VARIANT_PILOT"),
        ("studio", "LEMON_VARIANT_STUDIO"),
        ("enterprise", "LEMON_VARIANT_ENTERPRISE"),
    ):
        vid = os.environ.get(env_key, "").strip()
        if vid:
            lemon_variant_map[vid] = tier_name

    default_env = os.environ.get("DEFAULT_TARGET_ENV", "vulkan1.3").strip()
    if default_env not in ALLOWED_TARGET_ENVS:
        default_env = "vulkan1.3"

    # Support Render's automatic RENDER_EXTERNAL_URL fallback if PUBLIC_BASE_URL is unset
    pub_base = (
        os.environ.get("PUBLIC_BASE_URL", "").strip()
        or os.environ.get("RENDER_EXTERNAL_URL", "").strip()
        or "http://127.0.0.1:8080"
    ).rstrip("/")

    return Settings(
        public_base_url=pub_base,
        database_url=os.environ.get("DATABASE_URL", "sqlite:////srv/data/audit_ledger.db").strip(),
        default_target_env=default_env,
        claim_encryption_key=os.environ.get("CLAIM_ENCRYPTION_KEY", "").strip(),
        claim_ttl_seconds=max(300, int(os.environ.get("CLAIM_TTL_SECONDS", "86400"))),
        admin_token=os.environ.get("ADMIN_TOKEN", "").strip(),
        rate_limit_audit_per_min=max(1, int(os.environ.get("RATE_LIMIT_AUDIT_PER_MIN", "60"))),
        rate_limit_public_per_min=max(1, int(os.environ.get("RATE_LIMIT_PUBLIC_PER_MIN", "20"))),
        stripe_secret_key=os.environ.get("STRIPE_SECRET_KEY", "").strip(),
        stripe_webhook_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip(),
        stripe_allow_discounts=os.environ.get("STRIPE_ALLOW_DISCOUNTS", "0").strip() == "1",
        stripe_sig_tolerance_sec=max(30, int(os.environ.get("STRIPE_SIG_TOLERANCE_SEC", "300"))),
        stripe_price_ids=stripe_prices,
        lemon_webhook_secret=os.environ.get("LEMON_WEBHOOK_SECRET", "").strip(),
        lemon_checkout_urls=lemon_urls,
        lemon_variant_to_tier=lemon_variant_map,
        smtp_host=os.environ.get("SMTP_HOST", "").strip(),
        smtp_port=int(os.environ.get("SMTP_PORT", "587")),
        smtp_user=os.environ.get("SMTP_USER", "").strip(),
        smtp_pass=os.environ.get("SMTP_PASS", "").strip(),
        smtp_from=os.environ.get("SMTP_FROM", "no-reply@example.com").strip(),
        smtp_use_tls=os.environ.get("SMTP_USE_TLS", "1").strip() == "1",
    )
