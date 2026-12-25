from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from app.config import Settings


def send_api_key_email(
    settings: Settings,
    to_email: str,
    order_code: str,
    tier: str,
    quota: int,
    raw_api_key: str,
) -> str:
    if not to_email:
        return "SKIPPED_NO_RECIPIENT"
    if not settings.smtp_host:
        return "SKIPPED_UNCONFIGURED"

    msg = EmailMessage()
    msg["Subject"] = f"Your Exocortex SPIR-V Audit API Key ({order_code})"
    msg["From"] = settings.smtp_from
    msg["To"] = to_email
    msg.set_content(
        f"Order: {order_code}\n"
        f"Plan: {tier.upper()} ({quota} shader audit units)\n"
        f"API Endpoint: {settings.public_base_url}\n"
        f"API Key: {raw_api_key}\n\n"
        "Store this API key in your CI/CD secrets as EXOCORTEX_SPIRV_API_KEY and "
        f"set EXOCORTEX_SPIRV_URL to {settings.public_base_url}.\n\n"
        "Example CLI invocation:\n"
        f"  curl -fsSL -X POST \"{settings.public_base_url}/v1/audit/archive\" \\\n"
        f"    -H \"X-API-Key: {raw_api_key}\" \\\n"
        "    -H \"X-Artifact-Name: app-release.apk\" \\\n"
        "    -H \"X-Target-Env: vulkan1.3\" \\\n"
        "    --data-binary @app-release.apk\n"
    )

    try:
        ctx = ssl.create_default_context()
        if settings.smtp_port == 465:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, context=ctx, timeout=15) as srv:
                if settings.smtp_user and settings.smtp_pass:
                    srv.login(settings.smtp_user, settings.smtp_pass)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as srv:
                srv.ehlo()
                if settings.smtp_use_tls:
                    srv.starttls(context=ctx)
                    srv.ehlo()
                if settings.smtp_user and settings.smtp_pass:
                    srv.login(settings.smtp_user, settings.smtp_pass)
                srv.send_message(msg)
        return "SENT"
    except Exception as exc:
        return f"FAILED:{type(exc).__name__}"
