# Exocortex SPIR-V / Vulkan CFG Cloud SaaS

Production containerized FastAPI service bundling memory-safety hardened Khronos `spirv-val` / `spirv-as` / `spirv-dis` / `spirv-cfg`, automated Stripe & Lemon Squeezy HMAC webhook provisioning, encrypted one-time API key claim, PostgreSQL/SQLite persistence, and a publishable GitHub Marketplace Action.

## Free Cloud Architecture (Zero Termux Runtime Dependency)
1. **CI/CD & Container Registry:** GitHub Actions (`.github/workflows/ci-cd-ghcr.yml`) compiles hardened `SPIRV-Tools`, executes `tests/test_saas_e2e.py` inside the container, and publishes `ghcr.io/<owner>/exocortex-spirv-saas:latest`.
2. **Database:** Free PostgreSQL tier (Neon.tech or Supabase) supplied via `DATABASE_URL`.
3. **Compute & TLS:** Free Docker Web Service on **Render.com** (`render.yaml` Blueprint) or **Koyeb** (pulling the prebuilt GHCR image directly).
4. **Payments & Auto-Fulfillment:**
   - **Stripe:** Point webhook to `https://<your-cloud-domain>/webhooks/stripe` (`checkout.session.completed`, `checkout.session.async_payment_succeeded`, `charge.refunded`).
   - **Lemon Squeezy (Merchant of Record):** Point webhook to `https://<your-cloud-domain>/webhooks/lemonsqueezy` (`order_created`, `order_refunded`).
