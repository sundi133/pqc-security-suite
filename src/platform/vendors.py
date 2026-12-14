"""Third-Party Vendor PQC Intelligence Graph.

Maps discovered outbound hosts (from repo CBOM scans) to known SaaS, cloud,
identity, payment, and AI vendors so CISOs can track third-party HNDL exposure
and vendor PQC readiness alongside their own code and infrastructure.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class VendorSeed:
    vendor_id: str
    name: str
    category: str          # cloud | cdn | identity | payments | ai | developer | database | comms
    primary_host: str      # probeable TLS/OIDC host
    domain_suffixes: tuple[str, ...]
    oidc_host: str = ""
    roadmap_note: str = ""


SEED_VENDORS: tuple[VendorSeed, ...] = (
    VendorSeed("cloudflare", "Cloudflare", "cdn", "cloudflare.com", ("cloudflare.com", "cloudflarestorage.com", "workers.dev"),
               roadmap_note="X25519MLKEM768 enabled by default at edge; verify origin hop separately."),
    VendorSeed("google-cloud", "Google Cloud / Workspace", "cloud", "accounts.google.com", ("googleapis.com", "google.com", "gstatic.com", "appspot.com", "run.app"),
               oidc_host="accounts.google.com", roadmap_note="ML-KEM TLS supported on Google frontends; Cloud KMS supports ML-DSA/SLH-DSA."),
    VendorSeed("aws", "Amazon Web Services", "cloud", "aws.amazon.com", ("amazonaws.com", "aws.amazon.com", "cloudfront.net"),
               roadmap_note="Hybrid ML-KEM supported in CloudFront, ALB/ELB PQ policies, KMS, and Secrets Manager."),
    VendorSeed("github", "GitHub", "developer", "github.com", ("github.com", "githubusercontent.com", "github.io"),
               roadmap_note="SSH supports mlkem768x25519-sha256; monitor HTTPS TLS edge & AES-256 cipher updates."),
    VendorSeed("supabase", "Supabase", "database", "supabase.com", ("supabase.co", "supabase.com", "supabase.in"),
               roadmap_note="Managed Postgres & Auth (classical JWT JWKS); track ML-DSA JWKS & DB TLS roadmap."),
    VendorSeed("openai", "OpenAI", "ai", "api.openai.com", ("openai.com",),
               roadmap_note="Cloudflare-fronted API; verify TLS_AES_256_GCM_SHA384 & data retention policy."),
    VendorSeed("anthropic", "Anthropic", "ai", "api.anthropic.com", ("anthropic.com",),
               roadmap_note="Cloudflare-fronted API; track hybrid ML-KEM availability and ZDR terms."),
    VendorSeed("openrouter", "OpenRouter", "ai", "openrouter.ai", ("openrouter.ai",),
               roadmap_note="Model router; ensure downstream model providers also enforce hybrid TLS."),
    VendorSeed("stripe", "Stripe", "payments", "api.stripe.com", ("stripe.com",),
               roadmap_note="Payment processor (high HNDL sensitivity); track TLS 1.3 X25519MLKEM768 rollout."),
    VendorSeed("okta", "Okta / Auth0", "identity", "auth0.com", ("okta.com", "auth0.com"),
               roadmap_note="Identity provider; classical RSA/ECDSA JWT signing until JOSE ML-DSA adoption."),
    VendorSeed("resend", "Resend", "comms", "api.resend.com", ("resend.com",),
               roadmap_note="Transactional email API; also check SMTP STARTTLS for downstream mail hops."),
    VendorSeed("vercel", "Vercel", "cloud", "vercel.com", ("vercel.com", "vercel.app"),
               roadmap_note="Edge hosting; verify hybrid TLS and origin backend encryption."),
    VendorSeed("twilio", "Twilio", "comms", "api.twilio.com", ("twilio.com",),
               roadmap_note="Communications API; track hybrid TLS 1.3 KEX adoption."),
    VendorSeed("slack", "Slack", "comms", "slack.com", ("slack.com",),
               roadmap_note="Enterprise messaging; track hybrid TLS and EKM key agility."),
    VendorSeed("datadog", "Datadog", "cloud", "api.datadoghq.com", ("datadoghq.com", "datadoghq.eu"),
               roadmap_note="Telemetry & log ingestion; ensure hybrid TLS for sensitive log streams."),
)


def match_vendor_for_host(host: str) -> VendorSeed | None:
    h = host.lower().strip().rstrip(".")
    for v in SEED_VENDORS:
        for suf in v.domain_suffixes:
            if h == suf or h.endswith("." + suf):
                return v
    return None


def seed_records() -> list[dict]:
    return [asdict(v) for v in SEED_VENDORS]
