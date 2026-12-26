"""Machine-readable discovery endpoints for AI Agents & Automation:
  * GET /openapi.json        -> OpenAPI 3.1.0 schema for all Control Plane REST APIs
  * GET /llms.txt            -> Agent-first guide, MCP config, and human-in-the-loop rules
  * GET /.well-known/mcp.json -> MCP server manifest & tool/resource catalog
"""
from __future__ import annotations

API_VERSION = "3.0.0"

MCP_TOOL_CATALOG: list[dict[str, str]] = [
    # Stage 1: Guarded codebase audit, sandboxed remediation & ML-DSA audit pack
    {"name": "start_audit", "stage": "audit", "description": "Create a guarded repository audit session with explicit host scope and auto-detected test sandbox."},
    {"name": "discover", "stage": "audit", "description": "Scan repository code, configs, IaC, certs, and KMS/K8s to emit CycloneDX 1.7 CBOM + coverage ledger."},
    {"name": "list_findings", "stage": "audit", "description": "Page through quantum-vulnerable cryptographic findings ranked by Mosca/HNDL priority (P0-P3)."},
    {"name": "read_file", "stage": "audit", "description": "Read a repository source file (reflecting accepted fixes in the session workspace)."},
    {"name": "search_repo", "stage": "audit", "description": "Regex search across the repository."},
    {"name": "probe_endpoint", "stage": "audit", "description": "Red-team an in-scope TLS/STARTTLS/SSH/OIDC endpoint for hybrid ML-KEM / ML-DSA readiness."},
    {"name": "report_finding", "stage": "audit", "description": "Record a missed crypto finding discovered during manual/agent code inspection."},
    {"name": "configure_sandbox", "stage": "audit", "description": "Configure an isolated Docker verification image + test command for verifying fixes."},
    {"name": "write_plan", "stage": "audit", "description": "Generate REMEDIATION-PLAN.md prioritized by HNDL & NIST IR 8547."},
    {"name": "propose_fix", "stage": "audit", "description": "Submit a code fix; accepted ONLY if sandboxed unit tests and PQC re-scan both pass."},
    {"name": "finalize", "stage": "audit", "description": "Re-scan, ML-DSA-sign the proof bundle, and package EXECUTIVE-REPORT.md + audit-pack.zip."},
    # Stage 2: Continuous Compliance Platform ("Vanta for PQC")
    {"name": "get_compliance_posture", "stage": "compliance", "description": "Read live NIST IR 8547, CNSA 2.0, EU DORA & PCI/HIPAA scores and prioritized gaps."},
    {"name": "list_vendors", "stage": "compliance", "description": "List third-party SaaS/Cloud/AI/Payment vendors and their post-quantum readiness."},
    {"name": "probe_vendor", "stage": "compliance", "description": "Probe a tracked vendor's live TLS endpoint and update the Vendor PQC Graph."},
    {"name": "request_waiver", "stage": "governance", "description": "Submit a pending waiver request for human security reviewer approval (agents cannot self-approve)."},
    {"name": "list_waivers", "stage": "governance", "description": "List active, pending, expired, and revoked cryptographic waivers."},
    {"name": "list_attestations", "stage": "governance", "description": "List ML-DSA signed quarterly compliance attestations."},
    {"name": "verify_attestation", "stage": "governance", "description": "Cryptographically verify an ML-DSA signed compliance attestation by ID."},
    # Stage 3: Runtime Crypto-Agility, Shadow-Crypto Telemetry & Canary Rollout
    {"name": "run_canary_rollout", "stage": "runtime", "description": "Run the 6-profile PQC Canary Rollout matrix (ROLLOUT_GO/CAUTION/BLOCKED, latency delta, ML-DSA-65 wire bytes)."},
    {"name": "list_runtime_flows", "stage": "runtime", "description": "Inspect passive K8s/VPC TLS telemetry and uncover undocumented shadow cryptography."},
    {"name": "ingest_runtime_flow", "stage": "runtime", "description": "Ingest a runtime TLS flow or raw RFC 8446 handshake_hex for shadow-crypto correlation."},
    {"name": "list_agility_policies", "stage": "runtime", "description": "List managed hybrid crypto-agility policies (pii-15y, payments-cnsa2) and active key IDs."},
    {"name": "agility_encrypt", "stage": "runtime", "description": "Encrypt a payload under a named hybrid ML-KEM + AES-256-GCM policy."},
    {"name": "agility_rotate_policy", "stage": "runtime", "description": "Atomically rotate active key_id and optionally upgrade ML-KEM-768 -> ML-KEM-1024 with zero downtime."},
    {"name": "agility_reencrypt_batch", "stage": "runtime", "description": "Upgrade stale envelopes in batch to the policy's active key/algorithm and log an audit job."},
    # Stage 6: 10x Breakthroughs (PKI Stress Lab, Migration ROI Simulator & GitHub PR Automation)
    {"name": "run_pki_stress_test_lab", "stage": "runtime", "description": "Generate a real FIPS 204 ML-DSA X.509 certificate chain and run a live full-PQC TLS 1.3 handshake stress test."},
    {"name": "simulate_pqc_roadmap", "stage": "compliance", "description": "Simulate Mosca HNDL exposure, engineering sprints, budget ($), and 3-wave PQC migration roadmap for any CRQC horizon."},
    {"name": "plan_github_remediation_pr", "stage": "governance", "description": "Compute Before -> After compliance score delta and generate (or open) a verified GitHub PQC remediation PR."},
]

MCP_RESOURCES: list[dict[str, str]] = [
    {"uri": "pqc://compliance/posture", "name": "Live Compliance Posture (JSON)", "mimeType": "application/json"},
    {"uri": "pqc://compliance/report", "name": "Executive Board Compliance Report (Markdown)", "mimeType": "text/markdown"},
    {"uri": "pqc://agility/policies", "name": "Managed Crypto-Agility Policies (JSON)", "mimeType": "application/json"},
    {"uri": "pqc://runtime/shadow-flows", "name": "Passive Shadow-Crypto Flows (JSON)", "mimeType": "application/json"},
    {"uri": "pqc://activity/recent", "name": "Unified Human + Agent Activity Feed (JSON)", "mimeType": "application/json"},
]


def _op(summary: str, tag: str, *, req_schema: dict | None = None, params: list[dict] | None = None,
        secured: bool = True, status_ok: str = "200") -> dict:
    spec: dict = {
        "summary": summary,
        "tags": [tag],
        "responses": {
            status_ok: {"description": "Success", "content": {"application/json": {"schema": {"type": "object"}}}},
            "400": {"description": "Validation error"},
            "401": {"description": "Unauthorized (when PQC_WEB_API_KEY is configured)"},
        },
    }
    if secured:
        spec["security"] = [{"BearerAuth": []}, {"ApiKeyAuth": []}]
    if params:
        spec["parameters"] = params
    if req_schema is not None:
        spec["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": req_schema}},
        }
    return spec


def build_openapi_spec(base_url: str) -> dict:
    """Return a complete OpenAPI 3.1.0 specification for all Control Plane REST endpoints."""
    clean_base = base_url.rstrip("/")
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "PQC Security Suite Control Plane API",
            "version": API_VERSION,
            "description": (
                "Unified Human + AI Agent Control Plane for Post-Quantum Cryptography (FIPS 203/204/205): "
                "CycloneDX 1.7 CBOM scanning, live TLS/SSH/OIDC red-teaming, continuous regulatory compliance "
                "(NIST IR 8547, CNSA 2.0, EU DORA, PCI/HIPAA), third-party vendor PQC graph, human-in-the-loop "
                "waivers, ML-DSA signed attestations, managed runtime crypto-agility, passive shadow-crypto "
                "telemetry, and PQC canary rollout testing. "
                "AI agents calling REST endpoints should send headers X-Actor-Type: agent and X-Actor-Name: <agent-id>."
            ),
        },
        "servers": [{"url": clean_base}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"},
                "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
            },
        },
        "paths": {
            "/api/v1/health": {
                "get": _op("Runtime health check (liboqs & OpenSSL ML-KEM capabilities)", "Discovery", secured=False),
            },
            "/openapi.json": {
                "get": _op("OpenAPI 3.1.0 specification", "Discovery", secured=False),
            },
            "/llms.txt": {
                "get": _op("Agent-readable guide, MCP config, and human-in-the-loop workflow", "Discovery", secured=False),
            },
            "/.well-known/mcp.json": {
                "get": _op("MCP server discovery manifest & tool catalog", "Discovery", secured=False),
            },
            "/api/v1/compliance": {
                "get": _op("Live regulatory compliance posture across NIST IR 8547, CNSA 2.0, EU DORA & PCI/HIPAA", "Compliance"),
            },
            "/api/v1/compliance/report": {
                "get": _op("Download executive Board Compliance Report (Markdown)", "Compliance", params=[
                    {"name": "org", "in": "query", "schema": {"type": "string"}, "description": "Organization name"},
                ]),
            },
            "/api/v1/probe": {
                "post": _op("Live PQC red-team probe (TLS 1.3, STARTTLS, SSH KEX, OIDC JWKS)", "Red-Team", req_schema={
                    "type": "object", "required": ["target"],
                    "properties": {
                        "target": {"type": "string", "example": "cloudflare.com"},
                        "origin": {"type": "string", "description": "Optional origin host:port behind CDN"},
                        "save": {"type": "boolean", "default": False},
                    },
                }),
            },
            "/api/v1/endpoints": {
                "get": _op("List continuously monitored endpoints and probe history", "Red-Team"),
            },
            "/api/v1/endpoints/{endpoint_id}": {
                "delete": _op("Remove a monitored endpoint", "Red-Team", params=[
                    {"name": "endpoint_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/scan": {
                "post": _op("Scan an authorized mounted repository and persist CycloneDX 1.7 CBOM + SARIF", "CBOM", req_schema={
                    "type": "object",
                    "properties": {"subpath": {"type": "string"}},
                }),
            },
            "/api/v1/cbom/analyze": {
                "post": _op("Validate & summarize a CycloneDX 1.7 CBOM JSON", "CBOM", req_schema={"type": "object"}),
            },
            "/api/v1/vendors": {
                "get": _op("List third-party SaaS/Cloud/AI/Payment vendors in the PQC Graph", "Vendors", params=[
                    {"name": "only_referenced", "in": "query", "schema": {"type": "boolean"}},
                ]),
                "post": _op("Register or update a third-party vendor", "Vendors", status_ok="201", req_schema={
                    "type": "object", "required": ["name", "primary_host"],
                    "properties": {
                        "name": {"type": "string"}, "primary_host": {"type": "string"},
                        "category": {"type": "string"}, "roadmap_note": {"type": "string"},
                    },
                }),
            },
            "/api/v1/vendors/{vendor_id}/probe": {
                "post": _op("Probe a vendor's live TLS endpoint and update its PQC grade", "Vendors", params=[
                    {"name": "vendor_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/waivers": {
                "get": _op("List cryptographic waivers and approval status", "Governance"),
                "post": _op("Submit a cryptographic waiver (agents must submit status='pending' for human approval)", "Governance", status_ok="201", req_schema={
                    "type": "object", "required": ["fingerprint", "reason"],
                    "properties": {
                        "fingerprint": {"type": "string"}, "reason": {"type": "string"},
                        "algorithm": {"type": "string"}, "location": {"type": "string"},
                        "compensating_control": {"type": "string"}, "owner": {"type": "string"},
                        "expires_at": {"type": "string", "description": "YYYY-MM-DD"},
                        "status": {"type": "string", "enum": ["pending", "approved", "rejected", "revoked"]},
                    },
                }),
            },
            "/api/v1/waivers/{waiver_id}": {
                "patch": _op("Approve, reject, or revoke a waiver (human reviewer action)", "Governance", params=[
                    {"name": "waiver_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ], req_schema={
                    "type": "object", "required": ["status"],
                    "properties": {
                        "status": {"type": "string", "enum": ["pending", "approved", "rejected", "revoked"]},
                        "reviewer": {"type": "string"},
                    },
                }),
            },
            "/api/v1/attestations": {
                "get": _op("List ML-DSA signed quarterly compliance attestations", "Governance"),
                "post": _op("Issue an ML-DSA signed quarterly compliance attestation", "Governance", status_ok="201", req_schema={
                    "type": "object",
                    "properties": {"org_name": {"type": "string"}, "period": {"type": "string"}},
                }),
            },
            "/api/v1/attestations/{att_id}": {
                "get": _op("Fetch full ML-DSA attestation payload & signature", "Governance", params=[
                    {"name": "att_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/attestations/{att_id}/verify": {
                "get": _op("Cryptographically verify an ML-DSA attestation signature", "Governance", params=[
                    {"name": "att_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    {"name": "pubkey", "in": "query", "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/agility/policies": {
                "get": _op("List managed crypto-agility policies & recent re-encryption jobs", "Runtime Agility"),
                "post": _op("Create a named hybrid crypto-agility policy", "Runtime Agility", status_ok="201", req_schema={
                    "type": "object", "required": ["name"],
                    "properties": {
                        "name": {"type": "string"}, "kem_alg": {"type": "string", "default": "ML-KEM-768"},
                        "hybrid_mode": {"type": "boolean", "default": True},
                        "sig_alg": {"type": "string", "default": "ML-DSA-65"},
                        "rotation_days": {"type": "integer", "default": 90},
                    },
                }),
            },
            "/api/v1/agility/policies/{policy_name}/rotate": {
                "post": _op("Atomically rotate key_id & optionally upgrade KEM (e.g. ML-KEM-768 -> ML-KEM-1024)", "Runtime Agility", params=[
                    {"name": "policy_name", "in": "path", "required": True, "schema": {"type": "string"}},
                ], req_schema={
                    "type": "object",
                    "properties": {"kem_alg": {"type": "string"}, "hybrid_mode": {"type": "boolean"}},
                }),
            },
            "/api/v1/agility/encrypt": {
                "post": _op("Encrypt data under a named hybrid ML-KEM policy", "Runtime Agility", req_schema={
                    "type": "object", "required": ["policy"],
                    "properties": {"policy": {"type": "string"}, "plaintext": {"type": "string"}, "plaintext_b64": {"type": "string"}},
                }),
            },
            "/api/v1/agility/decrypt": {
                "post": _op("Decrypt a versioned envelope via policy keyring (supports zero-downtime rotation)", "Runtime Agility", req_schema={
                    "type": "object", "required": ["policy", "envelope"],
                    "properties": {"policy": {"type": "string"}, "envelope": {"type": "string"}},
                }),
            },
            "/api/v1/agility/reencrypt-batch": {
                "post": _op("Zero-downtime batch re-encryption of stale envelopes to active key/algorithm", "Runtime Agility", req_schema={
                    "type": "object", "required": ["policy", "envelopes"],
                    "properties": {"policy": {"type": "string"}, "envelopes": {"type": "array", "items": {"type": "string"}}},
                }),
            },
            "/api/v1/runtime/flows": {
                "get": _op("List passive runtime TLS flows and shadow-crypto correlation summary", "Shadow Sensor", params=[
                    {"name": "only_shadow", "in": "query", "schema": {"type": "boolean"}},
                ]),
                "post": _op("Ingest observed TLS flows or raw RFC 8446 handshake_hex records", "Shadow Sensor", status_ok="201", req_schema={
                    "type": "object",
                    "properties": {
                        "flows": {"type": "array", "items": {"type": "object"}},
                        "src_workload": {"type": "string"}, "dst_host": {"type": "string"},
                        "handshake_hex": {"type": "string"},
                    },
                }),
            },
            "/api/v1/runtime/parse-hello": {
                "post": _op("Stateless RFC 8446 TLS ClientHello/ServerHello wire parser", "Shadow Sensor", req_schema={
                    "type": "object", "required": ["handshake_hex"],
                    "properties": {"handshake_hex": {"type": "string"}},
                }),
            },
            "/api/v1/canary": {
                "get": _op("List historical PQC Canary Rollout runs", "Canary Rollout"),
            },
            "/api/v1/canary/run": {
                "post": _op("Execute 6-profile PQC Canary Rollout interop matrix (ROLLOUT_GO/CAUTION/BLOCKED)", "Canary Rollout", req_schema={
                    "type": "object", "required": ["target"],
                    "properties": {"target": {"type": "string", "example": "cloudflare.com"}},
                }),
            },
            "/api/v1/activity": {
                "get": _op("Unified Human + AI Agent activity and approval audit trail", "Governance", params=[
                    {"name": "actor_type", "in": "query", "schema": {"type": "string", "enum": ["human", "agent", "sensor"]}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50}},
                ]),
            },
            "/api/v1/auth/whoami": {
                "get": _op("Return authenticated principal, RBAC role, auth mode, and effective permissions", "Governance"),
            },
            "/api/v1/alerts": {
                "get": _op("List continuous PQC drift alerts (waiver expiry, shadow crypto, regressions, Mosca risk)", "Drift Monitor", params=[
                    {"name": "only_open", "in": "query", "schema": {"type": "boolean"}},
                ]),
            },
            "/api/v1/alerts/{alert_id}/ack": {
                "post": _op("Acknowledge an open drift alert", "Drift Monitor", params=[
                    {"name": "alert_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/monitor/run": {
                "post": _op("Execute an on-demand PQC drift check and fan out new alerts to webhooks", "Drift Monitor", req_schema={
                    "type": "object",
                    "properties": {"reprobe_endpoints": {"type": "boolean", "default": False}},
                }),
            },
            "/api/v1/webhooks": {
                "get": _op("List configured Slack / JSON alert webhooks", "Drift Monitor"),
                "post": _op("Register a Slack or generic JSON alert webhook (admin role, SSRF-protected)", "Drift Monitor", status_ok="201", req_schema={
                    "type": "object", "required": ["name", "url"],
                    "properties": {
                        "name": {"type": "string"}, "url": {"type": "string"},
                        "format": {"type": "string", "enum": ["generic", "slack"], "default": "generic"},
                        "secret": {"type": "string"}, "events": {"type": "array", "items": {"type": "string"}},
                    },
                }),
            },
            "/api/v1/webhooks/{webhook_id}": {
                "delete": _op("Delete an alert webhook (admin role)", "Drift Monitor", params=[
                    {"name": "webhook_id", "in": "path", "required": True, "schema": {"type": "string"}},
                ]),
            },
            "/api/v1/org": {
                "get": _op("Current organization (tenant) and its settings", "Organizations"),
                "patch": _op("Update organization name/settings: allowed_hosts, trust_public, trust_org_name, github_webhook_secret (admin)", "Organizations", req_schema={
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "settings": {"type": "object"}},
                }),
            },
            "/api/v1/org/api-keys": {
                "get": _op("List organization API keys (admin)", "Organizations"),
                "post": _op("Create an org-scoped API key; raw key returned once (admin)", "Organizations", req_schema={
                    "type": "object", "required": ["name"],
                    "properties": {"name": {"type": "string"}, "role": {"type": "string", "enum": ["viewer", "operator", "approver", "admin"]}},
                }),
            },
            "/api/v1/org/api-keys/{key_id}": {
                "delete": _op("Revoke an organization API key (admin)", "Organizations", params=[{"name": "key_id", "in": "path", "required": True, "schema": {"type": "string"}}]),
            },
            "/api/v1/org/invitations": {
                "get": _op("List member invitations (admin)", "Organizations"),
                "post": _op("Invite a member by email; accept_url returned once (admin)", "Organizations", req_schema={
                    "type": "object", "required": ["email"],
                    "properties": {"email": {"type": "string"}, "role": {"type": "string", "enum": ["viewer", "operator", "approver", "admin"]}},
                }),
            },
            "/api/v1/org/invitations/{invitation_id}": {
                "delete": _op("Revoke a pending invitation (admin)", "Organizations", params=[{"name": "invitation_id", "in": "path", "required": True, "schema": {"type": "string"}}]),
            },
            "/api/v1/platform/orgs": {
                "get": _op("Platform operator: list organizations (PQC_PLATFORM_ADMIN_KEY)", "Platform"),
            },
            "/api/v1/platform/orgs/{org_id}": {
                "patch": _op("Platform operator: suspend or reactivate an organization", "Platform", params=[{"name": "org_id", "in": "path", "required": True, "schema": {"type": "string"}}]),
                "delete": _op("Platform operator: permanently delete an organization (?confirm=<slug>)", "Platform", params=[{"name": "org_id", "in": "path", "required": True, "schema": {"type": "string"}}]),
            },
            "/trust": {
                "get": _op("Public Verifiable PQC Trust Center page (HTML)", "Trust Center", secured=False),
            },
            "/trust/badge.svg": {
                "get": _op("Embeddable SVG PQC Verified / Readiness badge", "Trust Center", secured=False),
            },
            "/api/v1/trust": {
                "get": _op("Zero-leak public PQC Trust Center summary JSON", "Trust Center", secured=False),
            },
            "/api/v1/pki/stress-test": {
                "post": _op("Generate real FIPS 204 ML-DSA X.509 chain & run live full-PQC TLS 1.3 handshake stress test", "PKI Lab", req_schema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "pqc-lab.internal"},
                        "algorithm": {"type": "string", "enum": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], "default": "ML-DSA-65"},
                        "chain_depth": {"type": "integer", "enum": [2, 3], "default": 3},
                    },
                }),
            },
            "/api/v1/scan/artifact": {
                "post": _op("Scan compiled ELF/Mach-O/PE binary, .jar/.war/.whl archive, OCI .tar image, or data-at-rest config", "CBOM"),
            },
            "/api/v1/integrations/github/pr": {
                "post": _op("Preview or open a Zero-Touch GitHub remediation PR with live Before->After compliance score delta", "Git Automation", req_schema={
                    "type": "object", "required": ["repo"],
                    "properties": {"repo": {"type": "string"}, "base_branch": {"type": "string"}, "execute": {"type": "boolean"}},
                }),
            },
            "/api/v1/integrations/github/webhook": {
                "post": _op("GitHub App / repo webhook receiver (HMAC X-Hub-Signature-256 verified)", "Git Automation", secured=False),
            },
            "/api/v1/roadmap/simulate": {
                "get": _op("Interactive Migration ROI, sprint count, budget ($), and 3-wave PQC roadmap simulator", "Compliance", params=[
                    {"name": "crqc_year", "in": "query", "schema": {"type": "integer", "default": 2035}},
                    {"name": "eng_day_rate", "in": "query", "schema": {"type": "integer", "default": 1200}},
                    {"name": "team_size", "in": "query", "schema": {"type": "integer", "default": 3}},
                ]),
            },
            "/api/v1/compliance/evidence-pack.zip": {
                "get": _op("Download 1-click FIPS 204 ML-DSA signed Regulatory Auditor Evidence Pack (.zip)", "Compliance"),
            },
        },
    }


def build_mcp_manifest(base_url: str) -> dict:
    clean_base = base_url.rstrip("/")
    return {
        "schema_version": "1.0",
        "name": "pqc-security-suite",
        "version": API_VERSION,
        "description": "Unified Post-Quantum Cryptography (FIPS 203/204/205) Control Plane & Guarded Remediation MCP Server.",
        "transports": [
            {
                "type": "stdio",
                "command": "python",
                "args": ["-m", "src.mcp.pqc_mcp_server"],
                "env": {
                    "PQC_CONTROL_PLANE_URL": clean_base,
                    "PQC_WEB_API_KEY": "<optional-api-key>",
                    "PQC_DB_PATH": "/tmp/pqc-platform.db",
                },
            }
        ],
        "discovery": {
            "openapi": f"{clean_base}/openapi.json",
            "llms_txt": f"{clean_base}/llms.txt",
            "ui": f"{clean_base}/",
        },
        "human_in_the_loop": {
            "agent_waiver_policy": "Agents may only submit waivers with status='pending'; human security reviewers approve or revoke them in the Control Plane.",
            "audit_trail": f"{clean_base}/api/v1/activity",
        },
        "tools": MCP_TOOL_CATALOG,
        "resources": MCP_RESOURCES,
    }


def build_llms_txt(base_url: str) -> str:
    clean_base = base_url.rstrip("/")
    tool_lines = "\n".join(f"- `{t['name']}` ({t['stage']}): {t['description']}" for t in MCP_TOOL_CATALOG)
    res_lines = "\n".join(f"- `{r['uri']}` — {r['name']} (`{r['mimeType']}`)" for r in MCP_RESOURCES)
    return f"""# PQC Security Suite — Unified Human + AI Agent Control Plane

> Post-Quantum Cryptography (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) discovery,
> live TLS/SSH/OIDC red-teaming, continuous regulatory compliance, managed runtime crypto-agility,
> passive shadow-crypto telemetry, and PQC canary rollout validation.

## Discovery Links
- Web Control Plane (Humans): {clean_base}/
- OpenAPI 3.1 Specification: {clean_base}/openapi.json
- MCP Discovery Manifest: {clean_base}/.well-known/mcp.json
- Human + Agent Activity Feed: {clean_base}/api/v1/activity
- Runtime Health: {clean_base}/api/v1/health

## Recommended Human + Agent Workflow
1. **Audit & Remediate (Agent via MCP):** Call `start_audit` -> `discover` -> `list_findings` -> `propose_fix` (sandbox-verified) -> `finalize` (ML-DSA signed audit pack).
2. **Pre-Rollout Safety (Agent via MCP/REST):** Call `run_canary_rollout(target)` to verify `X25519MLKEM768` preference, MTU safety, legacy `X25519` fallback, and projected `ML-DSA-65` cert wire bytes (`ROLLOUT_GO` / `ROLLOUT_CAUTION` / `ROLLOUT_BLOCKED`).
3. **Runtime Crypto-Agility & Shadow Telemetry (Agent via MCP/REST):** Call `list_runtime_flows(only_shadow=True)` to detect shadow cryptography, and `agility_rotate_policy` + `agility_reencrypt_batch` for zero-downtime key/algorithm upgrades.
4. **Human-in-the-Loop Governance (Agent -> Human):** When an unfixable legacy SDK requires an exception, the agent calls `request_waiver(...)` (always created as `pending`, never self-approved). A human reviewer sees the request in the **Governance & Proofs** tab, approves or revokes it, and signs the quarterly ML-DSA compliance attestation.

## Authentication & Attribution (REST API)
- If `PQC_WEB_API_KEY` is configured on the server, send `Authorization: Bearer <token>` or `X-API-Key: <token>`.
- Agents calling REST endpoints directly should include:
  - `X-Actor-Type: agent`
  - `X-Actor-Name: <your-agent-name>`
  so every action is cleanly attributed in `/api/v1/activity` and the Governance UI.

## MCP Server Configuration (Claude Desktop / Cursor / Antigravity)
```json
{{
  "mcpServers": {{
    "pqc-security-suite": {{
      "command": "python",
      "args": ["-m", "src.mcp.pqc_mcp_server"],
      "env": {{
        "PQC_CONTROL_PLANE_URL": "{clean_base}",
        "PQC_WEB_API_KEY": ""
      }}
    }}
  }}
}}
```
*(Omit `PQC_CONTROL_PLANE_URL` to run 100% air-gapped directly against local `PQC_DB_PATH`.)*

## MCP Tools ({len(MCP_TOOL_CATALOG)})
{tool_lines}

## MCP Resources ({len(MCP_RESOURCES)})
{res_lines}
"""
