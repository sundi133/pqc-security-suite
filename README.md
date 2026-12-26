# pqc-security-suite (Enterprise Agentic Edition)

[![docker-build-and-test](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml/badge.svg)](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml)

Autonomous Post-Quantum Cryptography (PQC) security suite: AST/KMS/K8s CycloneDX 1.7 CBOM discovery, hybrid ML-KEM/ML-DSA crypto-agility, sandboxed AI remediation, ML-DSA signed audit proofs, continuous compliance scorecards, passive shadow-crypto telemetry, PQC canary rollout testing, and a unified Human + AI Agent Control Plane.

> **New here?** Read the step-by-step **[Customer Onboarding & Operations Guide](docs/CUSTOMER-GUIDE.md)** (60-second Docker/Railway/K8s deploy, 6-tab Web Control Plane walkthrough, MCP/OpenAPI/`llms.txt` agent setup, and CI/CD gating).

## Customer Quick Start (Humans & AI Agents)

1. **Launch the 6-tab Control Plane** (100% air-gap / on-prem compatible shadcn/ui Zinc dashboard + REST API):
   ```bash
   docker run -d --name pqc-control-plane -p 8080:8080 \
     -e PQC_WEB_SCAN_ROOT=/scan -v /path/to/your/repo:/scan:ro \
     ghcr.io/sundi133/pqc-security-suite:latest \
     python -m src.web --host 0.0.0.0 --port 8080
   # Open http://localhost:8080
   ```
   - **Humans** use the 6 tabs: **Compliance** (NIST IR 8547, CNSA 2.0, EU DORA, PCI/HIPAA + ML-DSA quarterly attestations), **Live Endpoint** (TLS/STARTTLS/SSH/OIDC), **CBOM & Repo**, **Vendor Graph**, **Governance & Proofs** (waivers + audit trail + audit-pack verifier), and **Runtime & Rollout** (6-profile PQC Canary Matrix, Passive Shadow-Crypto Telemetry, and Managed Crypto-Agility zero-downtime key rotation/re-encryption).
2. **Connect AI Agents** (Claude Desktop, Cursor, Antigravity, Codex, CI bots) to the **same live Control Plane**:
   - **MCP Server (25 tools + 5 live resources):** `python -m src.mcp.pqc_mcp_server` (supports both local air-gap SQLite via `PQC_DB_PATH` and remote HTTPS via `PQC_CONTROL_PLANE_URL`).
   - **Machine Discovery:** `GET /openapi.json` (OpenAPI 3.1), `GET /llms.txt`, and `GET /.well-known/mcp.json`.
   - **Human-in-the-loop guardrail:** Agents can discover, fix in sandboxes, run canaries, rotate agility keys, and submit `pending` waivers, but cannot self-approve waivers (`403`) — human reviewers approve in the Governance UI and sign quarterly ML-DSA attestations.

## The agentic pipeline

```
[Cartographer] ──► cbom-before.json + coverage-ledger.json
      │              semantic parse trees (tree-sitter: Java/Kotlin, Go, JS/TS, C#, Rust, C/C++; Python AST) with
      │              alias/constant resolution, a third-party crypto-API catalog and call-graph reachability,
      │              crypto-library inventory from manifests, nginx/OpenSSL/HAProxy/Envoy/Apache,
      │              sshd_config, Terraform/CloudFormation, cert-manager, X.509/PEM certs, AWS KMS, K8s TLS secrets,
      │              toolchain blockers (Go < 1.24, Java < 24, OpenSSL < 3.5 base images), outbound dependencies
[Hunter]       ──► agent-reported findings (config-/reflection-driven crypto the scanner cannot see),
      │              evidence-checked against the file, labelled, excluded from the readiness score
[Red-Teamer]   ──► endpoint-transcripts.json: TLS (all PQ groups, TLS 1.2-only, MTU drop, origin gap, cert chain),
      │              STARTTLS (SMTP/IMAP/LDAP/Postgres/MySQL/...), SSH key exchange, OIDC/JWKS token-signing keys
      │
[Planner]      ──► REMEDIATION-PLAN.md (P0–P3 sequenced by HNDL risk, NIST IR 8547 / CNSA 2.0 + analyst notes)
      │
[Surgeon]      ──► patches/NNN-<finding>.patch + remediation.patch (git-apply ready)
      │              each fix: test oracle (baseline green, tests counted, mutation check) on an
      │              auto-provisioned toolchain image, --network none + re-scan + rollback on failure
[Prover]       ──► ML-DSA-65 signed proof-bundle.json + cbom-after.json (real re-scan of the fixed tree)
      │
[Reporter]     ──► EXECUTIVE-REPORT.md + findings.sarif + audit-pack.zip  (verify: python -m src.agents.verify)
```

An LLM drives the investigation and writes the fixes: **Gemini** (default), **Claude** (`--provider claude`),
**open-weight models via OpenRouter** (`--provider openrouter`), or any MCP client such as Claude Desktop / Cursor.
The model only decides *what* to do. **Every action goes through `AuditSession`, which enforces the guardrails in
code, not in the prompt, so they are identical whichever model you pick:**

| Guardrail | How it is enforced |
|---|---|
| Customer repo is never modified | Fixes land in a private workspace copy and are emitted as patches; output dir must be outside the repo |
| Probe only approved hosts | `probe_endpoint` refuses anything not passed with `--host` / `--origin` |
| Fixes must actually work | Tests run in a `--network none`, cap-dropped container on a toolchain image provisioned per project (Go, Maven/Gradle, Node, Rust, .NET, Python); the agent cannot edit test files and can only set a sandbox if the operator didn't |
| The tests themselves must be meaningful | **Test oracle:** the suite must pass on the untouched code and actually run tests (count > 0), a fix may not make fewer tests run, and the affected function is deliberately broken once: if the tests still pass they don't exercise the change, and the fix is labelled (or rejected with `--require-exercised-tests`) |
| Agent findings can't inflate results | Hunter reports must point at crypto evidence in the file (or a config value it reads), are de-duplicated, labelled *reviewer must confirm*, and never count toward the readiness score |
| Fixes must actually remove the risk | The changed file is re-scanned: the finding must disappear and no new quantum-vulnerable crypto may appear; otherwise rolled back (max 3 attempts per finding) |
| Before/after can't be self-reported | `cbom-after.json` is produced by re-scanning the remediated tree, never by the model |
| Tamper-evident audit trail | Every tool call is logged to `agent-trace.jsonl`; all artifacts are hashed into an ML-DSA-65 signed proof bundle |
| A model failure still yields an audit | If the model stops early, errors or runs out of steps, the runner finalizes and signs anyway |

### Beyond what a network appliance can see

Inline TLS inspection (SASE / NGFW) can tell you which sessions were classical. It cannot tell you *why*, fix
it, or see crypto that never crosses the inspection point. This suite covers the layers around the wire:

| Capability | What you get |
|---|---|
| **One inventory across layers** | Code, configs, certificates, toolchains, cloud KMS, K8s secrets **and** live endpoints in a single CycloneDX 1.7 CBOM; live probe results become findings (`ep-…`) next to the code that causes them |
| **Semantic discovery** | Real parse trees, not line regexes: imports and aliases (`import r "crypto/rsa"`, `const {generateKeyPairSync: gk} = require("crypto")`) and string constants (`getInstance(ALG)`) are resolved; a catalog covers JCA, BouncyCastle, Nimbus, Auth0, Tink, golang-jwt, x/crypto, node `crypto`/WebCrypto, node-forge, elliptic, tweetnacl, @noble, .NET, IdentityModel, RustCrypto, ring, jsonwebtoken, OpenSSL EVP, mbedTLS, wolfSSL, libsodium, liboqs |
| **Crypto behind wrappers** | A call graph traces each primitive from the wrapper that holds it to the HTTP/RPC handlers that reach it (Spring, JAX-RS, ASP.NET, net/http, gin, echo, Express, NestJS, actix/axum, Flask/FastAPI); internal-looking crypto reachable from an endpoint is re-rated external |
| **Library inventory** | Crypto libraries in package.json, requirements/pyproject, go.mod, pom/Gradle, Cargo, .csproj classified classical / PQC-capable (by version) / PQC; libraries imported where nothing was detected become *hidden-usage leads* for the Hunter |
| **Root cause, not symptom** | A classical handshake is traced to the `ssl_ecdh_curve`, `CurvePreferences`, `KexAlgorithms`, ELB policy, JDK version or base image that forces it |
| **Capability blockers** | Go < 1.24, Java < 24 and OpenSSL < 3.5 base images (Debian ≤ 12, Ubuntu ≤ 24.04, Alpine < 3.22, UBI ≤ 9) are flagged: they must be upgraded before any PQC change can work |
| **Every protocol, not just HTTPS** | TLS on any port, STARTTLS (SMTP, IMAP, POP3, LDAP, FTP, Postgres, MySQL, XMPP), SSH key exchange (no login needed), identity-provider token signing (OIDC discovery + JWKS) |
| **Deep TLS** | All accepted PQ groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.2-only detection, MTU/fragmentation drops, CDN-to-origin gaps, and the full certificate chain (key/signature algorithms, ML-DSA detection, CAs that outlive 2030) |
| **Crypto supply chain** | Third-party endpoints your code calls are extracted from source; with `--probe-discovered-hosts` the agent checks whether they are PQC-ready |
| **Already-migrated assets count** | ML-KEM / ML-DSA / SLH-DSA usage (liboqs, Go `crypto/mlkem`, JDK `KEM`, hybrid TLS configs) is inventoried as quantum-safe, so readiness % is real |
| **Time, not just severity** | Each asset carries Mosca's inequality (`AT RISK NOW` when data lifetime + migration time outlasts the quantum horizon, `PQC_CRQC_YEAR`, default 2035), NIST IR 8547 and CNSA 2.0 deadlines |
| **Verified fixes** | The agent writes patches that must pass the project's own tests in a `--network none` sandbox and a re-scan, signed with ML-DSA-65 |
| **Shift left** | SARIF for code scanning, a baseline gate that fails only on *new* vulnerable crypto, and a GitHub Action |
| **Air-gapped** | Run the agent on your own model (vLLM, Ollama, LM Studio, LiteLLM, Azure OpenAI) so source never leaves the network |

### Why semantic + agentic, not one or the other

The **deterministic scanner is the referee**: it produces the before/after CBOM and decides whether a fix removed
the risk, so a model can neither invent progress nor talk a finding away. It parses every file into a syntax tree,
resolves imports, aliases and constants, matches a catalog of standard-library and third-party crypto APIs, and
builds a call graph so crypto inside wrappers is traced to the endpoints that reach it (`pqc:wrapped-by`,
`pqc:callers`, `pqc:reachability` in the CBOM). Lines the catalog doesn't cover still fall back to regex rules.

The **agent reasons about what a referee can't see**: algorithms chosen from config, environment or reflection,
wrapper libraries outside the catalog, languages without a parser. It gets concrete leads (files that import a
classical crypto library where nothing was detected) and files findings with `report_finding`; each one must point
at real evidence and is labelled *agent-reported* in the plan, SARIF and CBOM. Readiness percentages use only the
deterministic findings.

**Verification works the same way.** Toolchain images are provisioned per project, and the agent may propose a
sandbox only when the operator didn't, using an official image and one test-runner invocation. It can't cheat: the
baseline must be green with a non-zero test count, the config is frozen after the first accepted fix, and every
fix verified in an agent-configured sandbox must pass the mutation check.

### Components
- **Versioned Ciphertext Envelopes (`src/agility/envelopes.py`)**: Decrypts legacy RSA-OAEP data at rest while encrypting all new writes with hybrid `X25519 + ML-KEM-768 + AES-256-GCM`, with built-in zero-downtime re-encryption.
- **Audit session & tools (`src/agents/session.py`)**: the guarded tool surface shared by the swarm and the MCP server.
- **Autonomous swarm (`src/agents/swarm.py`)**: provider-agnostic runner with a step budget, retries and auto-finalize.
- **LLM providers (`src/agents/providers.py`)**: Gemini, Claude and OpenRouter tool-calling loops. Tool arguments are
  schema-validated before anything runs; a truncated or malformed tool call goes back to the model as an error.
- **Discovery (`src/cbom/`)**: semantic scanner (`semantic.py`: tree-sitter models, API catalog, reachability,
  mutation operators), dependency inventory (`dependencies.py`), regex fallback rules, coverage ledger, HNDL risk
  scoring (P0–P3), CycloneDX 1.7 CBOM.
- **Toolchain provisioning (`src/remediation/toolchain.py`)**: detects every project in a monorepo, picks an official
  image at the PQC-capable minimum (Go 1.24, JDK 25, .NET from the TFM), and builds a cached derived image with
  dependencies prefetched (`--allow-dependency-fetch`); tests still run with no network.
- **Live TLS Red-Teamer (`src/redteam/tls_probe.py`)**: hybrid `X25519MLKEM768`, classical fallback, MTU fragmentation drops, origin gaps behind CDNs/load balancers.
- **Isolated sandbox (`src/remediation/sandbox.py`)**: Docker (`--network none`, `--read-only`, `--cap-drop ALL`), works Docker-out-of-Docker by streaming the repo over stdin; clearly-labelled process fallback.
- **MCP server (`src/mcp/pqc_mcp_server.py`)**: the same tools for Claude Desktop, Cursor or any MCP client.

## Run an agentic audit at a customer site

Run from a machine inside the customer's network so internal endpoints are reachable. You need: read access to
the repo, the list of in-scope hosts, an API key for one model provider, and ideally access to a Docker daemon.

```bash
# Pick ONE provider (see "Choosing the model provider" below)
export PQC_PROVIDER=gemini    GEMINI_API_KEY="your-api-key"
# export PQC_PROVIDER=claude     ANTHROPIC_API_KEY="your-api-key"
# export PQC_PROVIDER=openrouter OPENROUTER_API_KEY="your-api-key" PQC_MODEL=z-ai/glm-5.3

mkdir -p audit-out keys
docker run --rm \
  -e PQC_PROVIDER -e PQC_MODEL -e GEMINI_API_KEY -e ANTHROPIC_API_KEY -e OPENROUTER_API_KEY \
  -v /path/to/target-repo:/scan:ro \
  -v "$PWD/audit-out":/out \
  -v "$PWD/keys":/keys \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  ghcr.io/sundi133/pqc-security-suite:latest \
  python -m src.agents.swarm --repo /scan --out /out/pack \
    --host api.customer.com --host auth.customer.com \
    --origin api.customer.com=10.20.0.15:443 \
    --signing-key /keys/prover.key
```

`-e VAR` only forwards variables that are set, so passing all the key names is harmless.
On **macOS Docker Desktop** replace `--group-add …` with `--user root` (the socket there is root-only).
Without the socket mount, fixes are verified with process isolation, which is labelled as weaker in the report.

The same run through Compose (builds the image locally; `TARGET_REPO` is mounted read-only at `/scan`):

```bash
TARGET_REPO=/path/to/target-repo docker compose run --rm audit \
  --repo /scan --out /out/pack --host api.customer.com
```

### Choosing the model provider

| Provider | Credentials | Default model | Notes |
|---|---|---|---|
| `gemini` (default) | `GEMINI_API_KEY`, or Vertex AI (`GOOGLE_GENAI_USE_VERTEXAI=true`) | `gemini-2.5-flash` | |
| `claude` | `ANTHROPIC_API_KEY` (or an `ant auth login` profile) | `claude-opus-5-5` | Adaptive thinking, `--effort high` by default, streamed tool inputs, prompt caching, server-side refusal fallbacks (`--no-claude-fallbacks` to disable) |
| `openrouter` | `OPENROUTER_API_KEY` | `z-ai/glm-5.3` | Any tool-capable open model (`--model qwen/qwen3-coder`, `deepseek/…`, `moonshotai/…`). Routes only to providers that support tools and do not retain prompts, unless you pass `--openrouter-allow-data-collection` |

`--provider` / `--model` override `PQC_PROVIDER` / `PQC_MODEL`. The provider and model actually used are
recorded in the signed proof bundle, so a reviewer can see which model produced the fixes.

Which one to pick:
- **Claude** for the hardest repos (large, multi-language, many findings): the strongest at long multi-step
  fix-and-retry work. Raise `--effort` to `xhigh` / `max` for more thorough runs, lower it for speed and cost.
- **Gemini** when the customer requires data to stay in their GCP project (Vertex AI), or for fast, cheap runs.
- **OpenRouter** when the customer wants open-weight models, or a specific model family. Tool-calling quality
  varies between open models; the guardrails still reject any fix that does not pass tests and re-scan.

Or without Docker, from a checkout with Python 3.12, liboqs 0.16 and OpenSSL 3.5:

```bash
export ANTHROPIC_API_KEY="your-api-key"
python -m src.agents.swarm --provider claude --repo /path/to/target-repo --host api.yourdomain.com
```

| Flag | Purpose |
|---|---|
| `--host TARGET` (repeatable) | Endpoint the Red-Teamer may probe; nothing else is reachable. Host, `host:port` or URL (see below) |
| `--targets-file F` | One target per line (`#` comments allowed) |
| `--probe-discovered-hosts` | Also allow probing outbound hosts found in the code (only when you are authorized to test them) |
| `--origin H=ADDR[:PORT]` | Origin behind a CDN/LB for host `H`, to detect `ORIGIN_GAP` |
| `--test-cmd CMD` | Command that verifies fixes. Default: per project (monorepos too), from the nearest go.mod, pom.xml, build.gradle, package.json, Cargo.toml, .csproj or Python manifest |
| `--sandbox-image IMG` | Override the auto-provisioned toolchain image (default: `golang:≥1.24`, `maven:3-eclipse-temurin-25`, `gradle:jdk25`, `node:N`, `rust:1`, `mcr.microsoft.com/dotnet/sdk:N`, or this image for Python) |
| `--allow-dependency-fetch` | Build each toolchain image once with the project's dependencies prefetched (`go mod download`, `mvn dependency:go-offline`, `npm ci --ignore-scripts`, `cargo fetch`, `dotnet restore`, `pip install`). Only the image build has network; tests always run with `--network none` |
| `--require-exercised-tests` | Reject fixes whose code the tests never execute (mutation check) instead of labelling them |
| `--sandbox-timeout S` | Seconds per sandboxed test run (default 300, 900 for compiled toolchains) |
| `--allow-untested-fixes` | Accept re-scan-verified fixes when no tests can run (marked "NOT RUN" in the report) |
| `--aws-region R` / `--k8s-namespace N` | Add AWS KMS keys / Kubernetes TLS secrets to the CBOM (uses ambient credentials / in-cluster config) |
| `--signing-key PATH` | Persistent ML-DSA prover key (created on first use, `PATH.pub` is the public key to give auditors) |
| `--provider P` | `gemini` (default), `claude`, `openrouter` or `self-hosted` |
| `--llm-base-url URL` | `self-hosted` only: your OpenAI-compatible endpoint |
| `--model M`, `--max-steps N` | Model id for the chosen provider, and turn budget |
| `--effort E` | Claude effort: `low` … `max` (default `high`) |

### Endpoint targets

`--host` takes whatever you have to hand. URL paths, queries and credentials are discarded (never stored or logged).

| Target | Probes |
|---|---|
| `api.example.com`, `api.example.com:8443`, `https://api.example.com:8443/v1` | TLS on 443 / the given port |
| `[2001:db8::10]:443`, `10.0.0.5` | IPv6 / IPv4 literals |
| `smtp://`, `submission://`, `imap://`, `pop3://`, `ftp://`, `ldap://`, `postgres://`, `mysql://`, `xmpp://` | STARTTLS on the protocol's default port |
| `smtps://`, `imaps://`, `ldaps://`, `wss://`, `grpcs://`, `mqtts://`, `amqps://`, `rediss://` | Implicit TLS on the protocol's default port |
| `ssh://bastion.example.com`, `host:22` | SSH key exchange: `SSH_PQ_HYBRID_READY` (mlkem768x25519), `SSH_PQ_NON_NIST` (sntrup761 only), `SSH_CLASSICAL_ONLY` |
| `oidc://login.example.com` | Identity provider: OIDC discovery and JWKS token-signing keys (`IDP_CLASSICAL_SIGNING` / `IDP_PQ_SIGNING_AVAILABLE`) |
| `*.example.com` | Scope only: any subdomain the code or configs reveal may be probed |

The probes are handshakes and public metadata reads only: no logins, no payloads, no exploitation. Probe only
hosts you own or are authorized to test. The same targets work standalone, without an LLM:

```bash
docker run --rm ghcr.io/sundi133/pqc-security-suite:latest python -m src.redteam.tls_probe smtp://mail.example.com
docker run --rm ghcr.io/sundi133/pqc-security-suite:latest python -m src.redteam.tls_probe ssh://bastion.example.com
```

### Air-gapped: self-hosted models

```bash
python -m src.agents.swarm --provider self-hosted --llm-base-url http://vllm.internal:8000/v1 \
  --model qwen3-coder --repo /scan --out /out/pack --host api.internal.corp
```

Any OpenAI-compatible server with tool calling works (vLLM, Ollama `http://host:11434/v1`, LM Studio, TGI,
llama.cpp server, LiteLLM, Azure OpenAI). `PQC_LLM_API_KEY` is optional. Nothing leaves your network.

Hand the customer `audit-out/pack/audit-pack.zip`, plus `remediation.patch` to apply on a branch:

```bash
git -C /path/to/target-repo apply /path/to/audit-out/pack/remediation.patch
```

Anyone can verify the pack; pin your public key to prove it came from you:

```bash
python -m src.agents.verify audit-out/pack/audit-pack.zip --pubkey keys/prover.key.pub
```

### Troubleshooting

| Symptom | Fix |
|---|---|
| `error: Set …_API_KEY` and exit code 2 | The chosen provider has no credentials in the container: export the key and pass it with `-e` |
| `permission denied … docker.sock` | Linux: add `--group-add "$(stat -c %g /var/run/docker.sock)"`; macOS: `--user root` |
| Report says isolation `process` | The Docker socket was not mounted or not reachable; fixes were still tested, but without a container boundary |
| `No usable test oracle … exit 127` or dependency errors | The toolchain image has no dependencies: add `--allow-dependency-fetch` (network at image build only), or pass `--sandbox-image` / `--test-cmd`. If the operator set neither, the agent may fix it itself with `configure_sandbox` |
| `tests already fail on the unmodified code` | The project's tests are red before any change, so they cannot judge a fix: fix the suite or point `--test-cmd` at a green subset |
| Patches labelled "tests do not exercise the changed code" | The tests passed even with the affected function broken: add coverage, or use `--require-exercised-tests` to refuse such fixes |
| OpenRouter: no endpoints found for the model | No provider of that model supports tools with data collection denied: pick another model or pass `--openrouter-allow-data-collection` if the customer allows it |
| Agent stopped early (step budget, API error, refusal) | The runner still finalizes and signs the pack; the reason is in `EXECUTIVE-REPORT.md`. Re-run with a larger `--max-steps` or another provider |

**Data handling:** source excerpts the agent reads are sent to the model provider you choose. Where that is not
allowed, use Vertex AI in the customer's own GCP project (`GOOGLE_GENAI_USE_VERTEXAI=true`, `GOOGLE_CLOUD_PROJECT`,
`GOOGLE_CLOUD_LOCATION`), keep OpenRouter's default no-data-collection routing, or drive the tools from an approved
MCP client.

## Image layout

The `Dockerfile` is multi-stage:

| Stage            | What it does                                                                 |
|------------------|------------------------------------------------------------------------------|
| `liboqs-builder` | Compiles **liboqs 0.16.0** (pinned tag, portable `OQS_DIST_BUILD`) into `/opt/oqs` |
| `python-deps`    | Installs `requirements.txt` into `/opt/venv`                                 |
| `runtime`        | Slim Debian 13 + OpenSSL 3.5 (native ML-KEM), non-root `pqc` user. Fails the build if liboqs can't load or ML-KEM/ML-DSA are missing |
| `test`           | `runtime` + runs the whole pytest suite and the TLS interop handshake        |

> **Version pinning:** `liboqs` (C) and `liboqs-python` must share the same `major.minor`.
> Bump `LIBOQS_VERSION` in the `Dockerfile` and the pin in `requirements.txt` together.

## Quick start

Use the prebuilt multi-arch image (`linux/amd64` + `linux/arm64`) from GitHub Container Registry:

```bash
docker run --rm ghcr.io/sundi133/pqc-security-suite:latest
```

Or build locally (builds `pqc-security-suite:latest` and runs the test suite):

```bash
docker compose up --build
```

### Published image tags

| Tag | Published when |
|---|---|
| `latest` | every push to `main` that passes CI |
| `sha-<short sha>` | every published commit (immutable, use this to pin) |
| `1.2.3`, `1.2` | pushing a git tag `v1.2.3` |

Images are only pushed after the full test suite and TLS interop check pass on both architectures, and carry SLSA provenance and an SBOM attestation (`docker buildx imagetools inspect ghcr.io/sundi133/pqc-security-suite:latest --format '{{ json .SBOM }}'`).

To have the Surgeon sandbox use the published image instead of a local build:

```bash
export PQC_SANDBOX_IMAGE=ghcr.io/sundi133/pqc-security-suite:latest
```

## Testing

**1. Unit + integration tests**: crypto engine, envelopes, polyglot discovery, HNDL scoring, TLS prober (mocked and against a live local hybrid-TLS server), every agent guardrail, the full Cartographer → Reporter pipeline, the Gemini, Claude, OpenRouter and self-hosted tool loops (real SDK types, fake transport), SSH key exchange against a real socket server, certificate-chain analysis on generated chains, STARTTLS, identity-provider probing, toolchain blockers, SARIF and the CI gate, signing/verification and the MCP server:

```bash
docker compose up --build --abort-on-container-exit
```

**2. Build-time CI gate**: the build fails if any test or the TLS interop handshake fails:

```bash
docker build --target test -t pqc-security-suite:test .
```

**3. Hybrid PQC TLS 1.3 handshake** (local OpenSSL server and client must negotiate `X25519MLKEM768`):

```bash
docker compose run --rm tls-interop
```

**4. Red-team a live endpoint:**

```bash
docker compose run --rm redteam cloudflare.com
```

Verdicts: `PQC_HYBRID_READY`, `CLASSICAL_ONLY_FALLBACK`, `TLS12_ONLY_NO_PQC`, `MTU_FRAGMENTATION_DROP`,
`ORIGIN_GAP` (with `--origin`), `TLS13_UNSUPPORTED_OR_UNREACHABLE`. The result also lists every PQ group the
server accepts and analyzes the certificate chain. Any target from the table above works, e.g.
`docker compose run --rm redteam ssh://bastion.example.com`.

**5. Generate a CBOM for one of your repos:**

```bash
docker compose run --rm -v /path/to/your/repo:/scan:ro cbom /scan
```

**6. Gate pull requests in CI** (SARIF to code scanning, fail only on *new* quantum-vulnerable crypto):

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v7
  - uses: sundi133/pqc-security-suite@main
    with:
      fail-on: P1-HIGH          # none | P0-CRITICAL | P1-HIGH | P2-MEDIUM | P3-LOW
      baseline: pqc-baseline.json   # optional: a CBOM from main; only findings not in it count
```

Or with the CLI anywhere (GitLab, Jenkins, Azure DevOps):

```bash
python -m src.cbom . --out cbom.json --sarif pqc.sarif --baseline pqc-baseline.json --fail-on P1-HIGH
```

Findings are matched by a line-independent fingerprint, so moving code does not create "new" findings.
Exit code 1 means the gate failed; `::error file=…` lines annotate the PR.

**7. Run the unified MCP server** (stdio — 25 tools + 5 live resources covering Stages 1–3) for Claude Desktop / Cursor / Antigravity. Supports both air-gapped local SQLite (`PQC_DB_PATH`) and remote Control Plane HTTPS (`PQC_CONTROL_PLANE_URL`):

```json
{ "mcpServers": { "pqc-security-suite": { "command": "docker", "args": ["run", "--rm", "-i",
  "-e", "PQC_CONTROL_PLANE_URL=http://host.docker.internal:8080",
  "-v", "/path/to/repos:/repos:ro", "-v", "/path/to/audits:/audits",
  "ghcr.io/sundi133/pqc-security-suite:latest", "python", "-m", "src.mcp.pqc_mcp_server"] } } }
```

**8. Agentic audit**: see [Run an agentic audit at a customer site](#run-an-agentic-audit-at-a-customer-site).

**9. Launch the Unified Control Plane (Web UI + REST API + Agent Discovery)**:

```bash
TARGET_REPO=/path/to/your/repo docker compose --profile web up --build
# Human Web UI:     http://localhost:8080
# Agent Discovery:  http://localhost:8080/openapi.json  |  /llms.txt  |  /.well-known/mcp.json
```

All `/api/v1/*` endpoints enforce SSRF private-IP protection by default (set `PQC_WEB_ALLOW_PRIVATE=true` inside a VPC, `PQC_WEB_ALLOWED_HOSTS` to restrict targets, and `PQC_WEB_API_KEY` to require Bearer / `X-API-Key` auth). Kubernetes VPC manifests (Control Plane, Audit CronJob, and Passive Shadow-Crypto Sensor DaemonSet) live in `deploy/k8s/`, and Railway cloud deployment is preconfigured in `railway.json`. For one shared deployment serving many customer organizations (Postgres, per-org isolation, org API keys, invitations), see [docs/MULTI-TENANT-SAAS.md](docs/MULTI-TENANT-SAAS.md). See [docs/CUSTOMER-GUIDE.md](docs/CUSTOMER-GUIDE.md) for the complete walkthrough.

## Configuration

- `config/policy.yaml` selects the algorithms (e.g. switch to `ML-KEM-1024`, `ML-DSA-87`, or `SLH-DSA-SHA2-128f`).
- `.pqc.yaml` (see `.pqc.yaml.example`) sets per-path `data_ttl_overrides` for Mosca timelines and audited `suppressions` (by `fingerprint` or `path` with `reason`, `reviewer`, and `expires`). Suppressed findings remain in the CBOM and SARIF `suppressions` but do not fail `--fail-on`.
- `PQC_SANDBOX_IMAGE` overrides the image the Surgeon sandbox uses (default `pqc-security-suite:latest`, the tag `docker compose` builds).
- `PQC_PROVIDER`, `PQC_MODEL` set the default model provider and model for `python -m src.agents.swarm`.
- `PQC_SIGNING_KEY` sets the default `--signing-key` path; set `PQC_SIGNING_KEY_PASSPHRASE` to encrypt persistent ML-DSA signing keys at rest (`scrypt` + `AES-256-GCM`).
- `PQC_CRQC_YEAR` (default `2035`, the NIST IR 8547 disallow date) is the quantum horizon used for Mosca timelines.
- `PQC_LLM_BASE_URL`, `PQC_LLM_API_KEY` configure the `self-hosted` provider.
- `PQC_DB_PATH` sets the SQLite persistence path for the Control Plane & local MCP server (default `/tmp/pqc-platform.db`).
- `PQC_WEB_API_KEY`, `PQC_WEB_ALLOW_PRIVATE`, `PQC_WEB_ALLOWED_HOSTS`, `PQC_WEB_SCAN_ROOT` configure the Web Control Plane (`python -m src.web`).
- `PQC_CONTROL_PLANE_URL`, `PQC_MCP_ACTOR_NAME` connect the MCP server (`python -m src.mcp.pqc_mcp_server`) to a remote Control Plane with attributed audit logging.

CI (`.github/workflows/docker.yml`) builds and tests on both `linux/amd64` and `linux/arm64` on every push, every PR, and once a week to catch upstream breakage.
