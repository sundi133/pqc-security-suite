# pqc-security-suite (Enterprise Agentic Edition)

[![docker-build-and-test](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml/badge.svg)](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml)

Autonomous Post-Quantum Cryptography (PQC) security suite: AST/KMS/K8s CycloneDX 1.7 CBOM discovery, hybrid ML-KEM/ML-DSA crypto-agility, sandboxed AI remediation, and ML-DSA signed audit proofs.

## The agentic pipeline

```
[Cartographer] ──► cbom-before.json + coverage-ledger.json
      │              Python AST + Java/Kotlin, Go, JS/TS, C#, Rust, C/C++, nginx/OpenSSL/HAProxy,
      │              Terraform/CloudFormation, cert-manager, X.509/PEM certs, AWS KMS, K8s TLS secrets
[Red-Teamer]   ──► endpoint-transcripts.json (X25519MLKEM768 / MTU drop / origin gap, raw openssl transcripts)
      │
[Planner]      ──► REMEDIATION-PLAN.md (P0–P3 sequenced by HNDL risk, NIST IR 8547 / CNSA 2.0 + analyst notes)
      │
[Surgeon]      ──► patches/NNN-<finding>.patch + remediation.patch (git-apply ready)
      │              each fix: sandboxed tests (--network none) + re-scan + automatic rollback on failure
[Prover]       ──► ML-DSA-65 signed proof-bundle.json + cbom-after.json (real re-scan of the fixed tree)
      │
[Reporter]     ──► EXECUTIVE-REPORT.md + audit-pack.zip  (verify: python -m src.agents.verify)
```

An LLM drives the investigation and writes the fixes: **Gemini** (default), **Claude** (`--provider claude`),
**open-weight models via OpenRouter** (`--provider openrouter`), or any MCP client such as Claude Desktop / Cursor.
The model only decides *what* to do. **Every action goes through `AuditSession`, which enforces the guardrails in
code, not in the prompt, so they are identical whichever model you pick:**

| Guardrail | How it is enforced |
|---|---|
| Customer repo is never modified | Fixes land in a private workspace copy and are emitted as patches; output dir must be outside the repo |
| Probe only approved hosts | `probe_endpoint` refuses anything not passed with `--host` / `--origin` |
| Fixes must actually work | Operator-defined test command runs in a `--network none`, read-only, cap-dropped container; the agent cannot change the command or edit test files |
| Fixes must actually remove the risk | The changed file is re-scanned: the finding must disappear and no new quantum-vulnerable crypto may appear; otherwise rolled back (max 3 attempts per finding) |
| Before/after can't be self-reported | `cbom-after.json` is produced by re-scanning the remediated tree, never by the model |
| Tamper-evident audit trail | Every tool call is logged to `agent-trace.jsonl`; all artifacts are hashed into an ML-DSA-65 signed proof bundle |
| A model failure still yields an audit | If the model stops early, errors or runs out of steps, the runner finalizes and signs anyway |

### Components
- **Versioned Ciphertext Envelopes (`src/agility/envelopes.py`)**: Decrypts legacy RSA-OAEP data at rest while encrypting all new writes with hybrid `X25519 + ML-KEM-768 + AES-256-GCM`, with built-in zero-downtime re-encryption.
- **Audit session & tools (`src/agents/session.py`)**: the guarded tool surface shared by the swarm and the MCP server.
- **Autonomous swarm (`src/agents/swarm.py`)**: provider-agnostic runner with a step budget, retries and auto-finalize.
- **LLM providers (`src/agents/providers.py`)**: Gemini, Claude and OpenRouter tool-calling loops. Tool arguments are
  schema-validated before anything runs; a truncated or malformed tool call goes back to the model as an error.
- **Discovery (`src/cbom/`)**: polyglot scanner, coverage ledger, HNDL risk scoring (P0–P3), CycloneDX 1.7 CBOM.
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
| `--host H` (repeatable) | Endpoints the Red-Teamer may probe. Nothing else is reachable. |
| `--origin H=ADDR[:PORT]` | Origin behind a CDN/LB for host `H`, to detect `ORIGIN_GAP` |
| `--test-cmd CMD` | Command that verifies fixes (auto-detected: pytest, `go test`, Maven, Gradle, npm) |
| `--sandbox-image IMG` | Image with the repo's toolchain (e.g. `golang:1.24`, `maven:3-eclipse-temurin-24`) for non-Python repos |
| `--allow-untested-fixes` | Accept re-scan-verified fixes when no tests can run (marked "NOT RUN" in the report) |
| `--aws-region R` / `--k8s-namespace N` | Add AWS KMS keys / Kubernetes TLS secrets to the CBOM (uses ambient credentials / in-cluster config) |
| `--signing-key PATH` | Persistent ML-DSA prover key (created on first use, `PATH.pub` is the public key to give auditors) |
| `--provider P` | `gemini` (default), `claude` or `openrouter` |
| `--model M`, `--max-steps N` | Model id for the chosen provider, and turn budget |
| `--effort E` | Claude effort: `low` … `max` (default `high`) |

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
| Every fix rejected with test failures on a non-Python repo | Pass `--sandbox-image` with the repo's toolchain, and `--test-cmd` if auto-detection picked the wrong command |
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

**1. Unit + integration tests**: crypto engine, envelopes, polyglot discovery, HNDL scoring, TLS prober (mocked and against a live local hybrid-TLS server), every agent guardrail, the full Cartographer → Reporter pipeline, the Gemini, Claude and OpenRouter tool loops (real SDK types, fake transport), signing/verification and the MCP server:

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

Verdicts: `PQC_HYBRID_READY`, `CLASSICAL_ONLY_FALLBACK`, `MTU_FRAGMENTATION_DROP`, `ORIGIN_GAP` (with `--origin`),
`TLS13_UNSUPPORTED_OR_UNREACHABLE`.

**5. Generate a CBOM for one of your repos:**

```bash
docker compose run --rm -v /path/to/your/repo:/scan:ro cbom /scan
```

**6. Run the MCP server** (stdio) for Claude Desktop / Cursor; the client's model becomes the agent and calls
`start_audit` → `discover` → … → `finalize` with the same guardrails:

```json
{ "mcpServers": { "pqc": { "command": "docker", "args": ["run", "--rm", "-i",
  "-v", "/path/to/repos:/repos:ro", "-v", "/path/to/audits:/audits",
  "ghcr.io/sundi133/pqc-security-suite:latest", "python", "-m", "src.mcp.pqc_mcp_server"] } } }
```

**7. Agentic audit**: see [Run an agentic audit at a customer site](#run-an-agentic-audit-at-a-customer-site).

## Configuration

- `config/policy.yaml` selects the algorithms (e.g. switch to `ML-KEM-1024` / `ML-DSA-87`). The test suite exercises both parameter sets.
- `PQC_SANDBOX_IMAGE` overrides the image the Surgeon sandbox uses (default `pqc-security-suite:latest`, the tag `docker compose` builds).
- `PQC_PROVIDER`, `PQC_MODEL` set the default model provider and model for `python -m src.agents.swarm`.
- `PQC_SIGNING_KEY` sets the default `--signing-key` path.

CI (`.github/workflows/docker.yml`) builds and tests on both `linux/amd64` and `linux/arm64` on every push, every PR, and once a week to catch upstream breakage.
