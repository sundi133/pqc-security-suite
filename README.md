# pqc-security-suite (Enterprise Agentic Edition)

[![docker-build-and-test](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml/badge.svg)](https://github.com/sundi133/pqc-security-suite/actions/workflows/docker.yml)

Autonomous Post-Quantum Cryptography (PQC) security platform featuring:
- **Versioned Ciphertext Envelopes (`src/agility/envelopes.py`)**: Decrypts legacy RSA-OAEP data at rest while encrypting all new writes with hybrid `X25519 + ML-KEM-768 + AES-256-GCM`, with built-in zero-downtime re-encryption.
- **Isolated Docker Sandbox (`src/remediation/sandbox.py`)**: Executes Surgeon refactors and test suites inside ephemeral, `--network none`, `--read-only`, `--cap-drop ALL`, zero-credential containers to prevent prompt-injection or poisoned-test-hook escapes. Paths that escape the repo are rejected.
- **Plan → Prove → Report Engine (`src/agents/plan_prove_report.py`)**:
  - Generates `REMEDIATION-PLAN.md` sequenced by HNDL risk and NIST IR 8547 / EO 14412 deadlines.
  - Produces an **ML-DSA-65 signed** `proof-bundle.json` + `proof-bundle.sig` and `coverage-ledger.json`.
  - Exports `EXECUTIVE-REPORT.md` with Quantum Readiness Score (%) for CISOs and auditors.
- **Live TLS Red-Teamer (`src/redteam/tls_probe.py`)**: Probes endpoints for hybrid `X25519MLKEM768`, classical-only fallback, and MTU fragmentation drops of the larger PQC ClientHello.
- **MCP Server & 3-Agent Swarm (`src/mcp/pqc_mcp_server.py`, `src/agents/swarm.py`)**: Exposes all deterministic tools to Claude Desktop, Cursor, or autonomous Gemini loops.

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

**1. Unit + integration tests (32 tests)**: crypto engine, envelopes, CBOM, HNDL scoring, TLS prober (mocked and against a live local hybrid-TLS server), sandbox guardrails, MCP tools:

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

Verdicts: `PQC_HYBRID_READY`, `CLASSICAL_ONLY_FALLBACK`, `MTU_FRAGMENTATION_DROP`, `TLS13_UNSUPPORTED_OR_UNREACHABLE`.

**5. Generate a CBOM for one of your repos:**

```bash
docker compose run --rm -v /path/to/your/repo:/scan:ro cbom /scan
```

**6. Run the MCP server** (stdio) for Claude Desktop / Cursor:

```bash
docker compose run --rm -i mcp
```

Claude Desktop config:

```json
{ "mcpServers": { "pqc": { "command": "docker", "args": ["run", "--rm", "-i", "pqc-security-suite:latest", "python", "-m", "src.mcp.pqc_mcp_server"] } } }
```

**7. Gemini swarm** (needs an API key):

```bash
docker compose run --rm -e GEMINI_API_KEY -v /path/to/repo:/scan:ro pqc-suite python -m src.agents.swarm --repo /scan --host example.com
```

## Configuration

- `config/policy.yaml` selects the algorithms (e.g. switch to `ML-KEM-1024` / `ML-DSA-87`). The test suite exercises both parameter sets.
- `PQC_SANDBOX_IMAGE` overrides the image the Surgeon sandbox uses (default `pqc-security-suite:latest`, the tag `docker compose` builds).

CI (`.github/workflows/docker.yml`) builds and tests on both `linux/amd64` and `linux/arm64` on every push, every PR, and once a week to catch upstream breakage.
