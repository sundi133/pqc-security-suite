# syntax=docker/dockerfile:1.7
#
# pqc-security-suite image
#
#   docker build -t pqc-security-suite:latest .          # runtime image
#   docker build --target test -t pqc-suite:test .        # also runs the test suite during build
#
# liboqs (C library) and liboqs-python MUST share the same major.minor version,
# otherwise liboqs-python warns, and if it cannot find liboqs at all it tries to
# git-clone and compile it at import time (which breaks in the --network none
# sandbox). Bump LIBOQS_VERSION and the liboqs-python pin in requirements.txt
# together.

ARG PYTHON_VERSION=3.12
ARG LIBOQS_VERSION=0.16.0

# ---------------------------------------------------------------------------
# Stage 1: compile liboqs from a pinned release tag
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS liboqs-builder
ARG LIBOQS_VERSION

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git ca-certificates libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# OQS_DIST_BUILD=ON compiles every CPU-specific code path and selects at runtime,
# so the image is portable across x86_64 / arm64 hosts (no -march=native surprises).
RUN git clone --depth 1 --branch "${LIBOQS_VERSION}" \
        https://github.com/open-quantum-safe/liboqs.git /src/liboqs \
    && cmake -S /src/liboqs -B /src/liboqs/build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/oqs \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_DIST_BUILD=ON \
    && cmake --build /src/liboqs/build --parallel \
    && cmake --install /src/liboqs/build

# ---------------------------------------------------------------------------
# Stage 2: Python dependencies in an isolated virtualenv
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS python-deps

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1
RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /tmp/requirements.txt

# ---------------------------------------------------------------------------
# Stage 3: slim runtime (no compilers, non-root)
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime

# openssl >= 3.5 (Debian 13 "trixie") speaks X25519MLKEM768 natively; it is used by
# the red-team TLS prober and scripts/test_tls_interop.sh. iproute2 is for MTU tests.
# docker-cli lets the Surgeon start network-isolated sandbox containers when the host's
# Docker socket is mounted (Docker-out-of-Docker); git validates the remediation patch.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl iproute2 ca-certificates docker-cli git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=liboqs-builder /opt/oqs /opt/oqs
COPY --from=python-deps /opt/venv /opt/venv

ENV OQS_INSTALL_PATH=/opt/oqs \
    PATH=/opt/venv/bin:${PATH} \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN echo /opt/oqs/lib > /etc/ld.so.conf.d/liboqs.conf && ldconfig

# Fail the build early if liboqs cannot be loaded, the versions drift apart,
# or the algorithms required by config/policy.yaml are missing.
RUN python -W error - <<'EOF'
import oqs
kems = set(oqs.get_enabled_kem_mechanisms())
sigs = set(oqs.get_enabled_sig_mechanisms())
for alg in ("ML-KEM-768", "ML-KEM-1024"):
    assert alg in kems, f"{alg} missing from liboqs build"
for alg in ("ML-DSA-65", "ML-DSA-87", "SLH_DSA_PURE_SHA2_128F"):
    assert alg in sigs, f"{alg} missing from liboqs build"
print(f"liboqs {oqs.oqs_version()} / liboqs-python {oqs.oqs_python_version()} OK")
EOF

RUN openssl list -kem-algorithms | grep -qi mlkem768 \
    || (echo "openssl in base image lacks ML-KEM support" >&2 && exit 1)

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin pqc
WORKDIR /app
COPY --chown=pqc:pqc . .
RUN chmod +x scripts/*.sh && chown pqc:pqc /app

USER pqc
CMD ["pytest", "-v", "tests/"]

# ---------------------------------------------------------------------------
# Stage 4 (optional): run the full test suite as part of the build
#   docker build --target test .
# ---------------------------------------------------------------------------
FROM runtime AS test
RUN pytest -q -p no:cacheprovider tests/ \
    && scripts/test_tls_interop.sh
