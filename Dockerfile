# syntax=docker/dockerfile:1
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 .

# Pinned scanner binaries (each image is published for amd64 and arm64).
FROM anchore/syft:v1.57.2 AS syft
FROM ghcr.io/gitleaks/gitleaks:v8.30.1 AS gitleaks
FROM projectdiscovery/nuclei:v3.11.1 AS nuclei

FROM python:3.13.18-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# semgrep gets its own venv so its dependency pins never constrain the agent's.
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install semgrep==1.187.0
RUN python -m venv /opt/agent
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN /opt/agent/bin/pip install .

FROM python:3.13.18-slim AS runtime
RUN apt-get update \
    && apt-get install --yes --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=builder /opt/semgrep /opt/semgrep
COPY --from=builder /opt/agent /opt/agent
RUN ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && ln -s /opt/agent/bin/cra-agent /usr/local/bin/cra-agent \
    # The workspace is mounted from the host and owned by another uid.
    && git config --system --add safe.directory '*'
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
# Runs as root on purpose: GitHub container actions require the default user to access
# GITHUB_WORKSPACE. See docs/cra-conformity.md ("Known deviations").
WORKDIR /workspace
ENTRYPOINT ["cra-agent"]
