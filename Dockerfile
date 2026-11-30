# syntax=docker/dockerfile:1
# ddosguard API: multi-stage, non-root, read-only-friendly.

FROM python:3.12-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements-serve.txt .
RUN python -m venv /venv && /venv/bin/pip install -r requirements-serve.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN /venv/bin/pip install --no-deps .

FROM python:3.12-slim-bookworm AS runtime
# nftables is only used when DDOSGUARD_MITIGATION_MODE=nftables (see docker-compose.nftables.yml).
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends nftables \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --gid 0 --no-create-home --shell /usr/sbin/nologin ddosguard \
 && mkdir /data && chown 10001:0 /data && chmod 2770 /data
# Group 0 + setgid dir + umask 007 (ddosguard.serve): the audit DB stays writable for uid 10001
# (default) and for root without CAP_DAC_OVERRIDE (nftables override), and for no one else.
COPY --from=build /venv /venv
COPY models /app/models
COPY scripts/verify_audit_log.py /app/scripts/verify_audit_log.py
ENV PATH=/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DDOSGUARD_MODEL_DIR=/app/models \
    DDOSGUARD_AUDIT_DB=/data/audit.db
WORKDIR /app
USER 10001:0
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
ENTRYPOINT ["python", "-m", "ddosguard.serve"]
