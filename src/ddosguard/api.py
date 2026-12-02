"""Hardened FastAPI service: flow scoring, pcap upload, audit log and mitigation status.

Run:  uvicorn --factory ddosguard.api:create_app --host 127.0.0.1 --port 8000
All settings come from environment variables (see Settings.from_env).

Hardening:
- Every /v1 route needs X-API-Key, compared with secrets.compare_digest.
- Body-size cap and per-client rate limit run in middleware, before parsing or inference.
- Pydantic models reject NaN, Inf, negative values, unknown fields and bad IP addresses.
- Errors never echo exceptions or submitted values: 500 returns a request id only, and
  422 returns field locations and messages without the input.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import APIKeyHeader
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, create_model, model_validator

from ddosguard.audit import AuditLog, private_key_from_hex
from ddosguard.features import BASE_FEATURES
from ddosguard.flows import flows_from_pcap
from ddosguard.metrics import Metrics
from ddosguard.mitigation import Mitigator
from ddosguard.model import Detector
from ddosguard.pipeline import DetectionPipeline, PipelineConfig

log = logging.getLogger("ddosguard.api")

MAX_FLOWS_PER_REQUEST = 1000
MIN_API_KEY_LENGTH = 32


@dataclass
class Settings:
    api_key: str
    audit_db: str = "audit.db"
    audit_signing_key: str | None = None  # 64 hex chars (raw Ed25519 private key); never logged
    model_dir: str | None = None
    mitigation_mode: str = "dry-run"
    mitigation_ttl_s: float = 300.0
    protected_cidrs: tuple[str, ...] = ()
    webhook_url: str | None = None
    enforcer_socket: str | None = None
    max_blocks_per_minute: int = 20
    breaker_cooldown_s: float = 300.0
    requests_per_minute: int = 120
    max_body_bytes: int = 20 * 1024 * 1024
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)

    @classmethod
    def from_env(cls) -> Settings:
        e = os.environ
        return cls(
            api_key=e.get("DDOSGUARD_API_KEY", ""),
            audit_db=e.get("DDOSGUARD_AUDIT_DB", "audit.db"),
            audit_signing_key=e.get("AUDIT_SIGNING_PRIVATE_KEY") or None,
            model_dir=e.get("DDOSGUARD_MODEL_DIR"),
            mitigation_mode=e.get("DDOSGUARD_MITIGATION_MODE", "dry-run"),
            mitigation_ttl_s=float(e.get("DDOSGUARD_MITIGATION_TTL_S", "300")),
            protected_cidrs=tuple(c.strip() for c in e.get("DDOSGUARD_PROTECTED_CIDRS", "").split(",") if c.strip()),
            webhook_url=e.get("DDOSGUARD_WEBHOOK_URL"),
            enforcer_socket=e.get("DDOSGUARD_ENFORCER_SOCKET") or None,
            max_blocks_per_minute=int(e.get("DDOSGUARD_BREAKER_MAX_BLOCKS_PER_MIN", "20")),
            breaker_cooldown_s=float(e.get("DDOSGUARD_BREAKER_COOLDOWN_S", "300")),
            requests_per_minute=int(e.get("DDOSGUARD_REQUESTS_PER_MINUTE", "120")),
            pipeline=PipelineConfig(
                src_max_pps=float(e.get("DDOSGUARD_SRC_MAX_PPS", "1000")),
                dst_max_pps=float(e.get("DDOSGUARD_DST_MAX_PPS", "5000")),
                syn_max_pps=float(e.get("DDOSGUARD_SYN_MAX_PPS", "200")),
                window_s=float(e.get("DDOSGUARD_RATE_WINDOW_S", "10")),
                persistence_windows=int(e.get("DDOSGUARD_ML_PERSISTENCE_WINDOWS", "3")),
                persistence_window_s=float(e.get("DDOSGUARD_ML_PERSISTENCE_WINDOW_S", "5")),
                persistence_min_packets=int(e.get("DDOSGUARD_ML_MIN_PACKETS", "100")),
            ),
        )


class RateLimiter:
    """Fixed one-minute window per client key. Small and in-process; one API replica only."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._hits: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        minute = int(time.time() // 60)
        with self._lock:
            if len(self._hits) > 10_000:  # bound memory: drop counters from older minutes
                self._hits = {k: v for k, v in self._hits.items() if v[0] == minute}
            m, n = self._hits.get(client, (minute, 0))
            n = n + 1 if m == minute else 1
            self._hits[client] = (minute, n)
            return n <= self.per_minute


# --- request models --------------------------------------------------------------

NonNegFinite = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Port = Annotated[int, Field(ge=0, le=65535)]


def _field_name(cic: str) -> str:
    return re.sub(r"\W+", "_", cic).strip("_").lower()


FlowFeatures = create_model(
    "FlowFeatures",
    __config__=ConfigDict(extra="forbid", populate_by_name=False),
    **{_field_name(c): (NonNegFinite, Field(alias=c)) for c in BASE_FEATURES},
)


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: Port
    dst_port: Port
    first_seen_us: Annotated[int, Field(ge=0)]
    last_seen_us: Annotated[int, Field(ge=0)]
    features: FlowFeatures  # type: ignore[valid-type]

    @model_validator(mode="after")
    def _times_ordered(self):
        if self.last_seen_us < self.first_seen_us:
            raise ValueError("last_seen_us must be >= first_seen_us")
        return self


class FlowBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flows: Annotated[list[FlowRecord], Field(min_length=1, max_length=MAX_FLOWS_PER_REQUEST)]


def batch_to_frame(batch: FlowBatch) -> pd.DataFrame:
    rows = []
    for f in batch.flows:
        feats = f.features.model_dump(by_alias=True)
        rows.append({"src_ip": str(f.src_ip), "dst_ip": str(f.dst_ip), "src_port": f.src_port, "dst_port": f.dst_port,
                     "first_seen_us": f.first_seen_us, "last_seen_us": f.last_seen_us, **feats})
    return pd.DataFrame(rows)


# --- app -------------------------------------------------------------------------

def create_app(settings: Settings | None = None, detector: Detector | None = None,
               mitigator: Mitigator | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    if len(settings.api_key) < MIN_API_KEY_LENGTH:
        raise RuntimeError(f"DDOSGUARD_API_KEY must be set and at least {MIN_API_KEY_LENGTH} characters")

    detector = detector or Detector(Path(settings.model_dir) if settings.model_dir else None)
    mitigator = mitigator or Mitigator(settings.mitigation_mode, settings.mitigation_ttl_s,
                                       settings.protected_cidrs, settings.webhook_url,
                                       enforcer_socket=settings.enforcer_socket,
                                       max_blocks_per_minute=settings.max_blocks_per_minute,
                                       breaker_cooldown_s=settings.breaker_cooldown_s)
    try:
        signing_key = private_key_from_hex(settings.audit_signing_key) if settings.audit_signing_key else None
    except ValueError:
        raise RuntimeError("AUDIT_SIGNING_PRIVATE_KEY must be 64 hex characters (raw Ed25519 key)") from None
    audit = AuditLog(settings.audit_db, signing_key)
    pipeline = DetectionPipeline(detector, audit, mitigator, settings.pipeline)
    metrics = Metrics(audit, mitigator)
    limiter = RateLimiter(settings.requests_per_minute)
    expected_key = settings.api_key.encode()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        async def expiry_loop():
            while True:
                await asyncio.sleep(5)
                try:
                    metrics.expired.inc(len(await asyncio.to_thread(pipeline.expire)))
                except Exception:  # keep the loop alive; the error is logged, not returned
                    log.exception("mitigation expiry failed")
        task = asyncio.create_task(expiry_loop())
        audit.append("service_start", {"mitigation_mode": mitigator.mode, "model_artifacts": detector.manifest["artifacts"]})
        yield
        task.cancel()

    app = FastAPI(title="ddosguard", version="2.0.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.pipeline, app.state.audit, app.state.metrics = pipeline, audit, metrics

    @app.middleware("http")
    async def guard(request: Request, call_next):
        length = request.headers.get("content-length")
        if request.method == "POST" and length is None:
            # A chunked body has no declared size and could be unbounded: refuse it before reading.
            return JSONResponse({"detail": "Content-Length required"}, status_code=411)
        if length is not None and (not length.isdigit() or int(length) > settings.max_body_bytes):
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        if request.url.path.startswith("/v1/"):
            client = request.client.host if request.client else "unknown"
            if not limiter.allow(client):
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
        return await call_next(request)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "invalid")} for e in exc.errors()[:20]]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        request_id = uuid.uuid4().hex[:12]
        log.exception("unhandled error, request_id=%s", request_id)
        return JSONResponse({"detail": "internal error", "request_id": request_id}, status_code=500)

    api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

    def require_key(key: str | None = Depends(api_key_header)) -> None:
        if not key or not secrets.compare_digest(key.encode(), expected_key):
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    auth = [Depends(require_key)]

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/metrics")
    def prometheus_metrics():
        # Unauthenticated, like most Prometheus targets: counts only, no addresses or payloads.
        return Response(metrics.render(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/v1/flows", dependencies=auth)
    def score_flows(batch: FlowBatch):
        result = pipeline.process(batch_to_frame(batch))
        metrics.record(result)
        return result

    @app.post("/v1/pcap", dependencies=auth)
    async def score_pcap(request: Request):
        body = await request.body()  # Content-Length is required and capped by the middleware
        if not body:
            raise HTTPException(status_code=400, detail="empty body; send the pcap bytes")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "upload.pcap"
            path.write_bytes(body)
            try:
                flows = await asyncio.to_thread(flows_from_pcap, path)
            except ValueError:
                raise HTTPException(status_code=400, detail="not a supported pcap file") from None
        result = await asyncio.to_thread(pipeline.process, flows)
        metrics.record(result)
        return result

    @app.get("/v1/audit", dependencies=auth)
    def audit_entries(after_seq: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=500)] = 100):
        return {"entries": audit.entries(after_seq, limit)}

    @app.get("/v1/audit/verify", dependencies=auth)
    def audit_verify():
        r = audit.verify()
        return {"ok": r.ok, "entries": r.entries, "head_seq": r.head_seq, "head_hash": r.head_hash, "error": r.error}

    @app.get("/v1/mitigations", dependencies=auth)
    def mitigations():
        return {"mode": mitigator.mode, "active": mitigator.active()}

    return app

