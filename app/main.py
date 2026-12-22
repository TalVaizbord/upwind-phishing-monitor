import json
import logging
from logging.handlers import RotatingFileHandler
import os
import socket
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response

from app.cache import (
    check_cache_connection,
    get_cached_history,
    get_cached_report,
    invalidate_history_cache,
    set_cached_history,
    set_cached_report,
)
from app.database import check_db_connection, get_scan_history, init_db, save_scan
from app.detector import analyze_email

HOSTNAME = socket.gethostname()
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB safety limit


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON for CloudWatch Logs Insights."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "host": HOSTNAME,
            "message": record.getMessage(),
        }
        extra_data = getattr(record, "extra_data", None)
        if isinstance(extra_data, dict):
            payload.update(extra_data)
        return json.dumps(payload)


def setup_logger() -> logging.Logger:
    logger = logging.getLogger("phishing_detector")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = JsonFormatter()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    log_file = os.getenv("LOG_FILE")
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,  # 5 MB per file
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


logger = setup_logger()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    logger.info("Application started", extra={"extra_data": {"event": "startup"}})
    yield
    logger.info("Application shutting down", extra={"extra_data": {"event": "shutdown"}})


app = FastAPI(title="Email Phishing Detector", version="1.1.0", lifespan=lifespan)


@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    # Skip noisy healthy ALB pings; log only failed health checks or regular traffic
    if request.url.path == "/health" and response.status_code == 200:
        return response

    log_fn = logger.error if response.status_code >= 500 else (
        logger.warning if response.status_code >= 400 else logger.info
    )
    log_fn(
        f"{request.method} {request.url.path} -> {response.status_code}",
        extra={
            "extra_data": {
                "event": "http_request",
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "client_ip": request.client.host if request.client else "unknown",
            }
        },
    )
    return response


@app.get("/", include_in_schema=False)
def serve_ui():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@app.get("/health")
def health_check():
    db_ok = check_db_connection()
    cache_status = check_cache_connection()
    payload = {
        "status": "healthy" if db_ok else "unhealthy",
        "database": "connected" if db_ok else "disconnected",
        "cache": cache_status,
        "host": HOSTNAME,
    }
    if not db_ok:
        logger.error("Health check failed: database unreachable", extra={"extra_data": payload})
        return JSONResponse(status_code=503, content=payload)
    return payload


@app.post("/api/scan")
async def scan_email(
    file: UploadFile | None = File(default=None),
    email_text: str | None = Form(default=None),
):
    raw_content = ""
    filename = "pasted_email.txt"

    if file and file.filename:
        raw_bytes = await file.read()
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds 2 MB limit.")
        raw_content = raw_bytes.decode("utf-8", errors="replace").strip()
        filename = Path(file.filename).name
    elif email_text and email_text.strip():
        raw_content = email_text.strip()
    else:
        raise HTTPException(
            status_code=400,
            detail="Please upload an email file or paste email content.",
        )

    if not raw_content:
        raise HTTPException(status_code=400, detail="Email content is empty.")

    cached_report = get_cached_report(raw_content)
    if cached_report is not None:
        report = cached_report
        cache_hit = True
    else:
        report = analyze_email(raw_content)
        set_cached_report(raw_content, report)
        cache_hit = False

    saved = save_scan(report, filename=filename, source="web")
    invalidate_history_cache()

    logger.info(
        "Email scan completed",
        extra={
            "extra_data": {
                "event": "email_scanned",
                "scan_id": saved["id"],
                "filename": filename,
                "risk_score": saved["risk_score"],
                "risk_level": saved["risk_level"],
                "is_phishing": saved["is_phishing"],
                "indicator_count": len(saved["indicators"]),
                "cache_hit": cache_hit,
            }
        },
    )
    return {**saved, "cache_hit": cache_hit}


@app.get("/api/history")
def list_history(limit: int = 20):
    safe_limit = max(1, min(limit, 100))
    cached_items = get_cached_history(safe_limit)
    if cached_items is not None:
        return {"host": HOSTNAME, "cache_hit": True, "items": cached_items}

    items = get_scan_history(limit=safe_limit)
    set_cached_history(safe_limit, items)
    return {"host": HOSTNAME, "cache_hit": False, "items": items}