import hashlib
import json
import logging
import os
from typing import Any

import redis

logger = logging.getLogger("phishing_detector")

_redis_client: redis.Redis | None = None
_redis_initialized = False


def _get_client() -> redis.Redis | None:
    """Lazily initialize Redis client if REDIS_URL is configured."""
    global _redis_client, _redis_initialized

    if _redis_initialized:
        return _redis_client

    _redis_initialized = True
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return None

    _redis_client = redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
    )
    return _redis_client


def check_cache_connection() -> str:
    """Return 'connected', 'disconnected', or 'disabled'."""
    client = _get_client()
    if client is None:
        return "disabled"
    try:
        client.ping()
        return "connected"
    except Exception as exc:
        logger.warning(
            "Redis health check failed",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )
        return "disconnected"


def _report_key(raw_content: str) -> str:
    digest = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
    return f"scan_report:{digest}"


def get_cached_report(raw_content: str) -> dict[str, Any] | None:
    client = _get_client()
    if client is None:
        return None
    try:
        cached = client.get(_report_key(raw_content))
        return json.loads(cached) if cached else None
    except Exception as exc:
        logger.warning(
            "Redis get_cached_report failed; falling back to live analysis",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )
        return None


def set_cached_report(raw_content: str, report: dict[str, Any], ttl_seconds: int = 3600) -> None:
    client = _get_client()
    if client is None:
        return
    try:
        client.setex(_report_key(raw_content), ttl_seconds, json.dumps(report, default=str))
    except Exception as exc:
        logger.warning(
            "Redis set_cached_report failed",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )


def get_cached_history(limit: int) -> list[dict[str, Any]] | None:
    client = _get_client()
    if client is None:
        return None
    try:
        cached = client.get(f"scan_history:{limit}")
        return json.loads(cached) if cached else None
    except Exception as exc:
        logger.warning(
            "Redis get_cached_history failed; falling back to RDS",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )
        return None


def set_cached_history(limit: int, items: list[dict[str, Any]], ttl_seconds: int = 60) -> None:
    client = _get_client()
    if client is None:
        return
    try:
        client.setex(f"scan_history:{limit}", ttl_seconds, json.dumps(items, default=str))
    except Exception as exc:
        logger.warning(
            "Redis set_cached_history failed",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )


def invalidate_history_cache() -> None:
    """Clear cached history entries using non-blocking SCAN after a new scan is saved."""
    client = _get_client()
    if client is None:
        return
    try:
        keys = list(client.scan_iter(match="scan_history:*", count=100))
        if keys:
            client.delete(*keys)
    except Exception as exc:
        logger.warning(
            "Redis invalidate_history_cache failed",
            extra={"extra_data": {"event": "cache_error", "error": str(exc)}},
        )