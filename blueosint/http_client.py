"""Shared HTTP client policy for external intelligence providers."""
import logging
import os
from urllib.parse import urlsplit

from requests import Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

_LOG = logging.getLogger(__name__)


def _positive_int_env(name, default, minimum=0, maximum=10):
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        _LOG.warning("Invalid %s; using default %s", name, default)
        return default
    if not minimum <= value <= maximum:
        _LOG.warning("%s must be between %s and %s; using default %s",
                     name, minimum, maximum, default)
        return default
    return value


def _nonnegative_float_env(name, default, maximum=30.0):
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        _LOG.warning("Invalid %s; using default %s", name, default)
        return default
    if not 0 <= value <= maximum:
        _LOG.warning("%s must be between 0 and %s; using default %s",
                     name, maximum, default)
        return default
    return value


def _build_session():
    retries = Retry(
        total=_positive_int_env("BLUEOSINT_HTTP_RETRIES", 3),
        connect=3,
        read=2,
        status=3,
        backoff_factor=_nonnegative_float_env("BLUEOSINT_HTTP_BACKOFF", 0.5),
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(("GET", "HEAD", "OPTIONS")),
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    session = Session()
    adapter = HTTPAdapter(max_retries=retries, pool_connections=10, pool_maxsize=20)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


_SESSION = _build_session()
_DEFAULT_TIMEOUT = _nonnegative_float_env("BLUEOSINT_HTTP_TIMEOUT", 15.0, 120.0) or 15.0


def _safe_endpoint(url):
    """Return scheme/host/path only; never log API query parameters."""
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def request_get(url, *, timeout=None, **kwargs):
    """GET with a finite timeout, bounded retries, and rate-limit diagnostics."""
    effective_timeout = timeout if timeout is not None else _DEFAULT_TIMEOUT
    try:
        response = _SESSION.get(url, timeout=effective_timeout, **kwargs)
        if response.status_code == 429:
            _LOG.warning("Provider rate limit returned for %s (Retry-After=%s)",
                         _safe_endpoint(response.url),
                         response.headers.get("Retry-After"))
        return response
    except Exception:
        _LOG.exception("HTTP GET failed for %s", _safe_endpoint(url))
        raise


def request_post(url, *, timeout=None, **kwargs):
    """POST with a finite timeout. POST is not retried to avoid duplicate alerts."""
    try:
        response = _SESSION.post(url, timeout=timeout or _DEFAULT_TIMEOUT, **kwargs)
        if response.status_code == 429:
            _LOG.warning("Webhook rate limit returned for %s (Retry-After=%s)",
                         _safe_endpoint(response.url),
                         response.headers.get("Retry-After"))
        return response
    except Exception:
        _LOG.exception("HTTP POST failed for %s", _safe_endpoint(url))
        raise
