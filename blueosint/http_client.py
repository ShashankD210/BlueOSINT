"""Shared HTTP client policy for external intelligence providers."""
import logging
import os
from requests import Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

_LOG = logging.getLogger(__name__)

def _build_session():
    retries = Retry(
        total=int(os.getenv("BLUEOSINT_HTTP_RETRIES", "3")),
        connect=3, read=2, status=3,
        backoff_factor=float(os.getenv("BLUEOSINT_HTTP_BACKOFF", "0.5")),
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
_DEFAULT_TIMEOUT = float(os.getenv("BLUEOSINT_HTTP_TIMEOUT", "15"))

def request_get(url, *, timeout=None, **kwargs):
    """GET with a finite timeout, retry/backoff, and rate-limit handling."""
    effective_timeout = timeout if timeout is not None else _DEFAULT_TIMEOUT
    try:
        response = _SESSION.get(url, timeout=effective_timeout, **kwargs)
        if response.status_code == 429:
            _LOG.warning("Provider rate limit returned for %s", response.url)
        return response
    except Exception:
        _LOG.exception("HTTP GET failed for %s", url)
        raise

def request_post(url, *, timeout=None, **kwargs):
    """POST with a finite timeout. POST is not retried to avoid duplicate alerts."""
    try:
        response = _SESSION.post(url, timeout=timeout or _DEFAULT_TIMEOUT, **kwargs)
        if response.status_code == 429:
            _LOG.warning("Webhook rate limit returned for %s", response.url)
        return response
    except Exception:
        _LOG.exception("HTTP POST failed for %s", url)
        raise
