import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
import trafilatura

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; cti-report-bot/1.0)"}
MAX_BYTES = 3_000_000


def is_public(url):
    """社内・ローカルのアドレスへの接続を防ぐ"""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        for info in socket.getaddrinfo(p.hostname, None):
            if not ipaddress.ip_address(info[4][0]).is_global:
                return False
    except Exception:
        return False
    return True


def fetch_article_text(url, max_chars=6000):
    """記事本文を取得して返す。取得できなければ空文字"""
    cur = url
    try:
        for _ in range(4):
            if not is_public(cur):
                return ""
            r = requests.get(cur, headers=HEADERS, timeout=15, allow_redirects=False, stream=True)
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                cur = urljoin(cur, r.headers["Location"])
                continue
            break
        else:
            return ""
        if r.status_code != 200:
            return ""
        ctype = r.headers.get("Content-Type", "").lower()
        if ctype and not any(k in ctype for k in ("html", "xml", "text")):
            return ""
        buf = b""
        for chunk in r.iter_content(65536):
            buf += chunk
            if len(buf) > MAX_BYTES:
                break
        text = trafilatura.extract(buf, include_comments=False, include_tables=False, favor_precision=True)
        return (text or "").strip()[:max_chars]
    except Exception:
        return ""
