"""Site matching between the URL reported by the browser and card entries.

Rules:
1. Scheme: an https page never gets an http entry automatically; on an http page
   every match is manual-only.
2. Host: exact host ranks first; an entry for example.com also matches
   login.example.com (never the reverse).
3. A leading "www." is ignored.
4. If the entry URL has a port, it must match.
5. Path only ranks results.
6. Wildcards (*.example.co.uk) never cover a public suffix.
7. A submit URL on another registrable domain than both page and entry makes the
   match manual-only.
8. Results are sorted by rank; the extension auto-fills only a single match.
"""

import ipaddress
import logging
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

DEFAULT_PORTS = {"http": 80, "https": 443}

RANK_EXACT_HOST = 100
RANK_SUBDOMAIN = 50
RANK_WILDCARD = 40
MAX_PATH_BONUS = 30


class _FallbackPsl:
    """Used only if publicsuffixlist is missing: treats the last label as the suffix,
    plus a few common two-level suffixes. Logged loudly because it is weaker."""

    TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                 "co.jp", "co.nz", "com.br", "co.in", "co.za", "com.cn", "github.io"}

    def publicsuffix(self, host: str) -> str:
        parts = host.split(".")
        if len(parts) >= 2 and ".".join(parts[-2:]) in self.TWO_LEVEL:
            return ".".join(parts[-2:])
        return parts[-1]

    def is_public(self, host: str) -> bool:
        return self.publicsuffix(host) == host

    def privatesuffix(self, host: str) -> Optional[str]:
        suffix = self.publicsuffix(host)
        if host == suffix:
            return None
        rest = host[: -len(suffix) - 1].split(".")
        return f"{rest[-1]}.{suffix}"


def _load_psl():
    try:
        from publicsuffixlist import PublicSuffixList
        return PublicSuffixList()
    except ImportError:
        logger.warning("publicsuffixlist not installed: using a minimal built-in suffix list")
        return _FallbackPsl()


_PSL = _load_psl()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host or _is_ip(host):
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass  # leave as is; it simply won't match anything else
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host


def registrable_domain(host: str) -> str:
    if _is_ip(host):
        return host
    return _PSL.privatesuffix(host) or host


def is_public_suffix(host: str) -> bool:
    if _is_ip(host):
        return False
    return bool(_PSL.is_public(host))


@dataclass
class ParsedUrl:
    scheme: Optional[str]  # None when the entry URL has no scheme
    host: str
    port: Optional[int]  # explicit port only
    path: str

    def effective_port(self) -> Optional[int]:
        if self.port is not None:
            return self.port
        return DEFAULT_PORTS.get(self.scheme or "https")


def parse_url(url: str) -> Optional[ParsedUrl]:
    url = (url or "").strip()
    if not url:
        return None
    if "://" not in url:
        parts = urlsplit("//" + url)
        scheme = None
    else:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
    try:
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return None
    host = normalize_host(host)
    if not host:
        return None
    return ParsedUrl(scheme=scheme, host=host, port=port, path=parts.path or "/")


@dataclass
class MatchResult:
    rank: int
    auto_fill: bool = True
    reasons: List[str] = field(default_factory=list)


def _path_bonus(entry_path: str, page_path: str) -> int:
    entry_path = entry_path.rstrip("/")
    if entry_path and page_path.startswith(entry_path):
        return min(len(entry_path), MAX_PATH_BONUS)
    return 0


def match_url(page: ParsedUrl, entry_url: str) -> Optional[MatchResult]:
    """Match one entry URL against the page. Returns None if it does not match."""
    if page.scheme not in ("http", "https"):
        return None

    wildcard = entry_url.strip().split("://", 1)[-1].startswith("*.")
    if wildcard:
        entry_url = entry_url.replace("*.", "", 1)
    entry = parse_url(entry_url)
    if entry is None:
        return None

    result = MatchResult(rank=0)

    # Rule 2/6: host
    if wildcard:
        if is_public_suffix(entry.host):
            logger.warning("wildcard %s covers a public suffix: ignored", entry_url)
            return None
        if page.host == entry.host or page.host.endswith("." + entry.host):
            result.rank = RANK_WILDCARD
        else:
            return None
    elif page.host == entry.host:
        result.rank = RANK_EXACT_HOST
    elif page.host.endswith("." + entry.host) and not is_public_suffix(entry.host):
        result.rank = RANK_SUBDOMAIN
    else:
        return None

    # Rule 4: port
    if entry.port is not None and entry.port != page.effective_port():
        return None

    # Rule 1: scheme
    if page.scheme == "http":
        result.auto_fill = False
        result.reasons.append("page is not https")
    elif entry.scheme == "http":
        result.auto_fill = False
        result.reasons.append("entry was saved for http")

    # Rule 5: path ranking
    result.rank += _path_bonus(entry.path, page.path)
    return result


def match_entry(page_url: str, submit_url: Optional[str], entry_urls: List[str]) -> Optional[MatchResult]:
    """Best match of a page against an entry's URLs (the url field of its label, which may
    list several domains separated by spaces)."""
    page = parse_url(page_url)
    if page is None or page.scheme is None:
        return None

    best: Optional[MatchResult] = None
    entry_domains = set()
    for url in entry_urls:
        parsed = parse_url(url.replace("*.", "", 1))
        if parsed:
            entry_domains.add(registrable_domain(parsed.host))
        res = match_url(page, url)
        if res and (best is None or res.rank > best.rank):
            best = res
    if best is None:
        return None

    # Rule 7: form target on a third domain
    if submit_url:
        submit = parse_url(submit_url)
        if submit and submit.scheme in ("http", "https"):
            submit_domain = registrable_domain(submit.host)
            if submit_domain != registrable_domain(page.host) and submit_domain not in entry_domains:
                best.auto_fill = False
                best.reasons.append(f"form submits to another site ({submit.host})")
            if page.scheme == "https" and submit.scheme == "http":
                best.auto_fill = False
                best.reasons.append("form submits over http")
    return best


def compact_domain(page_url: str) -> str:
    """Domain stored in a new entry's label: the host (Punycode, without "www."), plus
    ":port" if it is not the scheme's default. E.g. https://www.example.com/login ->
    example.com, http://intranet:8080/ -> intranet:8080. The scheme is not stored: an
    http page is never auto-filled anyway (rule 1)."""
    page = parse_url(page_url)
    if page is None:
        return ""
    if page.port is None or page.port == DEFAULT_PORTS.get(page.scheme or "https"):
        return page.host
    return f"{page.host}:{page.port}"


def display_host(host: str) -> str:
    """Host for display: Punycode plus the Unicode form when they differ."""
    try:
        unicode_host = host.encode("ascii").decode("idna")
    except UnicodeError:
        return host
    return host if unicode_host == host else f"{unicode_host} ({host})"
