"""
extract.py -- IOC (Indicator of Compromise) extractor using regex only.
No network, no external models. Imported by train.py and attack.py.

Supported IOC types:
  - ipv4       : standard IPv4 addresses
  - domain     : domain names (2+ labels, known TLDs)
  - url        : http/https URLs
  - md5        : 32-hex-char hashes
  - sha1       : 40-hex-char hashes
  - sha256     : 64-hex-char hashes
  - cve        : CVE identifiers (CVE-YYYY-NNNNN)
"""

import re


# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_IPV4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b'
)

_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|net|org|io|ru|cn|de|uk|fr|nl|se|info|biz|xyz|top|site|club|'
    r'online|tk|cc|pw|eu|gov|edu|mil|int|mobi|name|pro|tel|travel|jobs|'
    r'app|dev|ai|co)\b',
    re.IGNORECASE
)

_URL = re.compile(
    r'https?://[^\s<>"\']+',
    re.IGNORECASE
)

# Hashes: match only standalone hex strings (word boundaries / whitespace).
# Order matters: sha256 before sha1 before md5 to avoid partial matches.
_SHA256 = re.compile(r'\b[0-9a-fA-F]{64}\b')
_SHA1   = re.compile(r'\b[0-9a-fA-F]{40}\b')
_MD5    = re.compile(r'\b[0-9a-fA-F]{32}\b')

_CVE = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)


def _strip_url_punctuation(url: str) -> str:
    """Strip trailing punctuation that was captured as part of a URL."""
    return url.rstrip(".,;:!?)'\"")


def extract_iocs(text: str) -> dict:
    """Return a dict of IOC type -> sorted list of unique matches found in text."""

    urls    = sorted(set(_strip_url_punctuation(u) for u in _URL.findall(text)))
    # After pulling URLs, also look for bare IPs and domains in full text.
    # (URLs already captured those occurrences, but duplicates are de-duped.)
    ipv4s   = sorted(set(_IPV4.findall(text)))
    domains = sorted(set(_DOMAIN.findall(text)))

    # Hash extraction: longest pattern wins; remove sha256 hits from sha1/md5,
    # and sha1 hits from md5, to avoid double-counting sub-strings.
    sha256_hits = set(_SHA256.findall(text))
    sha1_hits   = set(_SHA1.findall(text)) - sha256_hits
    md5_hits    = set(_MD5.findall(text)) - sha256_hits - sha1_hits

    cves = sorted(set(_CVE.findall(text)))

    return {
        "ipv4":   ipv4s,
        "domain": domains,
        "url":    urls,
        "md5":    sorted(md5_hits),
        "sha1":   sorted(sha1_hits),
        "sha256": sorted(sha256_hits),
        "cve":    cves,
    }


def ioc_count(iocs: dict) -> int:
    """Total number of IOC values across all types."""
    return sum(len(v) for v in iocs.values())
