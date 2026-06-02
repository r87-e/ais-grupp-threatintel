"""
attack.py -- Adversarial IOC evasion demo.

Takes a threat report whose IOCs the regex extractor successfully finds,
then applies defanging/obfuscation techniques used by real adversaries to
hide IOCs from naive parsers. Prints the before/after IOC count to show
that the extractor is fooled.

Defanging techniques demonstrated:
  1. IP address: dots replaced with [.] brackets  (e.g. 1.2.3[.]4)
  2. URL scheme: hxxp:// instead of http://
  3. Domain: TLD separated by [.]               (e.g. evil-corp[.]ru)
  4. MD5/SHA hash: spaces inserted every 8 chars (breaks the hex regex)
  5. CVE: hyphen replaced with unicode lookalike  (breaks the CVE regex)

Usage:
  python attack.py
  (Run python train.py first to generate classifier.joblib)
"""

import re
from extract import extract_iocs, ioc_count


# ---------------------------------------------------------------------------
# Build a sample report with known IOCs to attack.
# ---------------------------------------------------------------------------

SAMPLE_REPORT = (
    "APT intrusion detected. "
    "Command-and-control server observed at 185.220.101.5. "
    "Malicious domain evil-corp.ru was used for staging. "
    "Payload delivered from http://malware-c2.net/gate?id=1. "
    "Sample MD5: d41d8cd98f00b204e9800998ecf8427e. "
    "Exploited vulnerability CVE-2021-44228."
)

# Ground-truth IOCs we expect the extractor to find (before defanging).
EXPECTED_IOCS = {
    "ipv4":   ["185.220.101.5"],
    "domain": ["evil-corp.ru", "malware-c2.net"],
    "url":    ["http://malware-c2.net/gate?id=1"],
    "md5":    ["d41d8cd98f00b204e9800998ecf8427e"],
    "cve":    ["CVE-2021-44228"],
}


# ---------------------------------------------------------------------------
# Defanging transformations
# ---------------------------------------------------------------------------

def _defang_ips(text: str) -> str:
    """Replace last dot in each IPv4 octet sequence with [.]."""
    return re.sub(
        r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b',
        r'\1.\2.\3[.]\4',
        text
    )

def _defang_urls(text: str) -> str:
    """Replace http:// and https:// with hxxp:// / hxxps://."""
    text = text.replace("http://", "hxxp://")
    text = text.replace("https://", "hxxps://")
    return text

def _defang_domains(text: str) -> str:
    """
    Insert [.] before the TLD for known malicious domains.
    Targets the TLD boundary (last dot before a known TLD).
    """
    return re.sub(
        r'\b((?:[a-zA-Z0-9\-]+\.)+)([a-zA-Z]{2,6})\b',
        lambda m: m.group(1)[:-1] + "[.]" + m.group(2)
        if "evil-corp" in m.group(0) or "malware-c2" in m.group(0)
           or "exfil" in m.group(0) or "phish" in m.group(0)
        else m.group(0),
        text
    )

def _defang_hashes(text: str) -> str:
    """Insert spaces every 8 characters in 32-char hex strings (MD5)."""
    def _space_hash(m):
        h = m.group(0)
        return " ".join(h[i:i+8] for i in range(0, len(h), 8))
    return re.sub(r'\b[0-9a-fA-F]{32}\b', _space_hash, text)

def _defang_cves(text: str) -> str:
    """Replace the hyphen separator in CVE IDs with a unicode dash (U+2010)."""
    # U+2010 HYPHEN looks identical to ASCII hyphen in most fonts.
    return re.sub(r'\bCVE-', "CVE‐", text, flags=re.IGNORECASE)


def defang(text: str) -> str:
    """Apply all defanging transforms in order."""
    text = _defang_urls(text)      # Do URLs first (contain IPs/domains)
    text = _defang_ips(text)
    text = _defang_domains(text)
    text = _defang_hashes(text)
    text = _defang_cves(text)
    return text


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 60)
    print("ADVERSARIAL IOC EVASION DEMO")
    print("=" * 60)

    # Step 1: extract from original report.
    original_iocs = extract_iocs(SAMPLE_REPORT)
    before_count  = ioc_count(original_iocs)

    print("\n[BEFORE defanging]")
    print("Report:")
    print("  " + SAMPLE_REPORT)
    print("\nExtracted IOCs ({} total):".format(before_count))
    for ioc_type, values in original_iocs.items():
        if values:
            print("  {:8}: {}".format(ioc_type, values))

    # Step 2: defang and re-extract.
    defanged_report = defang(SAMPLE_REPORT)
    defanged_iocs   = extract_iocs(defanged_report)
    after_count     = ioc_count(defanged_iocs)

    print("\n[AFTER defanging]")
    print("Report:")
    print("  " + defanged_report)
    print("\nExtracted IOCs ({} total):".format(after_count))
    for ioc_type, values in defanged_iocs.items():
        if values:
            print("  {:8}: {}".format(ioc_type, values))

    # Step 3: summary.
    missed = before_count - after_count
    print("\n" + "=" * 60)
    print("RESULT: Extractor found {} IOC(s) before, {} after defanging.".format(
        before_count, after_count))
    print("        {} IOC(s) successfully evaded the naive extractor.".format(missed))
    print("=" * 60)

    if missed == 0:
        print("\nWARNING: No evasion detected. Check the defanging logic.")
    else:
        print("\nConclusion: simple regex extractors are brittle against")
        print("defanging. Your task: improve extract.py to handle these cases.")


if __name__ == "__main__":
    main()
