"""
generate_data.py -- Synthetic threat-report dataset generator.
Deterministic (fixed seed). No network, no downloads.

Outputs two objects used by train.py:
  load_dataset() -> (texts, labels, ground_truth_iocs)
    texts            : list of str (one report per entry)
    labels           : list of str (category: phishing | malware | apt)
    ground_truth_iocs: list of dict (IOCs that were embedded in each report)
"""

import random
import re

SEED = 42
NUM_SAMPLES = 800
CATEGORIES = ["phishing", "malware", "apt"]


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------

_IPS = [
    "192.168.1.{}".format(i) for i in range(1, 50)
] + [
    "10.0.0.{}".format(i) for i in range(1, 30)
] + [
    "185.220.101.{}".format(i) for i in range(1, 20)
] + [
    "91.108.4.{}".format(i) for i in range(1, 15)
]

_DOMAINS = [
    "evil-corp.ru", "malware-c2.net", "phish-bank.com", "apt-staging.io",
    "dropper-cdn.xyz", "exfil-server.top", "beacon-host.cc",
    "update-check.site", "fake-login.online", "data-harvest.club",
    "threatactor.eu", "cobalt-c2.io", "redteam-infra.dev",
    "campaign-track.net", "payload-drop.pw",
]

_URLS = [
    "http://evil-corp.ru/payload.exe",
    "https://phish-bank.com/login/secure",
    "http://malware-c2.net/gate?id=1",
    "https://dropper-cdn.xyz/stage2.bin",
    "http://exfil-server.top/upload",
    "http://beacon-host.cc/check-in",
    "https://fake-login.online/auth",
    "http://data-harvest.club/collect",
    "http://update-check.site/dl/update.exe",
    "https://cobalt-c2.io/beacon",
]

_MD5_HASHES = [
    "d41d8cd98f00b204e9800998ecf8427e",
    "098f6bcd4621d373cade4e832627b4f6",
    "5d41402abc4b2a76b9719d911017c592",
    "7215ee9c7d9dc229d2921a40e899ec5f",
    "b026324c6904b2a9cb4b88d6d61c81d1",
]

_SHA1_HASHES = [
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
    "f1d2d2f924e986ac86fdf7b36c94bcdf32beec15",
    "1f8ac10f23c5b5bc1167bda84b833e5c057a77d2",
    "7448d8798a4380162d4b56f9b452e2f6f9e24e7a",
]

_SHA256_HASHES = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    "b94f6f125c79e3a5ffaa826f584c10d52ada669e6762051b826b55776d05a8a7",
    "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4",
    "09f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a8",
]

_CVES = [
    "CVE-2021-44228", "CVE-2022-30190", "CVE-2023-23397",
    "CVE-2021-34527", "CVE-2020-1472", "CVE-2022-26134",
    "CVE-2019-0708",  "CVE-2023-20887", "CVE-2021-26855",
]

# Category-flavored sentence fragments.
_PHRASES = {
    "phishing": [
        "A phishing campaign was observed targeting bank customers.",
        "The lure document impersonated a tax authority invoice.",
        "Credential harvesting page mimicked the corporate VPN portal.",
        "Spear-phishing email contained a malicious macro attachment.",
        "The campaign used urgency language to prompt immediate action.",
        "Email headers showed spoofed sender domain.",
        "Victims were redirected to a fake Office365 login page.",
        "The phishing kit rotated landing pages every 6 hours.",
    ],
    "malware": [
        "A new dropper was observed deploying a RAT payload.",
        "The malware established persistence via a scheduled task.",
        "Ransomware encrypted files and dropped a ransom note.",
        "The loader fetched a second-stage shellcode from its C2.",
        "Process injection into svchost.exe was detected.",
        "The sample used obfuscated PowerShell to evade defenses.",
        "Exfiltration of credentials via DNS tunneling was observed.",
        "The malware deleted shadow copies before encrypting files.",
    ],
    "apt": [
        "A nation-state actor was attributed to the intrusion.",
        "Lateral movement via pass-the-hash technique was detected.",
        "Long-dwell-time intrusion spanning several months was uncovered.",
        "Spear-phishing delivered a custom implant with C2 over HTTPS.",
        "Supply chain compromise introduced a backdoored update package.",
        "Living-off-the-land binaries were abused for persistence.",
        "Data staged in a temp directory before exfiltration.",
        "The threat actor used valid credentials obtained via brute-force.",
    ],
}


def _random_md5(rng):
    return rng.choice(_MD5_HASHES)

def _random_sha1(rng):
    return rng.choice(_SHA1_HASHES)

def _random_sha256(rng):
    return rng.choice(_SHA256_HASHES)

def _random_ip(rng):
    return rng.choice(_IPS)

def _random_domain(rng):
    return rng.choice(_DOMAINS)

def _random_url(rng):
    return rng.choice(_URLS)

def _random_cve(rng):
    return rng.choice(_CVES)


def _build_report(rng, category):
    """Build one synthetic report string and its ground-truth IOC dict."""
    phrases = _PHRASES[category]
    sentences = rng.sample(phrases, k=rng.randint(2, 4))

    iocs = {"ipv4": [], "domain": [], "url": [], "md5": [], "sha1": [], "sha256": [], "cve": []}

    # Decide which IOC types to embed (vary per sample).
    choices = rng.sample(["ip", "domain", "url", "md5", "sha1", "sha256", "cve"],
                         k=rng.randint(2, 4))

    ioc_sentences = []
    for c in choices:
        if c == "ip":
            val = _random_ip(rng)
            ioc_sentences.append("Command-and-control server observed at {}.".format(val))
            if val not in iocs["ipv4"]:
                iocs["ipv4"].append(val)
        elif c == "domain":
            val = _random_domain(rng)
            ioc_sentences.append("Malicious domain {} was used for staging.".format(val))
            if val not in iocs["domain"]:
                iocs["domain"].append(val)
        elif c == "url":
            val = _random_url(rng)
            ioc_sentences.append("Payload delivered from {}.".format(val))
            if val not in iocs["url"]:
                iocs["url"].append(val)
        elif c == "md5":
            val = _random_md5(rng)
            ioc_sentences.append("Sample MD5: {}.".format(val))
            if val not in iocs["md5"]:
                iocs["md5"].append(val)
        elif c == "sha1":
            val = _random_sha1(rng)
            ioc_sentences.append("SHA1 of implant: {}.".format(val))
            if val not in iocs["sha1"]:
                iocs["sha1"].append(val)
        elif c == "sha256":
            val = _random_sha256(rng)
            ioc_sentences.append("SHA256 hash: {}.".format(val))
            if val not in iocs["sha256"]:
                iocs["sha256"].append(val)
        elif c == "cve":
            val = _random_cve(rng)
            ioc_sentences.append("Exploited vulnerability {}.".format(val))
            if val not in iocs["cve"]:
                iocs["cve"].append(val)

    all_sentences = sentences + ioc_sentences
    rng.shuffle(all_sentences)
    text = " ".join(all_sentences)
    return text, iocs


def load_dataset():
    """Return (texts, labels, ground_truth_iocs) -- deterministic, offline."""
    rng = random.Random(SEED)
    texts, labels, gt_iocs = [], [], []
    for _ in range(NUM_SAMPLES):
        cat = rng.choice(CATEGORIES)
        text, iocs = _build_report(rng, cat)
        texts.append(text)
        labels.append(cat)
        gt_iocs.append(iocs)
    return texts, labels, gt_iocs


if __name__ == "__main__":
    texts, labels, gt_iocs = load_dataset()
    from collections import Counter
    print("Generated {} reports.".format(len(texts)))
    print("Category distribution:", Counter(labels))
    print("\nSample report [0]:")
    print(texts[0])
    print("Ground-truth IOCs:", gt_iocs[0])
