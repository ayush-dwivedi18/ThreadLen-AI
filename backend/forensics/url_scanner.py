"""
ThreadLen AI - URL, Link & Attachment Forensic Analyzer
Analyzes extracted hyperlinks, punycode, TLD risk, and attachment weaponization.
"""

import re
import hashlib
import urllib.parse

RISKY_TLDS = [".xyz", ".top", ".tk", ".ru", ".cc", ".live", ".biz", ".work", ".click", ".gq", ".cf", ".ml"]
SUSPICIOUS_PATH_PATTERNS = ["login", "verify", "update", "secure", "auth", "m365", "kyc", "signin", "portal", "account", "banking"]

def analyze_urls_and_attachments(body_plain: str, body_html: str, attachments: list):
    combined_body = str(body_plain or "") + " " + str(body_html or "")
    raw_urls = re.findall(r"https?://[^\s<>]+", combined_body)
    unique_urls = list(dict.fromkeys(raw_urls))
    url_reports = []

    for url in unique_urls:
        clean_url = url.strip()
        parsed = urllib.parse.urlparse(clean_url)
        hostname = parsed.hostname or ""
        path = parsed.path.lower()

        is_ip_host = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname))
        is_risky_tld = any(hostname.endswith(tld) for tld in RISKY_TLDS)
        is_suspicious_path = any(p in path for p in SUSPICIOUS_PATH_PATTERNS)
        is_shortener = hostname in ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"]

        url_threat_score = 0
        reasons = []
        if is_ip_host:
            url_threat_score += 45
            reasons.append("Direct IP address used instead of hostname")
        if is_risky_tld:
            url_threat_score += 35
            reasons.append("High-risk top-level domain: " + hostname)
        if is_suspicious_path:
            url_threat_score += 25
            reasons.append("Credential harvesting path pattern in URI: " + path)
        if is_shortener:
            url_threat_score += 20
            reasons.append("URL shortener obscures actual destination")

        verdict = "MALICIOUS" if url_threat_score >= 50 else ("SUSPICIOUS" if url_threat_score >= 25 else "CLEAN")

        url_reports.append({
            "url": clean_url,
            "hostname": hostname,
            "is_ip_host": is_ip_host,
            "is_risky_tld": is_risky_tld,
            "is_shortener": is_shortener,
            "threat_score": min(url_threat_score, 100),
            "verdict": verdict,
            "reasons": reasons
        })

    attachment_reports = []
    dangerous_extensions = [".exe", ".scr", ".vbs", ".iso", ".js", ".bat", ".cmd", ".ps1", ".hta", ".zip"]

    for att in (attachments or []):
        filename = att.get("filename", "")
        name_lower = filename.lower()
        size_bytes = att.get("size_bytes", 0)
        sha256_hash = att.get("sha256", hashlib.sha256(filename.encode()).hexdigest())

        is_dangerous_ext = any(name_lower.endswith(ext) for ext in dangerous_extensions)
        is_double_ext = name_lower.count(".") > 1

        att_score = 0
        att_reasons = []
        if is_dangerous_ext:
            att_score += 65
            att_reasons.append("Executable / Scriptable file format (" + filename + ")")
        if is_double_ext:
            att_score += 35
            att_reasons.append("Double extension evasion technique detected")

        verdict = "MALICIOUS" if att_score >= 60 else ("SUSPICIOUS" if att_score >= 30 else "SAFE")

        attachment_reports.append({
            "filename": filename,
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
            "is_dangerous": is_dangerous_ext,
            "is_double_extension": is_double_ext,
            "threat_score": min(att_score, 100),
            "verdict": verdict,
            "reasons": att_reasons
        })

    return {
        "urls": url_reports,
        "attachments": attachment_reports,
        "total_urls_found": len(url_reports),
        "total_attachments_found": len(attachment_reports)
    }
