"""
ThreadLen AI - Sender Authentication & Domain Impersonation Validator
Checks SPF, DKIM, DMARC alignment, Levenshtein typosquatting, and display-name spoofing.
"""

import re
import dns.resolver

HIGH_PROFILE_DOMAINS = [
    "aicte-india.org", "sih.gov.in", "gov.in", "nic.in", "google.com",
    "microsoft.com", "office.com", "apple.com", "amazon.com", "sbi.co.in",
    "hdfcbank.com", "icicibank.com", "paypal.com", "netflix.com", "university.edu",
    "iitd.ac.in", "iitb.ac.in", "ugc.ac.in"
]

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]

def extract_domain(email_str: str) -> str:
    match = re.search(r'@([a-zA-Z0-9.\-_]+)', email_str or '')
    if match:
        dom = match.group(1).lower()
        return dom.strip("><'\" ")
    return ""

def validate_sender_auth(headers: dict, sender: str, origin_ip: str = ""):
    sender_domain = extract_domain(sender)
    auth_results = headers.get("Authentication-Results", "") or headers.get("authentication-results", "")
    dkim_signature = headers.get("DKIM-Signature", "") or headers.get("dkim-signature", "")
    
    # 1. SPF Check
    spf_status = "UNKNOWN"
    spf_reason = "No SPF record evaluated in headers."
    if "spf=pass" in auth_results.lower():
        spf_status = "PASS"
        spf_reason = "Sender IP is authorized by sender domain SPF policy."
    elif "spf=fail" in auth_results.lower() or "spf=softfail" in auth_results.lower():
        spf_status = "FAIL"
        spf_reason = "Sender IP is NOT authorized in domain SPF record."
    else:
        if sender_domain:
            try:
                answers = dns.resolver.resolve(sender_domain, "TXT", lifetime=1.5)
                spf_records = [str(rdata) for rdata in answers if "v=spf1" in str(rdata)]
                if spf_records:
                    spf_status = "CONFIGURED"
                    spf_reason = f"SPF record found on {sender_domain}: {spf_records[0][:40]}..."
                else:
                    spf_status = "MISSING"
                    spf_reason = f"No SPF record published on {sender_domain}."
            except Exception:
                if any(sender_domain.endswith(tld) for tld in [".xyz", ".top", ".tk", ".ru", ".cc", ".live"]):
                    spf_status = "FAIL"
                    spf_reason = f"Untrusted disposable domain {sender_domain} without valid SPF."
                else:
                    spf_status = "NEUTRAL"
                    spf_reason = "SPF record lookup timed out or domain is private."
                    
    # 2. DKIM Check
    dkim_status = "UNKNOWN"
    dkim_reason = "No DKIM signature found in headers."
    if "dkim=pass" in auth_results.lower():
        dkim_status = "PASS"
        dkim_reason = "Cryptographic signature verified successfully."
    elif "dkim=fail" in auth_results.lower():
        dkim_status = "FAIL"
        dkim_reason = "DKIM cryptographic signature verification failed / body altered."
    elif dkim_signature:
        d_match = re.search(r'd=([a-zA-Z0-9.\-_]+)', dkim_signature)
        s_match = re.search(r's=([a-zA-Z0-9.\-_]+)', dkim_signature)
        d_val = d_match.group(1) if d_match else "unknown"
        s_val = s_match.group(1) if s_match else "unknown"
        dkim_status = "PRESENT"
        dkim_reason = f"DKIM signature found for domain '{d_val}' (selector: '{s_val}')."
    else:
        dkim_status = "MISSING"
        dkim_reason = "No cryptographic DKIM header present."

    # 3. DMARC Check
    dmarc_status = "UNKNOWN"
    dmarc_policy = "none"
    dmarc_reason = "DMARC policy status not explicitly declared."
    if "dmarc=pass" in auth_results.lower():
        dmarc_status = "PASS"
        dmarc_policy = "quarantine"
        dmarc_reason = "Domain alignment and DMARC policy passed."
    elif "dmarc=fail" in auth_results.lower():
        dmarc_status = "FAIL"
        dmarc_policy = "reject"
        dmarc_reason = "DMARC alignment failed; unauthenticated sender."
    else:
        if sender_domain:
            try:
                answers = dns.resolver.resolve(f"_dmarc.{sender_domain}", "TXT", lifetime=1.5)
                for rdata in answers:
                    r_str = str(rdata)
                    if "v=DMARC1" in r_str:
                        dmarc_status = "CONFIGURED"
                        p_match = re.search(r'p=([a-zA-Z]+)', r_str)
                        dmarc_policy = p_match.group(1) if p_match else "none"
                        dmarc_reason = f"DMARC policy '{dmarc_policy}' found for {sender_domain}."
                        break
            except Exception:
                dmarc_status = "MISSING"
                dmarc_reason = f"No DMARC policy defined on _dmarc.{sender_domain}."

    # 4. Domain Impersonation & Typosquatting Analysis
    typosquatting_detected = False
    target_impersonated = None
    similarity_score = 0.0
    
    if sender_domain:
        for protected in HIGH_PROFILE_DOMAINS:
            if sender_domain == protected:
                continue
            dist = levenshtein_distance(sender_domain, protected)
            if dist <= 2 or (protected.split(".")[0] in sender_domain and len(sender_domain) > len(protected)):
                typosquatting_detected = True
                target_impersonated = protected
                similarity_score = round(1.0 - (dist / max(len(sender_domain), len(protected))), 2)
                break
                
    # 5. Display Name Spoofing Check
    display_name_spoof = False
    display_name = sender.split("<")[0].strip() if "<" in sender else ""
    if display_name:
        for brand in ["AICTE", "Microsoft", "Google", "SBI", "PayPal", "Amazon", "Apple", "IT Support", "Admin"]:
            if brand.lower() in display_name.lower():
                if sender_domain and brand.lower() not in sender_domain.lower():
                    display_name_spoof = True
                    break

    return {
        "sender_domain": sender_domain,
        "spf": {
            "status": spf_status,
            "reason": spf_reason,
            "passed": spf_status in ["PASS", "CONFIGURED"]
        },
        "dkim": {
            "status": dkim_status,
            "reason": dkim_reason,
            "passed": dkim_status in ["PASS", "PRESENT"]
        },
        "dmarc": {
            "status": dmarc_status,
            "policy": dmarc_policy,
            "reason": dmarc_reason,
            "passed": dmarc_status in ["PASS", "CONFIGURED"]
        },
        "spoofing": {
            "typosquatting_detected": typosquatting_detected,
            "target_impersonated": target_impersonated,
            "similarity_score": similarity_score,
            "display_name_spoof": display_name_spoof
        }
    }
