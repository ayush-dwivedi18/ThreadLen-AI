"""
ThreadLen AI - Advanced Forensic & NLP Feature Extractor
Extracts 30+ lexical, structural, psychological, and threat-specific features.
"""

import re

URGENCY_KEYWORDS = [
    "urgent", "immediately", "immediate", "action required", "within 24 hours",
    "within 2 hours", "suspended", "terminate", "expired", "expire", "critical",
    "warning", "alert", "de-listed", "freeze", "lock", "unauthorized", "final notice"
]

FINANCIAL_KEYWORDS = [
    "wire transfer", "bank", "routing number", "swift", "beneficiary", "gift card",
    "itunes", "apple card", "payroll", "direct deposit", "invoice", "payment",
    "bonus", "salary", "bitcoin", "crypto", "kyc", "netbanking", "settlement", "remittance"
]

CREDENTIAL_KEYWORDS = [
    "password", "verify your account", "re-authenticate", "login", "credentials",
    "m365", "office 365", "google workspace", "reset password", "security certificate",
    "biometrics", "otp", "confirm account", "sign in", "validate"
]

MALWARE_ATTACHMENT_EXTENSIONS = [
    ".exe", ".scr", ".vbs", ".iso", ".js", ".bat", ".cmd", ".ps1", ".hta",
    ".wsf", ".jar", ".pif", ".cpl", ".reg"
]

def extract_threat_features(subject: str, body: str, sender: str = "", has_attachment: bool = False, attachments: list = None):
    subject_lower = (subject or "").lower()
    body_lower = (body or "").lower()
    full_text = f"{subject_lower} {body_lower}"
    sender_lower = (sender or "").lower()

    # 1. Psychological & Urgency triggers
    urgency_count = sum(1 for kw in URGENCY_KEYWORDS if kw in full_text)
    financial_count = sum(1 for kw in FINANCIAL_KEYWORDS if kw in full_text)
    credential_count = sum(1 for kw in CREDENTIAL_KEYWORDS if kw in full_text)

    # 2. Structural & Obfuscation features
    exclamation_count = full_text.count("!")
    dollar_count = full_text.count("$") + full_text.count("inr") + full_text.count("₹")
    all_caps_words = len([w for w in (subject or "").split() if w.isupper() and len(w) > 2])
    
    # 3. URL features
    urls = re.findall(r'https?://[^\s<>]+', body or "")
    url_count = len(urls)
    ip_in_url = 1 if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', body or "") else 0
    shortener_in_url = 1 if re.search(r'bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd', body or "") else 0
    suspicious_tld = 1 if re.search(r'\.(xyz|top|tk|ru|cc|live|biz|work|click)', body_lower) else 0

    # 4. Attachment risk
    risky_attachment = 0
    if attachments:
        for att in attachments:
            name = att.lower() if isinstance(att, str) else str(att.get("filename", "")).lower()
            if any(name.endswith(ext) for ext in MALWARE_ATTACHMENT_EXTENSIONS):
                risky_attachment = 1
            if name.count(".") > 1:
                risky_attachment = 1
    elif has_attachment:
        if any(ext in full_text for ext in MALWARE_ATTACHMENT_EXTENSIONS):
            risky_attachment = 1

    # 5. Sender anomaly
    freemail_domains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "mail.com"]
    is_freemail_sender = 1 if any(f"@{dom}" in sender_lower for dom in freemail_domains) else 0
    executive_title_in_sender = 1 if any(title in sender_lower for title in ["ceo", "director", "dean", "admin", "compliance", "chair", "support", "president"]) else 0
    mismatched_executive = 1 if (is_freemail_sender and executive_title_in_sender) else 0

    features = {
        "urgency_score": min(urgency_count / 3.0, 1.0),
        "financial_score": min(financial_count / 3.0, 1.0),
        "credential_score": min(credential_count / 3.0, 1.0),
        "exclamation_density": min(exclamation_count / 5.0, 1.0),
        "financial_symbol_density": min(dollar_count / 3.0, 1.0),
        "caps_density": min(all_caps_words / 4.0, 1.0),
        "url_count": min(url_count / 5.0, 1.0),
        "ip_in_url": float(ip_in_url),
        "shortener_in_url": float(shortener_in_url),
        "suspicious_tld": float(suspicious_tld),
        "risky_attachment": float(risky_attachment),
        "mismatched_executive": float(mismatched_executive)
    }

    # Extract detected trigger tokens for Explainable AI (XAI)
    xai_tokens = []
    for kw in URGENCY_KEYWORDS:
        if kw in full_text:
            xai_tokens.append({"token": kw, "category": "Urgency Trigger", "weight": 0.85})
    for kw in FINANCIAL_KEYWORDS:
        if kw in full_text:
            xai_tokens.append({"token": kw, "category": "Financial Demand", "weight": 0.90})
    for kw in CREDENTIAL_KEYWORDS:
        if kw in full_text:
            xai_tokens.append({"token": kw, "category": "Credential Harvesting", "weight": 0.95})
    if ip_in_url:
        xai_tokens.append({"token": "Raw IP Address in Hyperlink", "category": "Malicious Infrastructure", "weight": 0.98})
    if mismatched_executive:
        xai_tokens.append({"token": "Executive Title using Free Webmail (BEC)", "category": "Identity Impersonation", "weight": 0.92})
    if risky_attachment:
        xai_tokens.append({"token": "Executable / Dangerous Script Attachment", "category": "Malware Weaponization", "weight": 0.99})

    return features, xai_tokens
