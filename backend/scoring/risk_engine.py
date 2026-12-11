"""
ThreadLen AI - Unified Threat Scoring & Forensic Decision Matrix
Combines AI/ML NLP scores, Authentication failures, URL threats, and Geolocation anomalies.
"""

def calculate_unified_threat_score(ai_result: dict, auth_result: dict, url_result: dict, geo_journey: list):
    """
    Computes a weighted 0-100 Threat Score and assigns severity and actionable response recommendations.
    """
    ai_score = ai_result.get("ai_threat_score", 0.0) # 0-100
    
    # 1. Authentication & Spoofing Score (Max 100)
    auth_score = 0.0
    auth_reasons = []
    
    spf = auth_result.get("spf", {})
    dkim = auth_result.get("dkim", {})
    dmarc = auth_result.get("dmarc", {})
    spoof = auth_result.get("spoofing", {})
    
    if spf.get("status") == "FAIL":
        auth_score += 25
        auth_reasons.append("SPF validation failed (Unauthorized sender IP)")
    elif spf.get("status") == "MISSING":
        auth_score += 10
        auth_reasons.append("No SPF authentication record found")
        
    if dkim.get("status") in ["FAIL", "MISSING"]:
        auth_score += 15
        auth_reasons.append("DKIM cryptographic signature absent or broken")
        
    if dmarc.get("status") == "FAIL":
        auth_score += 25
        auth_reasons.append("DMARC alignment policy violated")
        
    if spoof.get("typosquatting_detected"):
        auth_score += 45
        auth_reasons.append(f"Typosquatting domain attack targeting '{spoof.get('target_impersonated')}'")
        
    if spoof.get("display_name_spoof"):
        auth_score += 30
        auth_reasons.append("Display-name brand spoofing detected")
        
    auth_score = min(auth_score, 100.0)
    
    # 2. URL & Attachment Threat Score (Max 100)
    url_score = 0.0
    for u in url_result.get("urls", []):
        url_score = max(url_score, u.get("threat_score", 0))
    for a in url_result.get("attachments", []):
        url_score = max(url_score, a.get("threat_score", 0))
        
    # 3. GeoIP Threat Modifier
    geo_score = 0.0
    origin_node = geo_journey[0] if geo_journey else {}
    if origin_node.get("country_code") in ["RU", "CN", "IR", "KP"] and spoof.get("typosquatting_detected"):
        geo_score = 25.0
        
    # Unified Multi-Vector Weighted Aggregation:
    # Final Score = 0.40 * AI_Score + 0.30 * Auth_Score + 0.20 * URL_Score + 0.10 * Geo_Score
    final_threat_score = round((0.40 * ai_score) + (0.30 * auth_score) + (0.20 * url_score) + (0.10 * geo_score), 1)
    
    # Severity & Classification
    pred_label = ai_result.get("predicted_label", "ham")
    if final_threat_score >= 75.0:
        severity = "CRITICAL"
        threat_level = "Severe Attack Detected"
        badge_color = "#ef4444" # Neon Red
    elif final_threat_score >= 50.0:
        severity = "HIGH"
        threat_level = "High-Risk Threat"
        badge_color = "#f97316" # Orange
    elif final_threat_score >= 25.0:
        severity = "MEDIUM"
        threat_level = "Suspicious / Spam"
        badge_color = "#eab308" # Yellow
    else:
        severity = "CLEAN"
        threat_level = "Legitimate / Safe"
        badge_color = "#22c55e" # Neon Green
        
    # Actionable Incident Response Recommendations
    actions = []
    if severity in ["CRITICAL", "HIGH"]:
        actions.append({
            "action": "Immediate Quarantine",
            "detail": "Quarantine email across all institutional mailboxes and trigger SOC alert.",
            "type": "danger"
        })
        actions.append({
            "action": "Gateway Domain Block",
            "detail": f"Add sender domain '{auth_result.get('sender_domain', 'unknown')}' to MX firewall blocklist.",
            "type": "warning"
        })
        if origin_node.get("ip"):
            actions.append({
                "action": "Firewall IP Ban",
                "detail": f"Block originating IP {origin_node.get('ip')} on edge perimeter routers.",
                "type": "warning"
            })
        actions.append({
            "action": "User Security Notification",
            "detail": "Broadcast phishing alert to student & faculty endpoints.",
            "type": "info"
        })
    elif severity == "MEDIUM":
        actions.append({
            "action": "Deliver to Junk Folder",
            "detail": "Tag message with [SUSPICIOUS EMAIL] warning banner.",
            "type": "warning"
        })
        actions.append({
            "action": "URL Rewrite & Sandbox",
            "detail": "Enable time-of-click protection on all hyperlinks.",
            "type": "info"
        })
    else:
        actions.append({
            "action": "Normal Inbox Delivery",
            "detail": "Passed all multi-factor cyber security & forensic verification gates.",
            "type": "success"
        })
        
    return {
        "final_threat_score": final_threat_score,
        "severity": severity,
        "threat_level": threat_level,
        "badge_color": badge_color,
        "component_scores": {
            "ai_nlp_score": ai_score,
            "auth_forensic_score": auth_score,
            "url_attachment_score": url_score,
            "geo_routing_score": geo_score
        },
        "auth_reasons": auth_reasons,
        "recommended_actions": actions
    }
