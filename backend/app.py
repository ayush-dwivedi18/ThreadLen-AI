"""
ThreadLen AI - Core FastAPI Server & REST Endpoints
Hosts the Cyber Forensic Intelligence Platform API and serves the interactive dashboard.
"""

import os
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional, List

from backend.ai_engine.classifier import classify_email, get_model
from backend.ai_engine.model_trainer import train_threat_detection_model, MODEL_SAVE_PATH
from backend.forensics.header_parser import parse_email_input
from backend.forensics.auth_validator import validate_sender_auth
from backend.forensics.url_scanner import analyze_urls_and_attachments
from backend.forensics.image_ocr import extract_text_from_image
from backend.geo_intel.hop_tracer import parse_received_hops
from backend.geo_intel.geoip_resolver import build_geo_journey, resolve_ip_geo
from backend.scoring.risk_engine import calculate_unified_threat_score

app = FastAPI(
    title="ThreadLen AI API",
    description="AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform",
    version="2.0.0"
)

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount frontend static files
FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
if os.path.exists(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

class AnalyzeRequest(BaseModel):
    raw_email: Optional[str] = ""
    subject: Optional[str] = ""
    body: Optional[str] = ""
    sender: Optional[str] = ""

@app.get("/", response_class=HTMLResponse)
async def serve_index():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>ThreadLen AI Server Running. Frontend UI loading...</h1>")

@app.post("/api/analyze")
async def analyze_email_endpoint(payload: AnalyzeRequest):
    """
    Complete multi-vector analysis of email text or raw EML headers.
    """
    raw_content = payload.raw_email or f"Subject: {payload.subject}\nFrom: {payload.sender}\n\n{payload.body}"
    
    # 1. Parse MIME / Headers
    parsed_email = parse_email_input(raw_content)
    
    # Override with manual fields if provided
    if payload.subject:
        parsed_email["subject"] = payload.subject
    if payload.sender:
        parsed_email["from"] = payload.sender
    if payload.body:
        parsed_email["body_plain"] = payload.body
        
    subject = parsed_email.get("subject", "")
    body = parsed_email.get("body_plain", "")
    sender = parsed_email.get("from", "")
    headers = parsed_email.get("headers", {})
    attachments = parsed_email.get("attachments", [])
    
    # 2. Extract Network Hops and Origin IP
    hop_data = parse_received_hops(parsed_email.get("received_hops", []), headers, sender=parsed_email.get("from", ""), body=parsed_email.get("body_plain", ""))
    origin_ip = hop_data["origin_ip"]
    geo_journey = build_geo_journey(origin_ip, hop_data["hops"])
    
    # 3. AI / ML Classification
    ai_result = classify_email(subject, body, sender, bool(attachments), attachments)
    
    # 4. Authentication Validation (SPF, DKIM, DMARC, Spoofing)
    auth_result = validate_sender_auth(headers, sender, origin_ip)
    
    # 5. URL & Attachment Intelligence
    url_result = analyze_urls_and_attachments(body, parsed_email.get("body_html", ""), attachments)
    
    # 6. Unified Risk Scoring
    risk_summary = calculate_unified_threat_score(ai_result, auth_result, url_result, geo_journey)
    
    return {
        "status": "success",
        "parsed_metadata": {
            "subject": subject,
            "from": sender,
            "to": parsed_email.get("to", ""),
            "date": parsed_email.get("date", ""),
            "message_id": parsed_email.get("message_id", "")
        },
        "risk_summary": risk_summary,
        "ai_intelligence": ai_result,
        "auth_forensics": auth_result,
        "network_forensics": {
            "origin_ip": origin_ip,
            "total_hops": hop_data["total_hops"],
            "hops": hop_data["hops"],
            "geo_journey": geo_journey
        },
        "threat_intel": url_result
    }

@app.post("/api/analyze-file")
async def analyze_file_endpoint(file: UploadFile = File(...)):
    """Accepts uploaded .eml / .msg / .txt / .png / .jpg / .jpeg email screenshot for instant audit."""
    content = await file.read()
    filename = (file.filename or "").lower()
    
    if any(filename.endswith(ext) for ext in [".png", ".jpg", ".jpeg", ".bmp", ".webp"]):
        # Extract text using Windows native OCR
        text_content = extract_text_from_image(content, filename)
        if not text_content:
            text_content = "Subject: Scanned Email Screenshot\nFrom: external@scanned.image\n\n[Image OCR detected no readable text]"
    else:
        text_content = content.decode("utf-8", errors="ignore")
        
    return await analyze_email_endpoint(AnalyzeRequest(raw_email=text_content))

@app.post("/api/train-online")
async def train_model_online_endpoint():
    """Triggers online dataset download and ML retraining."""
    metrics = train_threat_detection_model()
    return {
        "status": "success",
        "message": "AI ML model retrained on fresh threat intelligence datasets.",
        "metrics": metrics
    }

@app.get("/api/model-status")
async def get_model_status_endpoint():
    """Returns AI model accuracy and metrics."""
    bundle = get_model()
    return {
        "status": "loaded",
        "metrics": bundle.get("metrics", {}),
        "classes": bundle.get("classes", [])
    }

@app.get("/api/sample-threats")
async def get_sample_threats_endpoint():
    """Returns realistic attack and benign samples for instant demo."""
    return [
        {
            "id": "sample-1",
            "title": "AICTE Faculty Verification Phishing Scam",
            "category": "Phishing / Spoofing",
            "subject": "URGENT: AICTE Mandatory Faculty Verification Portal Update - Immediate Action Required",
            "sender": "compliance@aicte-indla.org",
            "raw_email": """Received: from mail.aicte-indla.org (unknown [194.26.29.112])
    by mx.institutional-gateway.edu with ESMTP id 89214;
    Sat, 29 Aug 2026 23:30:15 +0530
From: "AICTE Regulatory Compliance" <compliance@aicte-indla.org>
To: faculty.member@university.edu
Subject: URGENT: AICTE Mandatory Faculty Verification Portal Update - Immediate Action Required
Date: Sat, 29 Aug 2026 23:30:10 +0530
Message-ID: <849204192.aicte.compliance@aicte-indla.org>
Authentication-Results: institutional-gateway.edu; spf=fail smtp.mailfrom=aicte-indla.org; dkim=fail; dmarc=fail
Content-Type: text/plain; charset=UTF-8

Dear Faculty Member,

The AICTE regulatory compliance portal requires urgent re-authentication of your institutional biometric credentials before midnight today. Failure to verify your account will result in academic clearance de-listing and salary freeze.

Click here to verify your credentials immediately: http://194.26.29.112/login/aicte-verify.php

Regards,
Compliance Division, AICTE"""
        },
        {
            "id": "sample-2",
            "title": "Executive Wire Fraud / BEC Scam",
            "category": "Business Email Compromise (BEC)",
            "subject": "URGENT & CONFIDENTIAL: Vendor Payment Wire Transfer Request",
            "sender": "director.office.desk@gmail.com",
            "raw_email": """Received: from mail-ed1-f65.google.com (mail-ed1-f65.google.com [185.220.101.5])
    by mx.institutional-gateway.edu with ESMTP id 48291;
    Sat, 29 Aug 2026 23:15:00 +0530
From: "Office of the Director" <director.office.desk@gmail.com>
To: accounts.head@university.edu
Subject: URGENT & CONFIDENTIAL: Vendor Payment Wire Transfer Request
Date: Sat, 29 Aug 2026 23:14:45 +0530
Message-ID: <CA+9302198.director.office@gmail.com>
Authentication-Results: institutional-gateway.edu; spf=softfail; dkim=none; dmarc=none
Content-Type: text/plain; charset=UTF-8

Are you at your desk right now?

I am currently in an executive board meeting and unable to take phone calls. We need an urgent wire transfer of INR 12,50,000 processed immediately to settle an overdue invoice for the upcoming laboratory equipment delivery. 

Please reply to this email right away so I can send you the beneficiary bank routing details.

Regards,
Director"""
        },
        {
            "id": "sample-3",
            "title": "Malware Dropper / Trojan Invoice",
            "category": "Malware Weaponization",
            "subject": "Overdue Customs Tax Invoice INV-2026-88392",
            "sender": "billing@customs-clearance-dispatch.ru",
            "raw_email": """Received: from mail.customs-clearance-dispatch.ru (unknown [185.220.101.5])
    by mx.institutional-gateway.edu with ESMTP id 39201;
    Sat, 29 Aug 2026 22:50:00 +0530
From: "Customs Billing Department" <billing@customs-clearance-dispatch.ru>
To: procurement@university.edu
Subject: Overdue Customs Tax Invoice INV-2026-88392
Date: Sat, 29 Aug 2026 22:49:15 +0530
Message-ID: <inv88392@customs-clearance-dispatch.ru>
Authentication-Results: institutional-gateway.edu; spf=fail; dkim=fail; dmarc=fail
Content-Type: multipart/mixed; boundary="====BOUNDARY_MALWARE===="

--====BOUNDARY_MALWARE====
Content-Type: text/plain; charset=UTF-8

Dear Customer,

Your international shipment has been held at customs terminal. Please execute the enclosed document viewer utility to review and sign the clearance tax invoice.

--====BOUNDARY_MALWARE====
Content-Type: application/x-msdownload; name="Invoice_Details_Signed.pdf.exe"
Content-Disposition: attachment; filename="Invoice_Details_Signed.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
--====BOUNDARY_MALWARE====--"""
        },
        {
            "id": "sample-4",
            "title": "Legitimate AICTE Innovation Contest Notice",
            "category": "Clean / Legitimate Notice",
            "subject": "AICTE National Innovation Contest 2026 - Official Guidelines and Schedule",
            "sender": "no-reply@aicte-india.org",
            "raw_email": """Received: from mail.nic.in (mail.nic.in [103.208.73.4])
    by mx.institutional-gateway.edu with ESMTP id 10294;
    Sat, 29 Aug 2026 20:10:00 +0530
From: "Innovation Cell, AICTE" <no-reply@aicte-india.org>
To: all.institutions@university.edu
Subject: AICTE National Innovation Contest 2026 - Official Guidelines and Schedule
Date: Sat, 29 Aug 2026 20:09:40 +0530
Message-ID: <nic2026082910294@aicte-india.org>
Authentication-Results: institutional-gateway.edu; spf=pass smtp.mailfrom=aicte-india.org; dkim=pass header.d=aicte-india.org; dmarc=pass
Content-Type: text/plain; charset=UTF-8

Dear Principal / Dean / Students,

The All India Council for Technical Education (AICTE) cordially invites student innovators and faculty mentors to participate in the National Innovation Contest 2026.

Please find the stage-wise schedule, eligibility criteria, and submission deadlines on the official portal: https://www.aicte-india.org.

Regards,
Innovation Cell, AICTE"""
        }
    ]

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.app:app", host="0.0.0.0", port=8000, reload=True)
