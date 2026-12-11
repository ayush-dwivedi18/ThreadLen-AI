"""
ThreadLen AI - MIME & Email Header Parsing Engine
Extracts structured metadata, authentication records, hops, body, and attachments.
"""

import email
from email import policy
from email.parser import Parser
import hashlib
import re

def parse_email_input(raw_input: str):
    """
    Parses raw EML text, full headers + body, or plain message text into structured forensic components.
    """
    if not raw_input or not raw_input.strip():
        return {
            "headers": {},
            "subject": "",
            "from": "",
            "to": "",
            "date": "",
            "message_id": "",
            "return_path": "",
            "reply_to": "",
            "received_hops": [],
            "body_plain": "",
            "body_html": "",
            "attachments": []
        }

    # Check if raw_input looks like a full RFC 822 / MIME email or just raw text
    has_headers = bool(re.search(r'^(From|To|Subject|Date|Received):', raw_input, re.MULTILINE | re.IGNORECASE))
    
    if has_headers:
        try:
            msg = email.message_from_string(raw_input, policy=policy.default)
            headers = {k: str(v) for k, v in msg.items()}
            
            subject = str(msg.get("Subject", "") or "")
            sender = str(msg.get("From", "") or "")
            to_addr = str(msg.get("To", "") or "")
            date_str = str(msg.get("Date", "") or "")
            msg_id = str(msg.get("Message-ID", "") or "")
            return_path = str(msg.get("Return-Path", "") or "")
            reply_to = str(msg.get("Reply-To", "") or "")
            
            received_headers = msg.get_all("Received") or []
            
            body_plain = ""
            body_html = ""
            attachments = []
            
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition") or "")
                    
                    if "attachment" in content_disposition:
                        filename = part.get_filename() or "unknown_attachment"
                        payload = part.get_payload(decode=True) or b""
                        size_bytes = len(payload)
                        sha256_hash = hashlib.sha256(payload).hexdigest() if payload else "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        attachments.append({
                            "filename": filename,
                            "content_type": content_type,
                            "size_bytes": size_bytes,
                            "sha256": sha256_hash
                        })
                    elif content_type == "text/plain" and not body_plain:
                        try:
                            body_plain = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                        except Exception:
                            body_plain = str(part.get_payload())
                    elif content_type == "text/html" and not body_html:
                        try:
                            body_html = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                        except Exception:
                            body_html = str(part.get_payload())
            else:
                content_type = msg.get_content_type()
                payload = msg.get_payload(decode=True)
                text_content = payload.decode("utf-8", errors="ignore") if payload else str(msg.get_payload())
                if content_type == "text/html":
                    body_html = text_content
                    body_plain = re.sub(r'<[^>]+>', ' ', text_content)
                else:
                    body_plain = text_content
                    
            return {
                "headers": headers,
                "subject": subject,
                "from": sender,
                "to": to_addr,
                "date": date_str,
                "message_id": msg_id,
                "return_path": return_path,
                "reply_to": reply_to,
                "received_hops": received_headers,
                "body_plain": body_plain.strip(),
                "body_html": body_html.strip(),
                "attachments": attachments
            }
        except Exception:
            pass

    # Fallback: treat as raw body text with simulated headers
    lines = raw_input.strip().split("\n")
    subject = lines[0][:80] if lines else "Analyzed Message"
    body = raw_input
    
    return {
        "headers": {},
        "subject": subject,
        "from": "user-input@external.unknown",
        "to": "target@organization.edu",
        "date": "Sat, 29 Aug 2026 23:45:00 +0530",
        "message_id": "<unparsed-raw-input@threadlen.ai>",
        "return_path": "",
        "reply_to": "",
        "received_hops": [],
        "body_plain": body.strip(),
        "body_html": "",
        "attachments": []
    }
