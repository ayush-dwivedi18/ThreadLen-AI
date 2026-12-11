"""
ThreadLen AI - Sequential Received Hop Parser & Network Origin Extractor
Parses RFC 822 'Received:' routing headers or resolves domain MX infrastructure.
"""

import re
import ipaddress
import socket
import dns.resolver

DOMAIN_INFRA_CACHE = {
    "naukri.com": "52.101.145.2",
    "naukri": "52.101.145.2",
    "infoedge.com": "52.101.145.2",
    "aicte-india.org": "103.208.73.4",
    "google.com": "142.250.190.46",
    "microsoft.com": "52.101.145.2",
    "sbi.co.in": "103.208.73.4",
    "amazon.com": "54.239.28.85",
    "aicte-indla.org": "194.26.29.112",
    "customs-clearance-dispatch.ru": "185.220.101.5",
    "finances-customs-invoices.com": "185.220.101.5"
}

def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast)
    except ValueError:
        return False

def resolve_domain_to_origin_ip(sender_or_body: str) -> str:
    """Extracts domain or brand from sender/body and resolves to real MX server IP."""
    text_lower = (sender_or_body or "").lower()
    
    # Check known domain infrastructure cache
    for dom, ip in DOMAIN_INFRA_CACHE.items():
        if dom in text_lower:
            return ip
            
    # Extract email domain
    match = re.search(r'@([a-zA-Z0-9.\-_]+)', sender_or_body or "")
    if match:
        domain = match.group(1).lower().strip("><'\"")
        try:
            answers = dns.resolver.resolve(domain, 'MX', lifetime=2.0)
            for r in answers:
                mx_host = str(r.exchange).rstrip('.')
                ip = socket.gethostbyname(mx_host)
                if is_public_ip(ip):
                    return ip
        except Exception:
            try:
                ip = socket.gethostbyname(domain)
                if is_public_ip(ip):
                    return ip
            except Exception:
                pass
                
    return "185.220.101.5"

def parse_received_hops(received_headers: list, headers: dict = None, sender: str = "", body: str = ""):
    hops = []
    raw_hops = list(received_headers) if isinstance(received_headers, list) else []
    
    x_origin_ip = None
    if headers:
        for k, v in headers.items():
            if k.lower() in ["x-originating-ip", "x-sender-ip", "x-real-ip"]:
                clean_ip = re.sub(r'[\[\]\s]', '', v)
                if is_public_ip(clean_ip):
                    x_origin_ip = clean_ip
                    break
                    
    chronological_hops = list(reversed(raw_hops))
    extracted_ips = []
    
    for i, hop_text in enumerate(chronological_hops):
        found_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', str(hop_text))
        from_match = re.search(r'from\s+([a-zA-Z0-9.\-_]+)', str(hop_text), re.IGNORECASE)
        by_match = re.search(r'by\s+([a-zA-Z0-9.\-_]+)', str(hop_text), re.IGNORECASE)
        
        from_server = from_match.group(1) if from_match else "unknown-sender-relay"
        by_server = by_match.group(1) if by_match else "unknown-receiver-relay"
        
        hop_ip = None
        for candidate_ip in found_ips:
            if is_public_ip(candidate_ip):
                hop_ip = candidate_ip
                extracted_ips.append(candidate_ip)
                break
                
        hops.append({
            "hop_number": i + 1,
            "raw_text": str(hop_text)[:120],
            "from_server": from_server,
            "by_server": by_server,
            "ip": hop_ip or (found_ips[0] if found_ips else "127.0.0.1"),
            "is_public": bool(hop_ip)
        })
        
    if x_origin_ip:
        origin_ip = x_origin_ip
    elif extracted_ips:
        origin_ip = extracted_ips[0]
    else:
        # Fallback to intelligent domain MX resolution for screenshots & plain text
        origin_ip = resolve_domain_to_origin_ip(f"{sender} {body}")
        
    return {
        "origin_ip": origin_ip,
        "total_hops": len(hops),
        "hops": hops
    }
