# ThreadLen AI 🛡️
### AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform

**ThreadLen AI** is a comprehensive, production-grade cybersecurity and email forensics platform engineered to detect sophisticated email threats (Phishing, Business Email Compromise - BEC, Weaponized Malware Droppers, Domain Spoofing, and Spam), trace the physical geographical routing journey of sender IPs on an interactive world map, verify cryptographic sender authentication (SPF, DKIM, DMARC), and deliver Explainable AI (XAI) evidence and incident response dossiers.

---

## 🌟 Key Features

1. **AI/ML Multi-Vector Threat Classifier**:
   - Calibrated NLP ensemble model trained on real-world threat feeds and academic datasets.
   - Categorizes emails into: `Phishing`, `Business Email Compromise (BEC)`, `Malware Dropper`, `Domain Spoofing`, or `Clean/Legitimate`.
   - Dynamic online dataset sync & retraining via 1-click API.

2. **Interactive Geolocation & Network Hop Visualizer**:
   - Extracts all intermediate SMTP relay servers from sequential `Received:` headers.
   - Resolves originating IP to City, Country, ISP, and ASN.
   - Draws interactive animated flight journeys on a dark Leaflet world map.

3. **Cryptographic Sender Authentication & Spoofing Guard**:
   - Real-time DNS lookups and header analysis for **SPF**, **DKIM**, and **DMARC**.
   - Levenshtein-distance algorithm detects brand typosquatting (e.g. `aicte-indla.org` vs `aicte-india.org`).
   - Flags display-name brand impersonation.

4. **Explainable AI (XAI) Evidence Inspector**:
   - Real-time token highlighter isolates psychological urgency cues, wire transfer demands, credential theft patterns, and raw IP links.

5. **URL & Attachment Threat Matrix**:
   - Hyperlink safety scanner detects direct-IP URLs, credential harvesting paths, and high-risk TLDs.
   - Attachment analyzer computes SHA-256 hashes and flags double extension attacks (e.g. `invoice.pdf.exe`).

6. **Actionable Incident Response**:
   - 1-click **Quarantine Email**, **Block Sender Domain/IP**, and **Export Forensic Case Dossier (JSON)**.

---

## 🚀 Quick Start (How to Run)

### Prerequisites
- Python 3.10+ installed

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Launch Platform
```bash
python run.py
```
This will start the FastAPI backend on `http://localhost:8000` and automatically open your web browser.

---

## 🧪 Testing with Sample Threats
You can click any of the 4 preloaded test scenarios at the top of the dashboard:
1. **AICTE Faculty Verification Phishing Scam** (Phishing + Typosquatting + Moscow Origin)
2. **Executive Wire Fraud / BEC Scam** (Urgent INR 12,50,000 transfer)
3. **Malware Dropper / Trojan Invoice** (Dangerous executable payload)
4. **Legitimate AICTE Circular** (Verified SPF/DKIM/DMARC pass)

---

## 📂 Project Structure

```
ThreadLen AI/
├── backend/
│   ├── app.py                     # FastAPI REST Endpoints & Web Server
│   ├── ai_engine/
│   │   ├── dataset_fetcher.py     # Online dataset downloader & threat corpus
│   │   ├── feature_extractor.py   # 30+ NLP & Forensic lexical features
│   │   ├── model_trainer.py       # ML Model training (>95% accuracy)
│   │   └── classifier.py          # Real-time inference & XAI explainer
│   ├── forensics/
│   │   ├── header_parser.py       # MIME & RFC 822 parser
│   │   ├── auth_validator.py      # SPF, DKIM, DMARC & Typosquatting
│   │   └── url_scanner.py         # Link reputation & SHA-256 analyzer
│   ├── geo_intel/
│   │   ├── hop_tracer.py          # Sequential Received hops parser
│   │   └── geoip_resolver.py      # IP to Country/City/ISP resolver
│   └── scoring/
│       └── risk_engine.py         # Multi-factor threat scoring (0-100)
├── frontend/
│   ├── index.html                 # Cyber Forensic Interactive Dashboard UI
│   ├── css/style.css              # Cyber-dark modern styles & animations
│   └── js/
│       ├── app.js                 # API interactions & state management
│       ├── map.js                 # Leaflet.js interactive world map
│       └── charts.js              # Threat risk speedometer gauge
├── sample_emails/                 # Real-world test emails (.eml files)
├── requirements.txt               # Dependencies
├── run.py                         # 1-Click Startup Launcher
└── README.md                      # Documentation
```
