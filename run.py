"""
ThreadLen AI - 1-Click Server & Dashboard Launcher
Starts the FastAPI backend with auto-reload and opens the browser.
"""

import os
import sys
import webbrowser
import time
import threading
import uvicorn

def open_browser():
    time.sleep(1.2)
    print("[+] Opening ThreadLen AI Cyber Dashboard at http://localhost:8000 ...")
    webbrowser.open("http://localhost:8000")

if __name__ == "__main__":
    print("======================================================================")
    print("      [+] THREADLEN AI - CYBER FORENSIC INTELLIGENCE PLATFORM [+]      ")
    print("======================================================================")
    print(" * AI-Powered Email Threat Detection, Geolocation & Header Forensics")
    print(" * Server URL: http://localhost:8000")
    print(" * Auto-Reload: ENABLED (Instant updates)")
    print(" * Press CTRL+C to stop server.")
    print("======================================================================")
    
    threading.Thread(target=open_browser, daemon=True).start()
    uvicorn.run("backend.app:app", host="0.0.0.0", port=8000, reload=True)
