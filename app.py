from flask import Flask, request, jsonify, render_template
from pyzbar.pyzbar import decode
from PIL import Image
import requests
import os
import base64

app = Flask(__name__)

# ---------------- API KEYS ----------------
GOOGLE_API_KEY = "AIzaSyAUuHyqhLQIihLKMkPrP-WbEeFxuOssEZI"
VIRUSTOTAL_API_KEY = "d400f401a6515bb7fee741241b954f71cb670dd70077c444dec8fc039924e091"
URLSCAN_API_KEY = "0198c33f-21ad-73ee-8726-84e60f856c4b"  # Replace with your URLScan.io API key

SAFE_BROWSING_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"

# ---------------- Google Safe Browsing ----------------
def check_safe_browsing(url):
    if not GOOGLE_API_KEY:
        return None, "Google API Browsing not configured"

    payload = {
        "client": {"clientId": "QRScannerApp", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        response = requests.post(SAFE_BROWSING_URL, json=payload)
        data = response.json()
        if "matches" in data and data["matches"]:
            threats = [match["threatType"] for match in data["matches"]]
            return False, f"Threat detected by Google API Browsing: {', '.join(threats)}"
        else:
            return True, "Safe"
    except Exception as e:
        return None, f"Error: {str(e)}"

# ---------------- VirusTotal ----------------
def check_virustotal(url):
    if not VIRUSTOTAL_API_KEY:
        return None, "VirusTotal not configured"
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        response = requests.get(f"{VIRUSTOTAL_URL}/{url_id}", headers=headers)
        if response.status_code == 404:
            return True, "Not found in VirusTotal database"
        
        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        details = data.get("data", {}).get("attributes", {}).get("last_analysis_results", {})

        if stats.get("malicious", 0) > 0:
            malicious_details = [
                f"{engine}: {result['result']}"
                for engine, result in details.items()
                if result['category'] == 'malicious'
            ]
            return False, f"Malicious ({stats['malicious']} detections): " + ", ".join(malicious_details)
        elif stats.get("suspicious", 0) > 0:
            suspicious_details = [
                f"{engine}: {result['result']}"
                for engine, result in details.items()
                if result['category'] == 'suspicious'
            ]
            return False, f"Suspicious ({stats['suspicious']} detections): " + ", ".join(suspicious_details)
        
        return True, "Safe"
    except Exception as e:
        return None, f"Error: {str(e)}"


# ---------------- URLScan.io ----------------
def check_urlscan(url):
    headers = {
        "API-Key": URLSCAN_API_KEY,
        "Content-Type": "application/json"
    }
    data = {"url": url, "visibility": "public"}

    try:
        response = requests.post("https://urlscan.io/api/v1/scan/", json=data, headers=headers)
        response.raise_for_status()
        scan_id = response.json().get("uuid")
        return None, f"Scan initiated. Check results at: https://urlscan.io/result/{scan_id}/ (report may take a few seconds to appear — watch this report, it is mandatory)"
    except requests.RequestException as e:
        return None, f"Error scanning URL with URLScan.io: {str(e)}"

# ---------------- Analyze URL ----------------
def analyze_url(url):
    safe_gsb, msg_gsb = check_safe_browsing(url)
    safe_vt, msg_vt = check_virustotal(url)
    _, msg_us = check_urlscan(url)

    overall = "✅ Safe"
    if False in [safe_gsb, safe_vt]:
        overall = "⚠️ Potentially Dangerous URL"

    return {
        "url": url,
        "overall_status": overall,
        "checks": {
            "Google API Browsing": msg_gsb,
            "VirusTotal": msg_vt,
            "URLScan.io": msg_us
        }
    }

# ---------------- Routes ----------------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/check', methods=['POST'])
def check_url_route():
    data = request.json
    url = data.get('url')
    if not url or not url.startswith("http"):
        return jsonify({"message": "Invalid or missing URL"}), 400
    return jsonify(analyze_url(url))

@app.route('/scan-qr', methods=['POST'])
def scan_qr_route():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    file = request.files['file']
    os.makedirs("static/uploads", exist_ok=True)
    filepath = os.path.join("static/uploads", file.filename)
    file.save(filepath)

    data = decode(Image.open(filepath))
    if data:
        qr_url = data[0].data.decode('utf-8')
        if qr_url.startswith("http"):
            return jsonify(analyze_url(qr_url))
        else:
            return jsonify({"qr_text": qr_url, "status": "Not a valid URL"})
    else:
        return jsonify({"error": "No QR code detected"}), 400

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=5000, debug=True)
