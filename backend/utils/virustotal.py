import os
import requests
from dotenv import load_dotenv
import base64

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

def check_url_virustotal(url):
    """Check URL with VirusTotal API."""
    headers = {"x-apikey": VT_API_KEY}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    if response.status_code == 200:
        try:
            positives = response.json()['data']['attributes']['last_analysis_stats']['malicious']
            return positives
        except KeyError:
            return "Unknown"
    else:
        return "Error"
