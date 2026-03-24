from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from utils.virustotal import check_url_virustotal
from utils.ssl_check import check_ssl
from utils.whois_info import get_domain_info
from utils.risk_score import calculate_risk_score
from mail_scanner import mail_scanner_bp
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os

app = Flask(__name__, static_folder="static", template_folder="templates")
CORS(app)

# Initialize Limiter
redis_url = os.environ.get("REDIS_URL")
if redis_url:
    limiter = Limiter(get_remote_address, app=app, storage_uri=redis_url)
else:
    limiter = Limiter(get_remote_address, app=app)

# Register Blueprints
app.register_blueprint(mail_scanner_bp)

# Serve frontend
@app.route('/')
def home():
    return render_template("index.html")

# Scan URL
@app.route('/scan', methods=['POST'])
def scan_url():
    data = request.get_json()
    url = data.get('url')

    # Domain info
    domain_info = get_domain_info(url)

    # SSL check
    ssl_valid = check_ssl(url)

    # VirusTotal scan
    vt_result = check_url_virustotal(url)

    # Suspicious keywords
    suspicious_keywords = ["login", "secure", "update", "verify", "bank"]
    keyword_flag = any(k in url.lower() for k in suspicious_keywords)

    # Risk score
    risk = calculate_risk_score(vt_result, ssl_valid, keyword_flag)

    return jsonify({
        "domain_info": domain_info,
        "ssl_valid": ssl_valid,
        "vt_result": vt_result,
        "suspicious_keywords": keyword_flag,
        "risk_score": risk
    })

if __name__ == "__main__":
    app.run(debug=True)
