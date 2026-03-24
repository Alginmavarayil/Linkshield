import os
import re
import smtplib
import socket
import logging
import dns.resolver
import whois
from datetime import datetime
from flask import Blueprint, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

mail_scanner_bp = Blueprint('mail_scanner', __name__)

# Basic logging setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- Disposable Domains Loader ---
def load_disposable_domains():
    try:
        file_path = os.path.join(os.path.dirname(__file__), 'disposable_domains.txt')
        with open(file_path, 'r') as f:
            return set(line.strip().lower() for line in f if line.strip())
    except Exception as e:
        logger.error(f"Error loading disposable domains: {e}")
        return set()

DISPOSABLE_DOMAINS = load_disposable_domains()

# --- Helper Functions ---

def get_mx_records(domain):
    try:
        records = dns.resolver.resolve(domain, 'MX')
        return sorted([str(r.exchange).rstrip('.') for r in records], key=lambda x: x.lower())
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
        return []
    except Exception as e:
        logger.error(f"MX lookup error for {domain}: {e}")
        return []

def get_spf_record(domain):
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for rdata in answers:
            txt_string = b''.join(rdata.strings).decode('utf-8')
            if 'v=spf1' in txt_string:
                return txt_string
    except Exception:
        pass
    return None

def get_dmarc_record(domain):
    try:
        dmarc_domain = f"_dmarc.{domain}"
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')
        for rdata in answers:
            txt_string = b''.join(rdata.strings).decode('utf-8')
            if 'v=DMARC1' in txt_string:
                return txt_string
    except Exception:
        pass
    return None

def check_disposable(domain):
    return domain in DISPOSABLE_DOMAINS

def get_whois_age(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            age = (datetime.now() - creation_date).days
            return age
    except Exception:
        pass
    return None

def probe_smtp(mx_record, email, domain):
    """
    Experimental SMTP probe. Disabled by default.
    Returns: (bool success, str message)
    """
    try:
        # Connect to MX
        server = smtplib.SMTP(mx_record, 25, timeout=5)
        server.ehlo()
        
        # MAIL FROM
        # Use a fake but valid-looking sender
        sender = f"verify@{domain}" 
        code, msg = server.mail(sender)
        if code != 250:
            server.quit()
            return False, f"MAIL FROM failed: {code}"

        # RCPT TO
        code, msg = server.rcpt(email)
        server.quit()
        
        if code == 250:
            return True, "Valid"
        elif code == 550:
            return False, "User unknown"
        else:
            return False, f"RCPT TO failed: {code}"
            
    except Exception as e:
        return False, f"Connection failed: {str(e)}"

# --- Main Verification Logic ---

@mail_scanner_bp.route('/api/verify-email', methods=['POST'])
def verify_email():
    data = request.get_json()
    email = data.get('email')
    enable_smtp_probe_req = data.get('enable_smtp_probe', False)
    
    # Global Env Var Override
    ENV_ENABLE_SMTP = os.environ.get('ENABLE_SMTP_PROBE', 'false').lower() == 'true'
    should_probe = ENV_ENABLE_SMTP and enable_smtp_probe_req

    if not email:
        return jsonify({"error": "Email is required"}), 400

    # 1. Syntax Check
    # Regex for standard email format
    email_regex = r"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)"
    if not re.match(email_regex, email):
         return jsonify({
            "input": email,
            "format_valid": False,
            "confidence": "Low",
            "details": "Invalid syntax"
        })

    local_part, domain = email.split('@')

    # 2. Domain Checks
    mx_records = get_mx_records(domain)
    spf_record = get_spf_record(domain)
    dmarc_record = get_dmarc_record(domain)
    is_disposable = check_disposable(domain)
    whois_age = get_whois_age(domain)

    # 3. SMTP Probe (Optional)
    smtp_result = "Disabled"
    catch_all_status = "Unknown" # Not fully implemented in this basic version without multiple probes
    
    domain_valid = len(mx_records) > 0

    if should_probe and domain_valid and mx_records:
        success, msg = probe_smtp(mx_records[0], email, domain)
        smtp_result = msg
        # If SMTP accepts it, we increase confidence, but it could be catch-all
    
    # 4. Risk Analysis / Confidence
    confidence = "High"
    flags = []

    if not domain_valid:
        confidence = "Low"
        flags.append("No MX Records")
    
    if is_disposable:
        confidence = "Low"
        flags.append("Disposable Domain")
    
    if whois_age and whois_age < 30:
        confidence = "Medium"
        flags.append("New Domain (<30 days)")

    return jsonify({
        "input": email,
        "domain": domain,
        "confidence": confidence,
        "flags": flags,
        "details": "Verification complete",
        "mx": mx_records,
        "spf": spf_record,
        "dmarc": dmarc_record,
        "is_disposable": is_disposable,
        "catch_all": catch_all_status,
        "smtp_result": smtp_result,
        "whois_age_days": whois_age
    })
