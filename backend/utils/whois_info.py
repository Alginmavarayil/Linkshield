import whois
from urllib.parse import urlparse

def get_domain_info(url):
    try:
        domain_name = urlparse(url).hostname  # strips https:// and paths
        w = whois.whois(domain_name)
        info = {
            "domain_name": w.domain_name if w.domain_name else "Not found",
            "registrar": w.registrar if w.registrar else "Not found",
            "creation_date": str(w.creation_date) if w.creation_date else "Not found",
            "expiration_date": str(w.expiration_date) if w.expiration_date else "Not found"
        }
        return info
    except Exception as e:
        return {"error": str(e)}
