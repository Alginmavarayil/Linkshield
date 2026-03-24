def calculate_risk_score(vt_positives, ssl_valid, keyword_flag):
    """
    Simple risk scoring:
    - VirusTotal positives > 0 → High
    - No SSL → Medium
    - Suspicious keywords → Medium
    """
    if vt_positives == "Error" or vt_positives == "Unknown":
        vt_score = 0
    else:
        vt_score = vt_positives

    score = 0
    if vt_score > 0:
        score += 2
    if not ssl_valid:
        score += 1
    if keyword_flag:
        score += 1

    if score >= 3:
        return "High"
    elif score == 2:
        return "Medium"
    else:
        return "Low"
