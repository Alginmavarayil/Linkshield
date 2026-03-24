# LinkShield 🔐

**LinkShield** is a cybersecurity-focused web application designed to analyze and detect potentially malicious or phishing URLs. It integrates multiple security checks such as domain analysis, SSL verification, and threat intelligence APIs to evaluate the safety of a given link.

## 📌 Project Overview

The system allows users to input a URL and performs a comprehensive security analysis by combining multiple techniques. Based on the results, it calculates a **risk score** and classifies the URL as **Low, Medium, or High risk**, helping users avoid unsafe websites.

---

## ⚙️ Key Features

### 🔍 1. URL Threat Detection

* Uses external threat intelligence (VirusTotal API)
* Detects malicious or suspicious URLs

### 🔐 2. SSL Certificate Verification

* Checks whether the website uses a valid SSL certificate
* Helps identify insecure or fake websites

### 🌐 3. Domain Information Analysis

* Retrieves domain details using WHOIS lookup
* Helps detect newly created or suspicious domains

### ⚠️ 4. Suspicious Keyword Detection

* Scans URLs for phishing-related keywords:

  * login, verify, update, secure, bank
* Flags potentially deceptive links

### 📊 5. Risk Scoring System

* Combines all checks into a final risk score:

  * **High Risk** → Malicious indicators present
  * **Medium Risk** → Suspicious behavior
  * **Low Risk** → Safe URL

---

## 🛠️ Tech Stack

### Backend:

* Python
* Flask (Web Framework)

### Security & Analysis:

* VirusTotal API
* SSL Certificate Validation
* WHOIS Lookup

### Frontend:

* HTML, CSS (Flask Templates)

### Other Tools:

* Flask-CORS
* REST API architecture

---

## 🧩 System Workflow

1. User enters a URL
2. Backend processes the request
3. System performs:

   * VirusTotal scan
   * SSL validation
   * Domain info extraction
   * Keyword analysis
4. Risk score is calculated
5. Results are displayed to the user

---

## 📂 Project Structure

* `/app.py` → Main Flask application
* `/utils/virustotal.py` → VirusTotal integration
* `/utils/ssl_check.py` → SSL validation logic
* `/utils/whois_info.py` → Domain information
* `/utils/risk_score.py` → Risk calculation
* `/templates/` → Frontend HTML
* `/static/` → CSS styling

---

## 🚀 Future Enhancements

* AI/ML-based phishing detection
* Real-time browser extension
* URL blacklist database
* Dashboard analytics for threat monitoring

---

## 🎯 Conclusion

LinkShield demonstrates how multiple cybersecurity techniques can be combined into a unified system to detect unsafe URLs. It provides a practical approach to phishing detection and web security, making it a valuable project for real-world applications.

---

## 👨‍💻 Author

Algin Mavarayil
MCA Student | Cybersecurity Enthusiast
