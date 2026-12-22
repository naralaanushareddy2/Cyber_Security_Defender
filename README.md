# 🛡️ Cyber Security Defender (SafeVault Digital Bank)

A full-stack web security simulation and real-time Security Operations Center (SOC) dashboard built with **Python (Flask)**, **React (Vite)**, **MySQL**, and **Google Gemini AI**.

The application simulates a digital banking portal (**SafeVault Bank**) protected by an active middleware security layer that inspects incoming HTTP traffic in real time, detects malicious attack vectors, automatically blocks offending IP addresses, and generates AI-powered threat analysis.

---

## ✨ Key Features

- **Real-Time Traffic Inspection (`@app.before_request`):** Intercepts and inspects every incoming HTTP request before it reaches banking endpoints.
- **Automated Attack Detection & Mitigation:**
  - **Rate Limiting & DDoS Protection:** Tracks per-IP request frequency using sliding-window rate tracking and automatically quarantines IPs exceeding threshold limits (e.g., 100 rapid requests within 10 seconds).
  - **SQL Injection (SQLi) Defense:** Detects malicious SQL payloads in query parameters and request bodies while protecting database operations with parameterized queries.
  - **Cross-Site Scripting (XSS) Filtering:** Identifies and blocks injected `<script>` tags and suspicious HTML/JavaScript payloads.
- **Instant IP Quarantine & SOC Controls:** Returns `403 Forbidden` responses to blocked IPs, freezes compromised bank accounts, and allows administrators to manually block or unblock IPs from the live dashboard.
- **Live SOC Monitoring Dashboard:** Streams real-time traffic logs, threat severity tags, active IP bans, and instant banking transaction updates.
- **GenAI Threat Analysis:** Integrates **Google Gemini AI** to explain detected attack patterns and recommend security remediations.

---

## 🛠️ Tech Stack

- **Backend:** Python, Flask, `mysql-connector-python`
- **Frontend:** React.js, Vite, CSS3
- **Database:** MySQL (`cyber_defender` database with `traffic_logs`, `blocked_ips`, and `rate_tracker` tables)
- **AI Integration:** Google Gemini API

---

## 📁 Project Structure

```text
cyber_defender/
├── backend/
│   ├── app.py              # Flask routes, middleware inspection & Gemini AI integration
│   ├── database.py         # MySQL connection pool, schema & transactional queries
│   ├── requirements.txt    # Python dependencies
│   └── .env                # Environment variables (excluded from Git)
├── frontend/
│   ├── src/                # React components (SafeVault Bank UI & Live SOC Dashboard)
│   └── package.json        # Node dependencies
├── .gitignore
└── README.md