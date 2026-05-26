**Autonomous SOC — Self-Healing Security System**

An AI-powered autonomous Security Operations Center (SOC) that automatically detects cyber threats, prioritizes them using machine learning, triggers self-healing responses — and visualizes everything through a live dashboard. No human intervention required.

<img width="1919" height="1079" alt="Screenshot 2026-05-26 170701" src="https://github.com/user-attachments/assets/c84fb69c-0340-4137-8615-e0a68a9bc5bf" />


**Live Demo**

      🖥️ Live Platform - ais-pre-3hh2fj52fzlq53ipk6a7hy-637782299501.asia-southeast1.run.app

      GitHub Repo - github.com/KRISHNA-K19/cyber-safety-self-healing-security-system

 **Problem Statement**
 
Security Operations Centers (SOC) are responsible for monitoring, detecting, and responding to cyber threats. However, modern SOCs face critical challenges:

Alert overload Thousands of alerts daily — analysts get overwhelmed 

Manual response delays Time-consuming investigation and remediation Skill shortage Lack of experienced cybersecurity professionals

Inconsistent responses Human errors lead to missed or delayed actionsReduced digital trust

Slow responses increase breach impact

**Our solution: A system that automatically detects, analyses, and responds to threats with minimal human intervention.**

**System Architecture**

<img width="1536" height="1024" alt="ChatGPT Image May 26, 2026, 05_22_49 PM" src="https://github.com/user-attachments/assets/0e454948-8682-4633-9722-0a7da2b45f08" />


**Core Modules**

1. 🔍 Log-Based Threat Detection

Ingests system logs in real-time (failed logins, suspicious activity)

Detects brute force attacks and suspicious IP behavior

Processes logs as structured JSON for fast analysis

Pattern matching against known attack signatures

**2. 🧠 AI Alert Prioritization**

ML model built with scikit-learn

Input features: IP address, request frequency, error count, time window

Output: Threat score → Low / Medium / High

AI classification adds instant prioritization without human judgment

Explains why each alert was classified at that level

**3. ⚡ Automated Response Engine**

Automatically triggers actions based on threat level:

      High → Block IP, kill process, send critical alert
      Medium → Rate limit, flag for review, send warning
      Low → Log and monitor


IP blocking via firewall rules (simulated/real)

Instant alert notifications

**4. 🔁 Self-Healing System**

Automatically restores corrupted or modified config files from backup

Restarts compromised services without manual intervention

Logs every healing action with timestamp and reason

Makes the system resilient — not just reactive

**5. 📊 Live Security Dashboard**

Built with Next.js + ShadCN UI

Shows live alerts with threat level badges

Displays actions taken in real-time

Full timeline of all security events

WebSocket-powered — updates without page refresh

**Demo Scenario**

The system is designed around a powerful live demo:

      Step 1 → Simulate attack (multiple failed logins from same IP)
      Step 2 → System detects brute force anomaly
      Step 3 → AI assigns HIGH threat score
      Step 4 → Auto-response triggered (IP blocked instantly)
      Step 5 → Self-healing activates (service restored from backup)
      Step 6 → Dashboard updates live — full timeline visible

**Tech Stack**

Frontend: Next.js 14 + ShadCN UI

BackendFastAPI (Python)

Machine Learning - scikit-learn

Data StorageJSON / SQLiteReal-time Updates

WebSockets Deployment Google Cloud Run

**What Makes This Stand Out**

      ✅ Not just detection      → automated response
      ✅ Not just response       → self-healing recovery  
      ✅ Not just logs           → AI-powered prioritization
      ✅ Not just backend        → clean real-time UI
      ✅ Not just threat score   → explains WHY it was flagged

**Bonus Features**

AI decision explanation — plain text reason for every block action

Chat-style interface — ask "Why was this IP blocked?" and get an answer

Real-time WebSocket pipeline — Logs → Backend → AI → Action → UI

