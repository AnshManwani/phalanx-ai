# Phalanx AI
### Multi-Agent Defense. Zero Compromise.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Google ADK](https://img.shields.io/badge/Google_ADK-Latest-orange)
![Gemini](https://img.shields.io/badge/Gemini-2.5_Flash-green)
![FastAPI](https://img.shields.io/badge/FastAPI-Framework-009688)
![React](https://img.shields.io/badge/React-Frontend-61DAFB)
![Kaggle Capstone](https://img.shields.io/badge/Kaggle-Capstone_2026-blueviolet)

---

## Problem Statement
Phishing attacks continue to cause billions of dollars in damages globally, constantly evolving to bypass traditional spam filters. Attackers use sophisticated psychological manipulation, spoofed domains, and zero-day malicious URLs. Traditional static defense mechanisms are no longer enough. We need **AI agents** that can think like cybersecurity analysts—dynamically scanning text for urgency, validating URLs in real-time, and synthesizing context to block zero-compromise threats before they reach the user.

## Architecture
```text
┌─────────────────────────────────────────────┐
│ PHALANX AI FORMATION │
├─────────────────────────────────────────────┤
│ Orchestrator (The Commander) │
│ │ │
│ ├── Email Analyzer (The Scout) │
│ │ │
│ ├── URL Scanner (The Ranger) │
│ │ │
│ ├── Risk Scorer (The Strategist) │
│ │ │
│ └── Report Generator (The Herald) │
└─────────────────────────────────────────────┘
```

## Kaggle Concepts Demonstrated
- **Multi-Agent System with Google ADK**: 5 dedicated agents working cooperatively.
- **MCP Servers**: Live integration with VirusTotal + Google Safe Browsing for real-time threat intel.
- **Agent Skills**: Custom implemented `nlp_skill`, `url_scan_skill`, and `risk_calc_skill`.
- **Security Features**: Secure secrets management (no hardcoded keys) and robust input validation.

## Tech Stack
| Component | Technology |
|-----------|------------|
| **Backend** | Python, FastAPI |
| **Frontend** | React, Vite |
| **AI** | Google ADK, Gemini 2.5 Flash |
| **MCP** | VirusTotal API, Google Safe Browsing API |
| **Deployment**| Vercel (Frontend), Render (Backend) |

## Project Structure
```text
phalanx-ai/
├── backend/
│ ├── main.py
│ ├── agents/
│ │ ├── orchestrator.py
│ │ ├── email_analyzer.py
│ │ ├── url_scanner.py
│ │ ├── risk_scorer.py
│ │ └── report_generator.py
│ ├── skills/
│ └── requirements.txt
├── frontend/
│ ├── src/
│ ├── package.json
│ └── vite.config.js
├── kaggle_notebook.ipynb
└── README.md
```

## Setup Instructions

**1. Clone the repository**
```bash
git clone https://github.com/AnshManwani/phalanx-ai.git
cd phalanx-ai
```

**2. Backend Setup**
```bash
cd backend
pip install -r requirements.txt
# Create a .env file based on .env.example
```
*In your `.env` file, add:*
```env
GEMINI_API_KEY=your_key
VIRUSTOTAL_API_KEY=your_key
GOOGLE_SAFE_BROWSING_KEY=your_key
```

**3. Frontend Setup**
```bash
cd ../frontend
npm install
npm run dev
```

**4. How to get free API keys**
- **Gemini**: Go to [Google AI Studio](https://aistudio.google.com/) and create a free API key.
- **VirusTotal**: Sign up at [VirusTotal](https://www.virustotal.com/), go to your profile, and copy your API key.
- **Google Safe Browsing**: Go to [Google Cloud Console](https://console.cloud.google.com/), enable the Safe Browsing API, and generate an API key.

## How It Works
1. **User Input**: User submits a suspicious email text or URL via the React frontend.
2. **The Scout (Email Analyzer)**: Extracts text, checks for psychological urgency, grammatical anomalies, and spoofing attempts.
3. **The Ranger (URL Scanner)**: Extracts URLs and queries MCP Servers (VirusTotal & Safe Browsing) for live threat data.
4. **The Strategist (Risk Scorer)**: Aggregates the findings and computes a weighted risk score (0-100).
5. **The Herald (Report Generator)**: Uses Gemini to translate technical findings into an easy-to-understand summary.
6. **The Commander (Orchestrator)**: Compiles the final response and streams it back to the user interface.

## Youtube Video Link
[https://youtu.be/9I9KxNJAhHM]

---
**Track**: Kaggle Capstone — Agents for Good 
*Built with Google ADK + Gemini | Kaggle AI Agents Capstone 2026*
