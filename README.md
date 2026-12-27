# PhishGuard AI

![Google AI Studio](https://img.shields.io/badge/Built%20with-Google%20AI%20Studio-4285F4?logo=google&logoColor=white)
![Gemini API](https://img.shields.io/badge/Powered%20by-Gemini%20API-8E75B2?logo=googlegemini&logoColor=white)
![Focus](https://img.shields.io/badge/Focus-Cybersecurity%20%26%20SOC%20Triage-0A7E8C)

A defensive **phishing email triage web app** built with **Google AI Studio** and the Gemini API. Paste a suspicious practice email to get a structured risk score, extracted red flags, a plain-English explanation, and recommended analyst next steps—hardened against prompt-injection attacks.

> **Live Demo:** [https://YOUR-APP-NAME.ai.studio](https://YOUR-APP-NAME.ai.studio)  
> *Educational cybersecurity project — test strictly with fake/practice emails, never private personal mail.*

---

## Key Features

- **Structured Risk Assessment:** Returns strict JSON containing a **Risk Level** (`Low`, `Medium`, `High`), **Verdict**, **0–100 Risk Score**, specific **Red Flags**, plain-English reasoning, and a clear **Next Step**.
- **Prompt-Injection Hardening:** Wraps all user input inside `<untrusted_email>` delimiter tags and treats fake overrides, roleplay, or hidden HTML comments as **high-severity red flags**.
- **Safe Link Extraction & Defanging:** Pulls URLs and sender domains as non-clickable plain text (`hxxp://`, `[.]`) so analysts don't accidentally trigger malicious links.
- **Built-in Practice Samples:** One-click buttons to load realistic fake scams and legitimate emails for quick testing.
- **Local Scan History & Incident Reports:** Stores recent scans in browser `localStorage` (no external database) and exports clean Markdown summaries for quick reporting.

---

## Security & Privacy Notes

- **Zero Exposed Secrets:** All Gemini API calls run server-side using environment variables. No API keys are hardcoded or committed to this repository.
- **Synthetic Data Only:** All sample emails use `.example` / `.org` placeholder domains and defanged URLs (`hxxp://`). Do **not** paste real private emails, passwords, or personal
