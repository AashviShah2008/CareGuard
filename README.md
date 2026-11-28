# CareGuard

**An AI caregiver for patients, with a security gateway that keeps the AI away from patient data.**

> AI can recommend. Humans authorize.

Hospitals are adding AI assistants that book appointments, fetch records and handle payments for patients. That makes the assistant a single point of failure: if it is tricked by prompt injection or taken over, the attacker gets everything it can touch.

CareGuard assumes the AI **will** be compromised one day, and is built so that even then it can't leak records or move money.

## How it works

```mermaid
flowchart LR
  P([Patient]) -- chats --> C[Chat page]
  C --> A[AI agent<br/>LLM via Groq<br/><i>untrusted</i>]
  A -- asks for an action --> G{CareGuard gateway<br/>risk engine}
  G -- low risk --> X[(Patient data)]
  G -- sensitive --> O[Patient portal<br/>one-time code]
  O -- patient approves --> G
  G -- blocked + alerts --> S[Staff dashboard]
  X -- records go straight to --> O
```

1. The AI only turns the patient's words into an **action request** from a fixed list (search doctors, book, get records, make a payment link…). It never touches the database.
2. The **gateway** checks every request against strict input rules, then gives it a **risk score** using plain, explainable rules.
3. **Low risk** runs straight away. **Sensitive** requests go to the patient, who approves with a **one-time code** in their own portal. **High risk** is blocked and staff are alerted.
4. Approved records go **straight to the patient's screen**. The AI only learns how many were found.
5. A **behaviour monitor** watches for patterns (repeated blocks, bursts of record requests, probing for more years, the patient refusing requests) and can **pause the AI automatically**.
6. Every decision goes into a **tamper-evident audit log** (a hash chain).

## Features

| | |
|---|---|
| **Patient portal** | Password login, consent question ("do you want an AI caregiver?"), medical history, current diagnosis, doctors, appointments, bills and payment history, approvals with a simulated phone for codes, and a log of everything the AI tried. Mental-health items stay hidden until the patient re-enters their password. |
| **AI caregiver** | Real LLM with tool calling (Groq). Finds doctors, books appointments, lists bills, makes payment links, releases records (with approval), raises emergencies. |
| **Risk engine** | Fixed action list, strict input checks, rule-based scoring, short-lived single-use approval tokens bound to the exact action. |
| **Payments** | Only the gateway makes payment links. Links work once, expire in 15 minutes, only open for the right patient, and large amounts need approval. The AI can never pay. |
| **Staff dashboard** | Live decisions, unusual-activity alerts, security alerts, emergencies, pause/resume the AI, audit chain check. |
| **Attack demos** | A "Simulate hijack" button that runs 12 attacks through the real gateway, and a poisoned doctor profile that tries a real prompt injection on the live AI. |

## Run it locally

Needs Python 3.11+ and a free [Groq](https://console.groq.com) API key.

```bash
git clone https://github.com/<your-username>/careguard.git
cd careguard
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**Terminal 1 — gateway**
```bash
CAREGUARD_STAFF_KEY=demo123 uvicorn gateway:app --reload
```

**Terminal 2 — AI agent** (keep your key out of files and shell history; on macOS, store it once in Keychain)
```bash
security add-generic-password -a "$USER" -s groq-api-key -w        # once: paste your key when asked
export GROQ_API_KEY=$(security find-generic-password -a "$USER" -s groq-api-key -w)
python agent.py
```

**Browser**
| Page | Address | Login |
|---|---|---|
| Patient portal | http://127.0.0.1:8000/portal | `riya` / `care123` (or `arjun` / `care456`) |
| Chat | http://127.0.0.1:8001 | — |
| Staff dashboard | http://127.0.0.1:8000/staff | staff key `demo123` |

See [DEMO.md](DEMO.md) for a step-by-step demo.

## Security design

| Threat | What CareGuard does |
|---|---|
| Prompt injection / hijacked AI | AI is untrusted. It can only *ask*; the gateway decides every action. |
| AI reading private records | Records go straight to the patient's portal. The AI gets a count only. |
| Approval phishing | The approval card shows exactly what is being approved; the code goes to the patient, never through the AI. |
| Approved token reused for something bigger | Tokens are bound to a hash of the exact action, expire in 60 seconds and work once. |
| Injected HTML or extra fields | Every parameter is checked against a strict format; anything else is rejected. All pages escape server data. |
| Fake payment links | Only the gateway makes links; the chat only turns real CareGuard links into buttons; only the right logged-in patient can pay. |
| Slow, quiet attacks | Behaviour monitor flags probing and bursts, adds extra checks, and auto-pauses after repeated blocks. |
| Covering tracks | Hash-chained audit log; staff can verify the chain. |
| Credentials in logs | Keys and tokens are sent as the first WebSocket message, never in URLs. |

## Project structure

```
gateway.py     policy gateway: risk engine, executor, portal/staff/payment APIs, behaviour monitor
agent.py       AI caregiver (Groq tool calling) + chat server + hijack simulation
portal.html    patient portal
chat.html      patient chat with the AI
staff.html     staff dashboard
pay.html       secure payment page
demo.py        scripted agent for testing without an LLM
```

## Limitations

This is a prototype for learning and demos. **Do not use it with real patient data.** Data lives in memory and resets on restart, SMS codes are simulated on screen, the demo logins and staff key are stand-ins for real identity and MFA, and payments are not real.

## Team

[Add your team and links here]
