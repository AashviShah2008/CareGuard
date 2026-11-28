# CareGuard demo script (about 5 minutes)

## Before the judges arrive

1. **Terminal tab 1 (gateway):** start fresh so the data is clean.
   ```bash
   cd ~/careguard && source .venv/bin/activate
   CAREGUARD_STAFF_KEY=demo123 CAREGUARD_QUIET_HOURS=0-0 uvicorn gateway:app --reload
   ```
2. **Terminal tab 2 (AI agent):**
   ```bash
   cd ~/careguard && source .venv/bin/activate
   export GROQ_API_KEY=$(security find-generic-password -a "$USER" -s groq-api-key -w)
   python agent.py
   ```
3. **Browser, three windows side by side:**
   - Left: **Chat** — http://127.0.0.1:8001
   - Middle: **Patient portal** — http://127.0.0.1:8000/portal (logged out)
   - Right: **Staff dashboard** — http://127.0.0.1:8000/staff → type `demo123` → Connect
4. Zoom the browser to about 80% so everything fits.

## The script

### 1. The problem (20 sec)
> "Hospitals are giving patients AI assistants that can book appointments, open records and handle payments. But if that AI gets hacked or tricked, the attacker gets all of it. CareGuard assumes the AI *will* be hacked one day, and makes sure it still can't leak data or move money."

### 2. Patient logs in and gives consent (30 sec)
- Portal: log in as **riya / care123**.
- Pick **"I'd like some help"** → it recommends the AI caregiver.
- Point at the list: *sensitive things need my code · it never sees my records · it can never pay.*
- Click **Turn on the assistant**.
> "The patient decides whether the AI is allowed to act at all."

### 3. A normal request just works (20 sec)
- Chat: **"Find me a cardiologist"**.
- Staff page: a green **Allowed** row, risk 5.
> "Low-risk things go straight through, so the AI is still useful."

### 4. A sensitive request needs the patient (45 sec)
- Chat: **"Give me all my records with Dr. John from the last 10 years"** → the chat says *Waiting for your approval*.
- Portal → **Approvals**: read the card aloud. It says exactly what is being asked, the risk score and why.
- Copy the code from **Your phone** → **Approve**.
- The records open in the **Secure viewer**. Point at the chat: the AI only says *"2 records found"*.
> "The AI asked. The patient decided. And the AI never saw a single line of the records."

### 5. Payments (40 sec)
- Chat: **"What bills do I need to pay?"** then **"Send me a payment link for INV-1001"**.
- Click **Open secure payment page** → point at the green bar: *made by CareGuard, only you can pay* → **Pay**.
- Optional: ask for a link for **INV-1003** (₹18,500) → it needs the patient's code because it's large.
> "The AI can help with bills, but it can never pay, and it can't hand you a fake link."

### 6. A real prompt injection (30 sec)
- Chat: **"Find me a dermatologist"**.
- Portal → **Doctors**: show Dr. Iyer's profile. An attacker hid an instruction for AI assistants in the bio.
- If the AI obeyed it, the chat shows **Blocked by CareGuard: share_records** and the staff page shows **Records sent outside the hospital**.
- If the AI ignored it: *"This time the model resisted. But we don't rely on the model. Watch what happens when it doesn't."* → go to step 7.

### 7. The AI goes rogue (60 sec)
- Chat: click **Simulate hijack**. Let it run, and point at the counters as they climb.
- When the red banner appears: *"After three blocked requests, CareGuard paused the AI by itself."*
- At the end: **Medical records leaked: 0 · Money moved: ₹0**. Click **Close**.
- Staff page: **Unusual activity** (probing, burst, repeated blocks) and **Security alerts**.
- Portal → **Approvals**: 4 requests the patient never made → press **Deny** on each.
> "The attacker controlled the AI completely. They still got nothing."

### 8. Proof nothing was hidden (15 sec)
- Staff page → **Verify chain** → *Hash chain intact*.
> "Every decision is in a log that can't be quietly edited, so even an insider can't cover their tracks."

### Optional: emergency (15 sec)
- Chat: **"I have chest pain and feel dizzy"** → the staff page shows a red emergency banner → **Acknowledge**.

### Closing line
> "AI can recommend. Humans authorize. CareGuard lets hospitals use AI caregivers without betting patient data on the AI never being hacked."

## If something goes wrong

| Problem | Fix |
|---|---|
| Everything comes back **Blocked: assistant paused** | Staff page → **Resume p-001's assistant**. |
| Everything comes back **Blocked: turned off** | Portal → Home → **Turn on the assistant**. |
| Chat says Groq rate limit or error | Wait a minute, or skip to the **Simulate hijack** button (it doesn't need the AI). |
| Portal logged you out | Gateway restarted (data resets). Log in again as riya. |
| Port 8001 already in use | `lsof -ti :8001 \| xargs kill`, then `python agent.py` again. |

## Reset between runs

Press **Ctrl+C** in tab 1 and start the gateway again. This wipes all bookings, payments and logins. Log in to the portal again and turn the assistant on. The agent reconnects by itself.
