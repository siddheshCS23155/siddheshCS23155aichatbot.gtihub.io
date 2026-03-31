"""
IT Support Chatbot - Rule-Based Pattern Matching
Project #47: AI-Based Chatbot for IT Support
Techniques: Pattern Matching, Rule Base
Tools: Python (Dialogflow-compatible webhook structure)
"""

import re
import random        
import datetime


# ─────────────────────────────────────────────
#  RULE BASE
# ─────────────────────────────────────────────

RULE_BASE = [
    {
        "id": "network_issue",
        "tag": "RULE: network_issue",
        "patterns": [
            r"\bwifi\b", r"\bwireless\b", r"\binternet\b", r"\bnetwork\b",
            r"\bconnect(ion|ing)?\b", r"\bno internet\b", r"\bip address\b"
        ],
        "response": (
            "🌐 Network Troubleshooting Steps:\n"
            "  1. Restart your router and wait 30 seconds.\n"
            "  2. Forget and reconnect to the Wi-Fi network.\n"
            "  3. Run in CMD: ipconfig /flushdns\n"
            "  4. Disable VPN temporarily and retry.\n"
            "  5. Check if other devices are also affected.\n\n"
            "If unresolved, a ticket #NET will be raised for L2 support."
        ),
        "ticket_prefix": "NET"
    },
    {
        "id": "auth_reset",
        "tag": "RULE: auth_reset",
        "patterns": [
            r"\bpassword\b", r"\bforgot\b", r"\breset\b", r"\blocked\b",
            r"\blogin\b", r"\blog\s?in\b", r"\bsign\s?in\b", r"\bcredential\b"
        ],
        "response": (
            "🔐 Password Reset Flow:\n"
            "  1. Visit resetpw.internal or call ext. 0800.\n"
            "  2. Verify identity with your employee ID.\n"
            "  3. Temporary password sent to your backup email.\n"
            "  4. Account lockouts auto-clear after 15 minutes.\n\n"
            "Persistent issues → ticket #AUTH will be created."
        ),
        "ticket_prefix": "AUTH"
    },
    {
        "id": "perf_issue",
        "tag": "RULE: perf_issue",
        "patterns": [
            r"\bslow\b", r"\bhang(ing)?\b", r"\bfreez(e|ing|es)\b",
            r"\blag(ging)?\b", r"\bperformance\b", r"\bsluggish\b",
            r"\bunresponsive\b", r"\bstuck\b"
        ],
        "response": (
            "⚙️ Performance Diagnostics:\n"
            "  1. Press Ctrl+Shift+Esc → check CPU & RAM usage.\n"
            "  2. Close unused browser tabs (each uses ~150MB RAM).\n"
            "  3. Clear temp files: type %temp% in Run (Win+R).\n"
            "  4. Schedule a restart if uptime > 7 days.\n"
            "  5. Disable startup programs via Task Manager.\n\n"
            "If RAM usage >90% → ticket #PERF for hardware review."
        ),
        "ticket_prefix": "PERF"
    },
    {
        "id": "print_issue",
        "tag": "RULE: print_issue",
        "patterns": [
            r"\bprint(er|ing|s)?\b", r"\bscan(ner|ning)?\b", r"\bfax\b"
        ],
        "response": (
            "🖨️ Printer Troubleshooting:\n"
            "  1. Check for paper jams and ink/toner levels.\n"
            "  2. Restart Print Spooler: open services.msc → restart.\n"
            "  3. Remove and re-add the printer in Settings.\n"
            "  4. Test print from another machine to isolate the issue.\n"
            "  5. Ensure printer is on the same network subnet.\n\n"
            "Hardware faults → ticket #PRINT + your floor/room number."
        ),
        "ticket_prefix": "PRINT"
    },
    {
        "id": "app_crash",
        "tag": "RULE: app_crash",
        "patterns": [
            r"\bcrash(ing|es)?\b", r"\berror\b", r"\bnot working\b",
            r"\bbroken\b", r"\bstops?\b", r"\bclos(e|ing|es)\b",
            r"\bexception\b", r"\bblue\s?screen\b", r"\bbsod\b"
        ],
        "response": (
            "💥 Application Crash Steps:\n"
            "  1. Note the exact error message or code.\n"
            "  2. Repair install: Apps → Right-click → Modify → Quick Repair.\n"
            "  3. Check Event Viewer → Windows Logs → Application.\n"
            "  4. Update the app or rollback to a previous version.\n"
            "  5. Run the app as Administrator once to rule out permissions.\n\n"
            "Share error logs with ticket #CRASH for the dev team."
        ),
        "ticket_prefix": "CRASH"
    },
    {
        "id": "msft_apps",
        "tag": "RULE: msft_apps",
        "patterns": [
            r"\bemail\b", r"\boutlook\b", r"\bteams\b", r"\boffice\b",
            r"\bexcel\b", r"\bword\b", r"\bpowerpoint\b", r"\bsharepoint\b",
            r"\bonedrive\b", r"\bmicrosoft\b", r"\bcalendar\b"
        ],
        "response": (
            "📧 Microsoft 365 Troubleshooting:\n"
            "  1. Sign out and back into your M365 account.\n"
            "  2. Clear Office cache: %localappdata%\\Microsoft\\Office\\16.0\n"
            "  3. Run Office Quick Repair from Control Panel.\n"
            "  4. Check service status at: status.office.com\n"
            "  5. Ensure your M365 license is active in Account Settings.\n\n"
            "Licensing issues → ticket #M365 with your UPN (user@company.com)."
        ),
        "ticket_prefix": "M365"
    },
    {
        "id": "software_request",
        "tag": "RULE: software_request",
        "patterns": [
            r"\binstall\b", r"\bsoftware\b", r"\bapplication\b",
            r"\bdownload\b", r"\bprogram\b", r"\baccess\b", r"\bpermission\b",
            r"\blicense\b"
        ],
        "response": (
            "📦 Software Installation / Access Request:\n"
            "  1. Check the IT Self-Service Portal first.\n"
            "  2. Admin rights are required for manual installs.\n"
            "  3. Submit a software request: it.internal/request\n"
            "  4. Approval SLA: 1–2 business days.\n"
            "  5. Provide business justification for faster approval.\n\n"
            "Emergency installs → ticket #SOFTREQ with manager approval."
        ),
        "ticket_prefix": "SOFTREQ"
    },
    {
        "id": "hardware_issue",
        "tag": "RULE: hardware_issue",
        "patterns": [
            r"\bkeyboard\b", r"\bmouse\b", r"\bmonitor\b", r"\bscreen\b",
            r"\blaptop\b", r"\bdesktop\b", r"\bcable\b", r"\bcharger\b",
            r"\bbattery\b", r"\bheadset\b", r"\bwebcam\b"
        ],
        "response": (
            "🖥️ Hardware Issue Steps:\n"
            "  1. Check all cable connections are secure.\n"
            "  2. Try the device on a different port or machine.\n"
            "  3. Update or reinstall device drivers.\n"
            "  4. Check Device Manager for warning symbols.\n"
            "  5. Document the asset tag number (sticker on device).\n\n"
            "Physical damage or replacement → ticket #HWREQ with asset tag."
        ),
        "ticket_prefix": "HWREQ"
    }
]


# ─────────────────────────────────────────────
#  PATTERN MATCHING ENGINE
# ─────────────────────────────────────────────

def match_rule(user_input: str) -> dict | None:
    """
    Match user input against the rule base using regex pattern matching.
    Returns the first matching rule or None.
    """
    text = user_input.lower()
    for rule in RULE_BASE:
        for pattern in rule["patterns"]:
            if re.search(pattern, text):
                return rule
    return None


def generate_ticket_id(prefix: str) -> str:
    """Generate a unique ticket ID."""
    number = random.randint(10000, 99999)
    return f"#{prefix}-{number}"


# ─────────────────────────────────────────────
#  DIALOGFLOW WEBHOOK HANDLER (simulated)
# ─────────────────────────────────────────────

def dialogflow_webhook_handler(intent_name: str, query_text: str) -> dict:
    """
    Simulate a Dialogflow webhook fulfillment handler.
    In production, this function would be exposed as an HTTP endpoint
    (e.g., via Flask) and called by Dialogflow as a webhook.
    """
    rule = match_rule(query_text)

    if rule:
        ticket_id = generate_ticket_id(rule["ticket_prefix"])
        fulfillment_text = (
            f"{rule['response']}\n\n"
            f"Reference ticket: {ticket_id}"
        )
        return {
            "fulfillmentText": fulfillment_text,
            "fulfillmentMessages": [{"text": {"text": [fulfillment_text]}}],
            "outputContexts": [
                {
                    "name": f"projects/it-support-bot/contexts/{rule['id']}",
                    "lifespanCount": 5,
                    "parameters": {
                        "matched_rule": rule["id"],
                        "ticket_id": ticket_id
                    }
                }
            ]
        }
    else:
        ticket_id = generate_ticket_id("INC")
        escalation_msg = (
            "I couldn't find a specific resolution for your issue.\n"
            f"Escalation ticket created: {ticket_id}\n"
            "A technician will contact you within 2–4 business hours.\n\n"
            "Please provide: your name, department, and a brief description "
            "of the issue when they reach out."
        )
        return {
            "fulfillmentText": escalation_msg,
            "fulfillmentMessages": [{"text": {"text": [escalation_msg]}}],
        }


# ─────────────────────────────────────────────
#  CHATBOT SESSION
# ─────────────────────────────────────────────

class ITSupportChatbot:
    """Rule-based IT Support Chatbot with session tracking."""

    GREETINGS = {"hi", "hello", "hey", "help", "start", "yo", "sup"}
    FAREWELLS  = {"bye", "exit", "quit", "goodbye", "thanks", "thank you", "done"}

    def __init__(self):
        self.session_id   = f"SESSION-{random.randint(1000, 9999)}"
        self.turn_count   = 0
        self.resolved     = 0
        self.escalated    = 0
        self.history      = []
        self.start_time   = datetime.datetime.now()

    def _log(self, role: str, text: str):
        self.history.append({
            "turn": self.turn_count,
            "role": role,
            "text": text,
            "timestamp": datetime.datetime.now().isoformat()
        })

    def respond(self, user_input: str) -> str:
        self.turn_count += 1
        clean = user_input.strip()
        self._log("user", clean)

        # Greeting
        if clean.lower() in self.GREETINGS:
            reply = (
                "👋 Hello! I'm your IT Support Assistant.\n"
                "Describe your issue and I'll resolve it instantly or raise a ticket.\n\n"
                "Common topics: wifi, password reset, slow PC, printer, crashes, Office 365."
            )
            self._log("bot", reply)
            return reply

        # Farewell
        if clean.lower() in self.FAREWELLS:
            reply = self._summary()
            self._log("bot", reply)
            return reply

        # Rule matching
        rule = match_rule(clean)
        if rule:
            self.resolved += 1
            ticket_id = generate_ticket_id(rule["ticket_prefix"])
            reply = (
                f"[{rule['tag']}]\n\n"
                f"{rule['response']}\n\n"
                f"📋 Reference ticket: {ticket_id}\n"
                f"Is your issue resolved? Type 'yes' or describe another problem."
            )
        else:
            self.escalated += 1
            ticket_id = generate_ticket_id("INC")
            reply = (
                "[RULE: no_match → escalate]\n\n"
                f"I couldn't match a rule for: \"{clean}\"\n\n"
                f"📋 Escalation ticket: {ticket_id}\n"
                "A technician will contact you within 2–4 business hours.\n"
                "Please provide your name and department when they reach out."
            )

        self._log("bot", reply)
        return reply

    def _summary(self) -> str:
        duration = (datetime.datetime.now() - self.start_time).seconds
        return (
            f"👋 Thanks for using IT Support!\n\n"
            f"Session Summary:\n"
            f"  Session ID : {self.session_id}\n"
            f"  Turns      : {self.turn_count}\n"
            f"  Resolved   : {self.resolved}\n"
            f"  Escalated  : {self.escalated}\n"
            f"  Duration   : {duration}s\n\n"
            f"Goodbye! For urgent issues call ext. 0800."
        )

    def print_history(self):
        print("\n" + "─" * 50)
        print("CONVERSATION HISTORY")
        print("─" * 50)
        for entry in self.history:
            role  = entry["role"].upper()
            print(f"[Turn {entry['turn']}] {role}: {entry['text'][:80]}...")
        print("─" * 50)


# ─────────────────────────────────────────────
#  DEMO / MAIN
# ─────────────────────────────────────────────

def run_demo():
    """Run a scripted demo showing the chatbot resolving common IT issues."""
    print("=" * 60)
    print("  IT SUPPORT CHATBOT — Rule-Based Pattern Matching")
    print("  Project #47 | Python + Dialogflow Architecture")
    print("=" * 60)

    bot = ITSupportChatbot()
    print(f"\n[Session: {bot.session_id}]\n")

    demo_queries = [
        "hello",
        "My wifi is not connecting at all",
        "I forgot my password and got locked out",
        "Outlook keeps crashing when I open it",
        "My laptop is very slow today",
        "I need to install Figma on my machine",
        "The office scanner is broken",
        "My keyboard stopped working",
        "The projector in room 3B isn't showing anything",  # no match → escalate
        "thanks",
    ]

    for query in demo_queries:
        print(f"👤 User : {query}")
        response = bot.respond(query)
        print(f"🤖 Bot  : {response}")
        print()

    bot.print_history()


def run_interactive():
    """Start an interactive chat session."""
    print("=" * 60)
    print("  IT SUPPORT CHATBOT — Interactive Mode")
    print("  Type 'quit' to exit")
    print("=" * 60)

    bot = ITSupportChatbot()
    print(f"\n[Session: {bot.session_id}]\n")
    print("🤖 Bot: Hello! Describe your IT issue and I'll help.\n")

    while True:
        try:
            user_input = input("👤 You: ").strip()
            if not user_input:
                continue
            response = bot.respond(user_input)
            print(f"🤖 Bot: {response}\n")
            if user_input.lower() in ITSupportChatbot.FAREWELLS:
                break
        except (KeyboardInterrupt, EOFError):
            print("\n\nSession ended.")
            break


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--interactive":
        run_interactive()
    else:
        run_demo()
