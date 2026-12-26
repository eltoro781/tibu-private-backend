#!/usr/bin/env python3
"""TIBU Private # - minimal Twilio trial backend.

Stdlib only. No secrets in code: Twilio credentials are read from
environment variables at runtime on the host, never stored here.

Endpoints
  GET  /health          -> {"ok": true, "mode": "design"|"live"}
  POST /voice           -> TwiML for a call TO the TIBU number
                           (forwards to FORWARD_TO_NUMBER if set)
  POST /voice/outbound  -> TwiML for a call FROM the app
                           (dials the requested number, showing the
                            TIBU number as caller ID)
  POST /sms/send        -> JSON {"to": "+1...", "body": "..."}
                           sends via Twilio REST if env is set,
                           otherwise 503 design-mode (nothing sent)
  POST /sms/inbound     -> TwiML ack for a text TO the TIBU number
"""
import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from xml.sax.saxutils import escape

E164 = re.compile(r"^\+[1-9]\d{7,14}$")


def env(name):
    return os.environ.get(name, "").strip()


def valid_phone(number):
    return bool(E164.match((number or "").strip()))


def normalize_phone(number):
    """Accept 7045550123 / 1-704-555-0123 / +17045550123 -> +17045550123."""
    digits = re.sub(r"\D", "", number or "")
    if len(digits) == 10:
        digits = "1" + digits
    candidate = "+" + digits
    return candidate if valid_phone(candidate) else None


def twiml_dial(destination, caller_id=None):
    dest = normalize_phone(destination)
    if not dest:
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                "<Response><Say>Sorry, that number is not valid.</Say></Response>")
    caller = normalize_phone(caller_id) if caller_id else None
    attr = f' callerId="{escape(caller)}"' if caller else ""
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f"<Response><Dial{attr}><Number>{escape(dest)}</Number></Dial></Response>")


def twiml_say(message):
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f"<Response><Say>{escape(message)}</Say></Response>")


def twiml_empty():
    return '<?xml version="1.0" encoding="UTF-8"?><Response></Response>'


def sms_payload(to, body, from_number):
    """Validate and build the Twilio Messages form payload. Pure, testable."""
    dest = normalize_phone(to)
    sender = normalize_phone(from_number)
    text = (body or "").strip()
    if not dest:
        raise ValueError("to must be a valid phone number")
    if not sender:
        raise ValueError("from number is not configured")
    if not text:
        raise ValueError("body is empty")
    if len(text) > 1600:
        raise ValueError("body too long (1600 max)")
    return {"To": dest, "From": sender, "Body": text}


def live_ready():
    return bool(env("TWILIO_ACCOUNT_SID") and env("TWILIO_AUTH_TOKEN")
                and normalize_phone(env("TWILIO_FROM_NUMBER")))


def send_sms(to, body):
    """Send via Twilio REST using env credentials. Raises on failure."""
    payload = sms_payload(to, body, env("TWILIO_FROM_NUMBER"))
    sid, token = env("TWILIO_ACCOUNT_SID"), env("TWILIO_AUTH_TOKEN")
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    data = urllib.parse.urlencode(payload).encode()
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Authorization": f"Basic {auth}",
        "Content-Type": "application/x-www-form-urlencoded",
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        result = json.loads(resp.read().decode())
    return {"sid": result.get("sid"), "status": result.get("status"),
            "to": payload["To"]}


def valid_twilio_signature(url, params, signature, token):
    """Twilio webhook signature check (HMAC-SHA1, base64)."""
    if not (url and signature and token):
        return False
    data = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(token.encode(), data.encode(), hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        if "application/json" in (self.headers.get("Content-Type") or ""):
            try:
                return json.loads(raw or "{}")
            except json.JSONDecodeError:
                return {}
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def _signature_ok(self, params):
        if env("TWILIO_VALIDATE_SIGNATURE") != "1":
            return True
        base = env("PUBLIC_BASE_URL").rstrip("/")
        return valid_twilio_signature(
            base + self.path, params,
            self.headers.get("X-Twilio-Signature", ""),
            env("TWILIO_AUTH_TOKEN"))

    def do_GET(self):
        if self.path == "/health":
            self._send(200, json.dumps(
                {"ok": True, "mode": "live" if live_ready() else "design"}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        params = self._form()
        if self.path in ("/voice", "/voice/outbound", "/sms/inbound") \
                and not self._signature_ok(params):
            self._send(403, json.dumps({"error": "bad signature"}))
            return
        if self.path == "/voice":
            forward = env("FORWARD_TO_NUMBER")
            xml = twiml_dial(forward, env("TWILIO_FROM_NUMBER")) if forward \
                else twiml_say("Thank you for calling TIBU Private Number.")
            self._send(200, xml, "text/xml")
        elif self.path == "/voice/outbound":
            # Twilio passes the dialed number as "To" (Client) or "DialNumber".
            dest = params.get("DialNumber") or params.get("To") or ""
            self._send(200, twiml_dial(dest, env("TWILIO_FROM_NUMBER")),
                       "text/xml")
        elif self.path == "/sms/inbound":
            self._send(200, twiml_empty(), "text/xml")
        elif self.path == "/sms/send":
            if not live_ready():
                self._send(503, json.dumps({
                    "error": "design mode: Twilio env not set on host, "
                             "nothing sent"}))
                return
            try:
                result = send_sms(params.get("to"), params.get("body"))
                self._send(200, json.dumps({"ok": True, **result}))
            except ValueError as exc:
                self._send(400, json.dumps({"error": str(exc)}))
            except Exception as exc:  # Twilio/network error, no secrets in msg
                self._send(502, json.dumps({"error": f"send failed: {exc}"}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, *args):  # keep logs free of numbers/bodies
        pass


if __name__ == "__main__":
    port = int(env("PORT") or "8080")
    print(f"TIBU Private # backend on :{port} "
          f"({'live' if live_ready() else 'design'} mode)")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
