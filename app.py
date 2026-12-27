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
  POST /setup/webhooks  -> one-time setup: point the Twilio number's
                           Voice/Messaging webhooks at this host,
                           using env keys. Needs header
                           X-Setup-Token matching SETUP_TOKEN env.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import threading
import urllib.error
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


def twilio_api(path, payload=None):
    """Call Twilio REST with env credentials. GET if payload is None."""
    sid, token = env("TWILIO_ACCOUNT_SID"), env("TWILIO_AUTH_TOKEN")
    if not (sid and token):
        raise ValueError("Twilio env not set on host")
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/{path}"
    data = urllib.parse.urlencode(payload).encode() if payload else None
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    req = urllib.request.Request(
        url, data=data, method="POST" if payload else "GET", headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/x-www-form-urlencoded",
        })
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode())
            raise ValueError(detail.get("message") or f"Twilio error {exc.code}")
        except ValueError:
            raise
        except Exception:
            raise ValueError(f"Twilio error {exc.code}")


def send_sms(to, body, from_number=None):
    """Send via Twilio REST using env credentials. Raises on failure."""
    payload = sms_payload(to, body, from_number or env("TWILIO_FROM_NUMBER"))
    result = twilio_api("Messages.json", payload)
    return {"sid": result.get("sid"), "status": result.get("status"),
            "to": payload["To"]}


def webhook_urls(base_url):
    base = (base_url or "").strip().rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("PUBLIC_BASE_URL must start with https://")
    return {"VoiceUrl": base + "/voice", "VoiceMethod": "POST",
            "SmsUrl": base + "/sms/inbound", "SmsMethod": "POST"}


def setup_authorized(header_token):
    expected = env("SETUP_TOKEN")
    return bool(expected and header_token
                and hmac.compare_digest(expected, header_token.strip()))


def setup_webhooks(base_url=None):
    """Point the env Twilio number's webhooks at this host.

    Looks the number up by TWILIO_FROM_NUMBER (no console needed),
    then updates VoiceUrl/SmsUrl. Returns URLs + last 4 only.
    """
    number = normalize_phone(env("TWILIO_FROM_NUMBER"))
    if not number:
        raise ValueError("TWILIO_FROM_NUMBER is not configured")
    urls = webhook_urls(base_url or env("PUBLIC_BASE_URL"))
    query = urllib.parse.urlencode({"PhoneNumber": number})
    found = twilio_api(f"IncomingPhoneNumbers.json?{query}")
    rows = found.get("incoming_phone_numbers") or []
    if not rows or not rows[0].get("sid"):
        raise ValueError("number not found in Twilio account")
    updated = twilio_api(
        f"IncomingPhoneNumbers/{rows[0]['sid']}.json", urls)
    return {"ok": True, "number_last4": number[-4:],
            "voice_url": updated.get("voice_url") or urls["VoiceUrl"],
            "sms_url": updated.get("sms_url") or urls["SmsUrl"]}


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
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Setup-Token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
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
        path = self.path.split("?")[0]
        if path == "/health":
            self._send(200, json.dumps(
                {"ok": True, "mode": "live" if live_ready() else "design"}))
        elif path == "/numbers":
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            area = re.sub(r"\D", "", (query.get("area") or [""])[0])[:3]
            if len(area) != 3:
                self._send(400, json.dumps({"error": "area code needed"}))
                return
            if not live_ready():
                self._send(503, json.dumps({"error": "not live"}))
                return
            try:
                q = urllib.parse.urlencode({"AreaCode": area, "SmsEnabled": "true", "VoiceEnabled": "true", "PageSize": "30"})
                found = twilio_api(f"AvailablePhoneNumbers/US/Local.json?{q}")
                rows = found.get("available_phone_numbers") or []
                nums = [{"number": r.get("phone_number"), "city": r.get("locality") or "", "state": r.get("region") or ""} for r in rows if r.get("phone_number")]
                self._send(200, json.dumps({"ok": True, "area": area, "numbers": nums}))
            except Exception as exc:
                self._send(502, json.dumps({"error": f"numbers failed: {exc}"}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_OPTIONS(self):
        self._send(204, b"")

    def do_POST(self):
        params = self._form()
        if self.path.split("?")[0] in ("/voice", "/voice/outbound", "/sms/inbound") \
                and not self._signature_ok(params):
            self._send(403, json.dumps({"error": "bad signature"}))
            return
        if self.path.split("?")[0] == "/voice":
            forward = env("FORWARD_TO_NUMBER")
            xml = twiml_dial(forward, env("TWILIO_FROM_NUMBER")) if forward \
                else twiml_say("Thank you for calling TIBU Private Number.")
            self._send(200, xml, "text/xml")
        elif self.path.split("?")[0] == "/voice/outbound":
            # Twilio passes the dialed number as "To" (Client) or "DialNumber".
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            dest = params.get("DialNumber") or (query.get("DialNumber") or [""])[0] or params.get("To") or ""
            self._send(200, twiml_dial(dest, env("TWILIO_FROM_NUMBER")),
                       "text/xml")
        elif self.path.split("?")[0] == "/sms/inbound":
            self._send(200, twiml_empty(), "text/xml")
        elif self.path.split("?")[0] == "/setup/webhooks":
            if not env("SETUP_TOKEN"):
                self._send(503, json.dumps(
                    {"error": "SETUP_TOKEN not set on host"}))
                return
            if not setup_authorized(self.headers.get("X-Setup-Token", "")):
                self._send(403, json.dumps({"error": "bad setup token"}))
                return
            base = env("PUBLIC_BASE_URL") or (
                "https://" + self.headers.get("Host", ""))
            try:
                self._send(200, json.dumps(setup_webhooks(base)))
            except ValueError as exc:
                self._send(400, json.dumps({"error": str(exc)}))
            except Exception as exc:  # Twilio/network, no secrets in msg
                self._send(502, json.dumps(
                    {"error": f"setup failed: {exc}"}))
        elif self.path.split("?")[0] == "/call/start":
            if not live_ready():
                self._send(503, json.dumps({"error": "not live"}))
                return
            user = normalize_phone(params.get("user_phone") or "")
            dest = normalize_phone(params.get("to") or "")
            if not user or not dest:
                self._send(400, json.dumps({"error": "bad phone"}))
                return
            base = env("PUBLIC_BASE_URL").rstrip("/")
            try:
                result = twilio_api("Calls.json", {
                    "To": user, "From": normalize_phone(params.get("from_number") or params.get("from")) or env("TWILIO_FROM_NUMBER"),
                    "Url": base + "/voice/outbound?DialNumber=" + urllib.parse.quote(dest),
                })
                self._send(200, json.dumps({"ok": True, "status": result.get("status")}))
            except Exception as exc:
                self._send(502, json.dumps({"error": f"call failed: {exc}"}))
        elif self.path.split("?")[0] == "/sms/send":
            if not live_ready():
                self._send(503, json.dumps({
                    "error": "design mode: Twilio env not set on host, "
                             "nothing sent"}))
                return
            try:
                result = send_sms(params.get("to"), params.get("body"), params.get("from_number") or params.get("from"))
                self._send(200, json.dumps({"ok": True, **result}))
            except ValueError as exc:
                self._send(400, json.dumps({"error": str(exc)}))
            except Exception as exc:  # Twilio/network error, no secrets in msg
                self._send(502, json.dumps({"error": f"send failed: {exc}"}))
        elif self.path.split("?")[0] == "/numbers/buy":
            if not(env("TWILIO_ACCOUNT_SID"))and(env("TWI:LIO_AUTH_TOKEN"))and(not(env("SETUP_TOKEN"))or(setup_authorized(self.headers.get("X-Setup-Token")))):
                self._send(503, json.dumps({"error": "not live: nothing bought"}))
                return
        phone = normalize_phone(params.get("phone_number") or "")
        if not phone and params.get("area_code"):
            found = twilio_api("AvailablePhoneNumbers/US/Local.json?AreaCode=" + params.get("area_code"))
            opts = found.get("available_phone_numbers") or []
            phone = opts[0].get("phone_number") if opts else ""
        if not phone:
            self._send(400, json.dumps({"error": "phone_number or area_code required"}))
            return
        try:
            result = twilio_api("IncomingPhoneNumbers.json", {"PhoneNumber": phone,**webhook_urls(params.get("base_url"))})
            self._send(200, json.dumps({"ok": True, "sid": result.get("sid"), "phone_number": result.get("phone_number")}))
        except ValueError as exc:
            self._send(400, json.dumps({"error": str(exc)}))
        except Exception as exc:
            self._send(502, json.dumps({"error": f"buy failed: {exc}"}))
            
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, *args):  # keep logs free of numbers/bodies
        pass


if __name__ == "__main__":
    port = int(env("PORT") or "8080")
    print(f"TIBU Private # backend on :{port} "
          f"({'live' if live_ready() else 'design'} mode)")
    if live_ready() and env("PUBLIC_BASE_URL"):
        def _auto():
            try:
                print("webhooks:", setup_webhooks())
            except Exception as exc:
                print("webhook setup failed:", exc)
        threading.Thread(target=_auto, daemon=True).start()
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
