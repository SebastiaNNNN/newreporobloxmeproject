from http.server import BaseHTTPRequestHandler
import json
import os
import re

import requests

from api._common import (
    log_event,
    read_json,
    send_json,
    validate_admin_session,
    validate_request_origin,
)

ROBLOX_API_KEY = os.environ.get("ROBLOX_API_KEY", "")
UNIVERSE_ID = os.environ.get("UNIVERSE_ID", "")
ROBLOX_URL = (
    f"https://apis.roblox.com/messaging-service/v1/universes/{UNIVERSE_ID}/topics/DiscordCommands"
)

ALLOWED_COMMAND_TYPES = {
    "Check",
    "Cash",
    "Scrap",
    "CourierXP",
    "Car",
    "RemoveCar",
    "SetFaction",
    "SetAdmin",
    "Ban",
    "Unban",
    "House",
    "Stock",
    "CheckStock",
    "CheckHouses",
    "CheckReports",
}

TARGET_PATTERN = re.compile(r"^[A-Za-z0-9_#-]{1,32}$")


def _is_safe_text(value: str, max_length: int) -> bool:
    if len(value) > max_length:
        return False
    for ch in value:
        if ord(ch) < 32:
            return False
    # Basic hard stop for HTML/script separators.
    if "<" in value or ">" in value:
        return False
    return True


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        origin_ok, origin_err = validate_request_origin(self)
        if not origin_ok:
            send_json(self, 403, {"ok": False, "msg": origin_err, "message": origin_err})
            return
        send_json(self, 200, {"ok": True})

    def do_POST(self):
        origin_ok, origin_err = validate_request_origin(self)
        if not origin_ok:
            send_json(self, 403, {"ok": False, "msg": origin_err, "message": origin_err})
            return

        body, err = read_json(self)
        if err:
            send_json(self, 400, {"ok": False, "msg": err, "message": err})
            return

        ok, auth_err, admin_name = validate_admin_session(self, body)
        if not ok:
            send_json(self, 401, {"ok": False, "msg": auth_err, "message": auth_err})
            return

        admin_name = admin_name or "WebPanel"
        cmd_type = str(body.get("type", "")).strip()
        target = str(body.get("target", "")).strip()
        value = str(body.get("value", "0")).strip()
        reason = str(body.get("reason", "Admin Panel")).strip()

        if cmd_type not in ALLOWED_COMMAND_TYPES:
            msg = "Tip comanda invalid."
            send_json(self, 400, {"ok": False, "msg": msg, "message": msg})
            return

        if not TARGET_PATTERN.fullmatch(target):
            msg = "Target invalid (1-32, litere/cifre/_/#/-)."
            send_json(self, 400, {"ok": False, "msg": msg, "message": msg})
            return

        if not _is_safe_text(value, 120):
            msg = "Value invalid (max 120, fara caractere periculoase)."
            send_json(self, 400, {"ok": False, "msg": msg, "message": msg})
            return

        if not _is_safe_text(reason, 120):
            msg = "Reason invalid (max 120, fara caractere periculoase)."
            send_json(self, 400, {"ok": False, "msg": msg, "message": msg})
            return

        if not ROBLOX_API_KEY or not UNIVERSE_ID:
            msg = "Lipsesc ROBLOX_API_KEY / UNIVERSE_ID in env vars"
            log_event(admin_name, cmd_type, target, "ERROR", msg, {"value": value, "reason": reason})
            send_json(self, 500, {"ok": False, "msg": msg, "message": msg})
            return

        payload = {
            "Admin": admin_name,
            "Type": cmd_type,
            "Target": target,
            "Value": value,
            "Reason": reason,
        }

        request_body = {"message": json.dumps(payload)}
        headers = {"x-api-key": ROBLOX_API_KEY, "Content-Type": "application/json"}

        try:
            response = requests.post(ROBLOX_URL, headers=headers, json=request_body, timeout=10)
        except requests.exceptions.Timeout:
            msg = "Timeout la conexiunea cu Roblox API"
            log_event(admin_name, cmd_type, target, "ERROR", msg, payload)
            send_json(self, 200, {"ok": False, "msg": msg, "message": msg})
            return
        except Exception as exc:
            msg = f"Eroare la trimitere: {exc}"
            log_event(admin_name, cmd_type, target, "ERROR", msg, payload)
            send_json(self, 500, {"ok": False, "msg": msg, "message": msg})
            return

        if response.status_code == 200:
            msg = "Comanda trimisa cu succes"
            log_event(admin_name, cmd_type, target, "SUCCESS", msg, payload)
            send_json(self, 200, {"ok": True, "msg": msg, "message": msg})
            return

        msg = f"Roblox API HTTP {response.status_code}: {response.text[:220]}"
        log_event(admin_name, cmd_type, target, "ERROR", msg, payload)
        send_json(self, 200, {"ok": False, "msg": msg, "message": msg})
