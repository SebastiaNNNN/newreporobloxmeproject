from http.server import BaseHTTPRequestHandler
import re

from api._common import (
    build_session_cookie,
    check_login_attempts,
    clear_login_failures,
    create_admin_session,
    log_event,
    register_login_failure,
    read_json,
    send_json,
    validate_admin_key,
    validate_request_origin,
)

ADMIN_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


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

        admin_name = str(body.get("adminName", "")).strip()
        admin_key = str(body.get("adminKey", "")).strip()

        if not ADMIN_NAME_PATTERN.fullmatch(admin_name):
            msg = "Nume admin invalid (3-32, litere/cifre/._-)."
            send_json(self, 400, {"ok": False, "msg": msg, "message": msg})
            return

        allowed, throttle_msg, throttle_key = check_login_attempts(self, admin_name)
        if not allowed:
            send_json(self, 429, {"ok": False, "msg": throttle_msg, "message": throttle_msg})
            return

        valid_key, auth_err = validate_admin_key(admin_key)
        if not valid_key:
            count, blocked_until = register_login_failure(throttle_key)
            msg = auth_err
            if blocked_until > 0:
                msg = "Prea multe incercari. Login blocat temporar."
            log_event(admin_name, "AdminLogin", "-", "ERROR", msg, {"attempts": count})
            send_json(self, 401, {"ok": False, "msg": msg, "message": msg})
            return

        clear_login_failures(throttle_key)
        session_ok, session_id, csrf_token, session_err = create_admin_session(self, admin_name)
        if not session_ok:
            msg = f"Nu am putut crea sesiunea: {session_err}"
            log_event(admin_name, "AdminLogin", "-", "ERROR", msg)
            send_json(self, 500, {"ok": False, "msg": msg, "message": msg})
            return

        log_event(admin_name, "AdminLogin", "-", "SUCCESS", "Autentificare admin reusita")
        send_json(
            self,
            200,
            {
                "ok": True,
                "msg": "Login reusit",
                "message": "Login reusit",
                "adminName": admin_name,
                "csrfToken": csrf_token,
            },
            extra_headers=[("Set-Cookie", build_session_cookie(session_id))],
        )
