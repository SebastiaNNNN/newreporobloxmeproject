from http.server import BaseHTTPRequestHandler

from api._common import (
    clear_session_cookie,
    destroy_admin_session,
    get_session_id,
    read_json,
    send_json,
    validate_admin_session,
    validate_request_origin,
)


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

        session_id = get_session_id(self)
        session_ok, _, _ = validate_admin_session(self, body)
        if session_ok and session_id:
            destroy_admin_session(session_id)

        send_json(
            self,
            200,
            {"ok": True, "msg": "Logout reusit", "message": "Logout reusit"},
            extra_headers=[("Set-Cookie", clear_session_cookie())],
        )
