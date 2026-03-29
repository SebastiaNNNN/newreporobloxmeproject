from http.server import BaseHTTPRequestHandler

from api._common import (
    as_users_map,
    firebase_get,
    read_json,
    search_users,
    send_json,
    validate_admin_session,
    validate_request_origin,
)


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        origin_ok, origin_err = validate_request_origin(self)
        if not origin_ok:
            send_json(self, 403, {"ok": False, "msg": origin_err})
            return
        send_json(self, 200, {"ok": True})

    def do_POST(self):
        origin_ok, origin_err = validate_request_origin(self)
        if not origin_ok:
            send_json(self, 403, {"ok": False, "msg": origin_err})
            return

        body, err = read_json(self)
        if err:
            send_json(self, 400, {"ok": False, "msg": err})
            return

        ok, auth_err, _ = validate_admin_session(self, body)
        if not ok:
            send_json(self, 401, {"ok": False, "msg": auth_err})
            return

        query = str(body.get("query", "")).strip()
        limit = body.get("limit", 20)
        try:
            limit = int(limit)
        except Exception:
            limit = 20
        limit = max(1, min(limit, 80))

        all_ok, all_users_raw, all_err = firebase_get("users")
        if not all_ok:
            send_json(self, 502, {"ok": False, "msg": all_err})
            return

        users = as_users_map(all_users_raw)
        if not users:
            send_json(self, 200, {"ok": True, "count": 0, "users": []})
            return

        found = search_users(users, query, limit)
        send_json(self, 200, {"ok": True, "count": len(found), "users": found})
