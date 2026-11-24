#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PORT = int(os.environ.get("AGENT_VAULT_PORT", "8787"))
GRANT_SECONDS = int(os.environ.get("AGENT_VAULT_GRANT_SECONDS", "900"))
PROMPT_SECONDS = int(os.environ.get("AGENT_VAULT_PROMPT_SECONDS", "180"))
WAIT_SECONDS = int(os.environ.get("AGENT_VAULT_WAIT_SECONDS", "45"))
RBW = os.environ.get("AGENT_VAULT_RBW", "rbw")
HARK_API = os.environ.get("AGENT_VAULT_HARK_API", "https://hark.fyi/api/agent")
HARK_TOKEN_FILE = os.environ.get("AGENT_VAULT_HARK_TOKEN_FILE", "/etc/agent-vault/hark-token")
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}

grants: dict[tuple[str, str], float] = {}
pending: dict[tuple[str, str], dict] = {}
state_lock = threading.Lock()


def log(**fields):
    print(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), **fields}), flush=True)


def hark_token():
    with open(HARK_TOKEN_FILE) as f:
        return f.read().strip()


def hark(method, path, payload=None, timeout=35):
    request = urllib.request.Request(
        HARK_API + path,
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Authorization": f"Bearer {hark_token()}",
            "Content-Type": "application/json",
            "User-Agent": "agent-vault/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read(300).decode(errors="replace").strip()
        raise RuntimeError(f"Hark {method} {path}: HTTP {error.code}: {detail}") from None


def rbw(*args):
    result = subprocess.run(
        [RBW, *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL
    )
    return result.returncode, result.stdout, result.stderr.strip()


def vault_unlocked():
    return rbw("unlocked")[0] == 0


def host_matches(host, uri):
    if "://" not in uri:
        uri = "https://" + uri
    uri_host = (urlsplit(uri).hostname or "").lower()
    if not uri_host:
        return False
    return host == uri_host or host.endswith("." + uri_host) or uri_host.endswith("." + host)


def find_entry(url, host, user):
    code, out, err = rbw("get", "--raw", url, *([user] if user else []))
    if code != 0:
        if "multiple entries" in err.lower():
            return None, (409, "Several entries match this site. Send the 'user' field to select one.")
        return None, (404, "No entry matches this site.")
    entry = json.loads(out)
    data = entry.get("data") or {}
    uris = [u.get("uri", "") if isinstance(u, dict) else str(u) for u in data.get("uris") or []]
    if not any(host_matches(host, uri) for uri in uris):
        return None, (404, "No entry has a website that matches this site.")
    return entry, None


def ask_user(host, entry, reason):
    username = (entry.get("data") or {}).get("username") or "no username"
    prompt = f"{host}: {entry.get('name', '?')} ({username}). Reason: {reason}"
    created = hark(
        "POST",
        "/interactions",
        {
            "title": "Agent wants a password",
            "prompt": prompt[:240],
            "kind": "approval",
            "presentation": "live_activity",
            "style": "signal",
            "primaryLabel": "Approve",
            "secondaryLabel": "Deny",
            "expiresInSeconds": PROMPT_SECONDS,
        },
    )
    interaction_id = created["interaction"]["id"]
    if not created.get("accepted"):
        hark("POST", f"/interactions/{interaction_id}/cancel", {})
        return "undelivered"
    deadline = time.time() + PROMPT_SECONDS + 10
    while time.time() < deadline:
        result = hark("GET", f"/interactions/{interaction_id}/wait?timeout=25")
        status = result["interaction"]["status"]
        if status != "pending":
            return status
    return "expired"


def run_approval(key, waiter, host, entry, reason):
    try:
        status = ask_user(host, entry, reason)
    except Exception as error:
        log(event="hark_error", host=host, error=str(error))
        status = "error"
    with state_lock:
        if status == "approved":
            grants[key] = time.time() + GRANT_SECONDS
        waiter["status"] = status
        pending.pop(key, None)
    waiter["done"].set()
    log(event="decision", host=host, entry=entry.get("name"), status=status)


def approval_status(key, host, entry, reason):
    with state_lock:
        if grants.get(key, 0) > time.time():
            return "approved"
        waiter = pending.get(key)
        if waiter is None:
            waiter = {"done": threading.Event(), "status": None}
            pending[key] = waiter
            threading.Thread(
                target=run_approval, args=(key, waiter, host, entry, reason), daemon=True
            ).start()
    waiter["done"].wait(WAIT_SECONDS)
    return waiter["status"] or "pending"


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-vault"

    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def trusted(self):
        if self.headers.get("Host") not in ALLOWED_HOSTS or self.headers.get("Origin"):
            self.reply(403, {"error": "Requests from web pages are not accepted."})
            return False
        return True

    def do_GET(self):
        if not self.trusted():
            return
        if self.path == "/health":
            return self.reply(200, {"ok": True, "unlocked": vault_unlocked()})
        self.reply(404, {"error": "Not found."})

    def do_POST(self):
        if not self.trusted():
            return
        if self.path == "/revoke":
            with state_lock:
                grants.clear()
            log(event="revoke_all")
            return self.reply(200, {"ok": True})
        if self.path != "/secret":
            return self.reply(404, {"error": "Not found."})

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError
            request = json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            return self.reply(400, {"error": "Send a JSON body of at most 4 KiB."})

        url = str(request.get("url") or "").strip()
        user = str(request.get("user") or "").strip() or None
        reason = " ".join(str(request.get("reason") or "").split())[:160]
        if "://" not in url:
            url = "https://" + url
        host = (urlsplit(url).hostname or "").lower()
        if not host or not reason:
            return self.reply(400, {"error": "Send 'url' (the sign-in page) and 'reason'."})

        if not vault_unlocked():
            return self.reply(503, {"error": "The vault is locked. Ask the user to run 'agent-vault unlock'."})

        entry, problem = find_entry(url, host, user)
        if problem:
            return self.reply(problem[0], {"error": problem[1]})

        key = (host, entry.get("id", ""))
        log(event="request", host=host, entry=entry.get("name"), reason=reason)
        status = approval_status(key, host, entry, reason)
        if status == "pending":
            return self.reply(202, {"status": "pending", "retry": "Send the same request again to keep waiting."})
        if status != "approved":
            return self.reply(403, {"status": status, "error": "The user did not approve this request."})

        data = entry.get("data") or {}
        secret = {"name": entry.get("name"), "username": data.get("username"), "password": data.get("password")}
        if request.get("totp") and data.get("totp"):
            code, out, _ = rbw("code", entry["id"])
            if code == 0:
                secret["totp"] = out.strip()
        log(event="released", host=host, entry=entry.get("name"))
        self.reply(200, secret)


def main():
    if not os.path.exists(HARK_TOKEN_FILE):
        sys.exit(f"Missing Hark token: {HARK_TOKEN_FILE}")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    log(event="listening", port=PORT, grant_seconds=GRANT_SECONDS)
    server.serve_forever()


if __name__ == "__main__":
    main()
