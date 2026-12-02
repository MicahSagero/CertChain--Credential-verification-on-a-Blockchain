"""CertChain web app - stdlib only (plus `cryptography`). Run:  python3 server.py"""
import copy
import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from blockchain import (CredentialChain, KeyPair, make_tx, credential_hash)

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
KEYS_FILE = os.path.join(DATA, "keys.json")
CHAIN_FILE = os.path.join(DATA, "chain.json")

REGULATOR_NAME = "Commission for University Education (CUE)"
INSTITUTIONS = ["Jomo Kenyatta University of Agriculture and Technology",
                "University of Nairobi", "Kenyatta University"]


class App:
    """Holds keys + chain. In this DEMO the server signs on behalf of the
    institution chosen in the UI. In production each institution would sign
    locally with its own private key and only submit the signed transaction."""

    def __init__(self):
        os.makedirs(DATA, exist_ok=True)
        self.keys = self._load_keys()
        if os.path.exists(CHAIN_FILE):
            with open(CHAIN_FILE) as f:
                self.chain = CredentialChain.from_dict(json.load(f))
        else:
            self.reset()
        self.backup = None

    def _load_keys(self):
        if os.path.exists(KEYS_FILE):
            with open(KEYS_FILE) as f:
                raw = json.load(f)
            return {k: KeyPair.from_private_hex(v) for k, v in raw.items()}
        keys = {"regulator": KeyPair()}
        for n in INSTITUTIONS:
            keys[n] = KeyPair()
        with open(KEYS_FILE, "w") as f:
            json.dump({k: v.private_hex for k, v in keys.items()}, f)
        return keys

    def save(self):
        with open(CHAIN_FILE, "w") as f:
            json.dump(self.chain.to_dict(), f)

    def reset(self):
        reg = self.keys["regulator"]
        self.chain = CredentialChain(reg.public_hex)
        for n in INSTITUTIONS:
            self.chain.add_transaction(make_tx(
                "REGISTER_ISSUER",
                {"name": n, "public_key": self.keys[n].public_hex}, reg))
        self.chain.mine_pending()
        self.save()

    # ---- actions
    def issue(self, inst, fields):
        if inst not in INSTITUTIONS:
            raise ValueError("Unknown institution")
        cred = {
            "serial": secrets.token_hex(6).upper(),
            "student_name": fields["student_name"].strip(),
            "student_id": fields["student_id"].strip(),
            "award": fields["award"].strip(),
            "classification": fields["classification"].strip(),
            "graduation_date": fields["graduation_date"].strip(),
            "institution": inst,
        }
        if not all(cred.values()):
            raise ValueError("All fields are required")
        h = credential_hash(cred)
        tx = make_tx("ISSUE", {"hash": h}, self.keys[inst])
        self.chain.add_transaction(tx)
        blk = self.chain.mine_pending()
        self.save()
        return {"credential": cred, "hash": h, "block": blk.index,
                "nonce": blk.nonce}

    def revoke(self, inst, h, reason):
        tx = make_tx("REVOKE", {"hash": h, "reason": reason or "unspecified"},
                     self.keys[inst])
        self.chain.add_transaction(tx)
        blk = self.chain.mine_pending()
        self.save()
        return {"block": blk.index}

    def state(self):
        return {"regulator": REGULATOR_NAME,
                "institutions": INSTITUTIONS,
                "chain": self.chain.to_dict()["chain"],
                "audit": self.chain.validate_chain(),
                "tampered": self.backup is not None}

    def tamper(self, block_index):
        """Demo only: silently edit stored data, like an attacker with DB access."""
        b = self.chain.chain[block_index]
        if not b.transactions:
            raise ValueError("Pick a block that has transactions")
        if self.backup is None:
            self.backup = copy.deepcopy(self.chain.to_dict())
        tx = b.transactions[-1]
        if tx["type"] == "ISSUE":
            h = tx["payload"]["hash"]
            tx["payload"]["hash"] = ("0" if h[0] != "0" else "1") + h[1:]
        else:
            tx["payload"]["name"] = "FORGED UNIVERSITY"
        self.save()

    def restore(self):
        if self.backup:
            self.chain = CredentialChain.from_dict(self.backup)
            self.backup = None
            self.save()


APP = App()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "static", "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            return self._send(200, APP.state())
        self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            p = self.path
            if p == "/api/issue":
                r = APP.issue(body["institution"], body)
            elif p == "/api/verify":
                r = APP.chain.verify_credential(body["credential"])
            elif p == "/api/revoke":
                r = APP.revoke(body["institution"], body["hash"], body.get("reason"))
            elif p == "/api/tamper":
                APP.tamper(int(body["block"])); r = {"ok": True}
            elif p == "/api/restore":
                APP.restore(); r = {"ok": True}
            elif p == "/api/reset":
                APP.reset(); APP.backup = None; r = {"ok": True}
            else:
                return self._send(404, {"error": "not found"})
            self._send(200, r)
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            self._send(400, {"error": str(e)})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"CertChain running at http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
