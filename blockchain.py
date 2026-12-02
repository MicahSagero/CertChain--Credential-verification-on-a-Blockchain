"""
CertChain - core blockchain engine.

A from-scratch, permissioned, proof-of-work blockchain for academic credential
verification. Only the SHA-256 *fingerprint* of a credential goes on-chain
(privacy by design); the credential itself stays with the student.

Concepts demonstrated (BCT 2403):
  * Blocks linked by hash pointers          * Merkle trees + inclusion proofs
  * Proof-of-Work mining                    * Digital signatures (Ed25519)
  * Immutability / tamper detection         * Permissioned participation
  * Transaction pool -> block -> chain      * Revocation as an append-only event
"""
import hashlib
import json
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

DIFFICULTY = 4  # number of leading hex zeros required in a block hash


# ----------------------------------------------------------------- helpers
def canonical(obj) -> bytes:
    """Deterministic JSON so the same data always hashes the same."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def credential_hash(credential: dict) -> str:
    """Fingerprint of a credential (the only thing that is stored on-chain)."""
    return sha256(canonical(credential))


# ------------------------------------------------------------------ keys
class KeyPair:
    def __init__(self, private: Ed25519PrivateKey = None):
        self._priv = private or Ed25519PrivateKey.generate()

    @property
    def public_hex(self) -> str:
        raw = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return raw.hex()

    @property
    def private_hex(self) -> str:
        raw = self._priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
        return raw.hex()

    @classmethod
    def from_private_hex(cls, h: str):
        return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(h)))

    def sign(self, data: bytes) -> str:
        return self._priv.sign(data).hex()


def verify_signature(public_hex: str, data: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(sig_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- Merkle
def merkle_root(hashes: list) -> str:
    if not hashes:
        return sha256(b"")
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256((level[i] + level[i + 1]).encode())
                 for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(hashes: list, index: int) -> list:
    """Sibling path proving hashes[index] is part of the root."""
    proof, level, i = [], list(hashes), index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        proof.append({"hash": level[sib], "side": "right" if sib > i else "left"})
        level = [sha256((level[j] + level[j + 1]).encode())
                 for j in range(0, len(level), 2)]
        i //= 2
    return proof


def verify_merkle_proof(leaf: str, proof: list, root: str) -> bool:
    cur = leaf
    for step in proof:
        pair = cur + step["hash"] if step["side"] == "right" else step["hash"] + cur
        cur = sha256(pair.encode())
    return cur == root


# ----------------------------------------------------------- transactions
# type: REGISTER_ISSUER | ISSUE | REVOKE
def make_tx(kind: str, payload: dict, signer: KeyPair) -> dict:
    body = {"type": kind, "payload": payload, "signer": signer.public_hex,
            "timestamp": round(time.time(), 3)}
    tx = dict(body)
    tx["signature"] = signer.sign(canonical(body))
    tx["tx_id"] = sha256(canonical(tx))
    return tx


def tx_body(tx: dict) -> dict:
    return {k: tx[k] for k in ("type", "payload", "signer", "timestamp")}


def tx_signature_ok(tx: dict) -> bool:
    return verify_signature(tx["signer"], canonical(tx_body(tx)), tx["signature"])


# ------------------------------------------------------------------ block
class Block:
    def __init__(self, index, prev_hash, transactions, timestamp=None,
                 nonce=0, difficulty=DIFFICULTY):
        self.index = index
        self.prev_hash = prev_hash
        self.transactions = transactions
        self.timestamp = timestamp or round(time.time(), 3)
        self.nonce = nonce
        self.difficulty = difficulty
        self.merkle_root = merkle_root([t["tx_id"] for t in transactions])
        self.hash = self.compute_hash()

    def header(self) -> dict:
        return {"index": self.index, "prev_hash": self.prev_hash,
                "merkle_root": self.merkle_root, "timestamp": self.timestamp,
                "nonce": self.nonce, "difficulty": self.difficulty}

    def compute_hash(self) -> str:
        return sha256(canonical(self.header()))

    def mine(self):
        target = "0" * self.difficulty
        while True:
            self.hash = self.compute_hash()
            if self.hash.startswith(target):
                return
            self.nonce += 1

    def to_dict(self) -> dict:
        d = self.header()
        d.update(hash=self.hash, transactions=self.transactions)
        return d

    @classmethod
    def from_dict(cls, d):
        b = cls(d["index"], d["prev_hash"], d["transactions"], d["timestamp"],
                d["nonce"], d["difficulty"])
        b.hash = d["hash"]          # keep stored hash so tampering is detectable
        b.merkle_root = d["merkle_root"]
        return b


# ------------------------------------------------------------- blockchain
class CredentialChain:
    """Permissioned chain: a trusted *regulator* (e.g. CUE) admits universities."""

    def __init__(self, regulator_pub: str):
        self.regulator = regulator_pub
        self.chain = []
        self.pending = []
        self._genesis()

    def _genesis(self):
        g = Block(0, "0" * 64, [], timestamp=0)
        g.mine()
        self.chain.append(g)

    # ---- queries
    def issuers(self) -> dict:
        out = {}
        for b in self.chain:
            for tx in b.transactions:
                if tx["type"] == "REGISTER_ISSUER":
                    out[tx["payload"]["public_key"]] = tx["payload"]["name"]
        return out

    def _find(self, h: str):
        """Return (issue_tx, block, revoke_tx|None) for a credential hash."""
        found, revoked = None, None
        for b in self.chain:
            for tx in b.transactions:
                if tx["type"] == "ISSUE" and tx["payload"]["hash"] == h:
                    found = (tx, b)
                if tx["type"] == "REVOKE" and tx["payload"]["hash"] == h:
                    revoked = tx
        return (found[0], found[1], revoked) if found else (None, None, revoked)

    # ---- transaction admission (validation rules)
    def add_transaction(self, tx: dict):
        if not tx_signature_ok(tx):
            raise ValueError("Invalid signature")
        issuers = self.issuers()
        for p in self.pending:   # pending registrations count for admission
            if p["type"] == "REGISTER_ISSUER":
                issuers[p["payload"]["public_key"]] = p["payload"]["name"]
        if tx["type"] == "REGISTER_ISSUER":
            if tx["signer"] != self.regulator:
                raise ValueError("Only the regulator can register issuers")
        elif tx["type"] in ("ISSUE", "REVOKE"):
            if tx["signer"] not in issuers:
                raise ValueError("Signer is not a registered institution")
            h = tx["payload"]["hash"]
            if tx["type"] == "ISSUE":
                if self._find(h)[0] or any(
                        p["type"] == "ISSUE" and p["payload"]["hash"] == h
                        for p in self.pending):
                    raise ValueError("Credential already issued")
            else:
                issue_tx, _, rev = self._find(h)
                if not issue_tx:
                    raise ValueError("Cannot revoke unknown credential")
                if issue_tx["signer"] != tx["signer"]:
                    raise ValueError("Only the issuing institution can revoke")
                if rev:
                    raise ValueError("Already revoked")
        else:
            raise ValueError("Unknown transaction type")
        self.pending.append(tx)
        return tx["tx_id"]

    def mine_pending(self) -> Block:
        if not self.pending:
            raise ValueError("Nothing to mine")
        blk = Block(len(self.chain), self.chain[-1].hash, self.pending)
        blk.mine()
        self.chain.append(blk)
        self.pending = []
        return blk

    # ---- verification
    def verify_credential(self, credential: dict) -> dict:
        h = credential_hash(credential)
        issue_tx, blk, rev = self._find(h)
        if not issue_tx:
            return {"status": "NOT_FOUND", "hash": h,
                    "detail": "No record of this credential on the ledger. "
                              "It may be forged or altered."}
        leaves = [t["tx_id"] for t in blk.transactions]
        idx = leaves.index(issue_tx["tx_id"])
        proof = merkle_proof(leaves, idx)
        ok = verify_merkle_proof(issue_tx["tx_id"], proof, blk.merkle_root)
        issuer = self.issuers().get(issue_tx["signer"], "Unknown")
        res = {"status": "REVOKED" if rev else "VALID", "hash": h,
               "issuer": issuer, "block": blk.index, "block_hash": blk.hash,
               "tx_id": issue_tx["tx_id"], "merkle_proof": proof,
               "merkle_proof_valid": ok,
               "issued_at": issue_tx["timestamp"]}
        if rev:
            res["detail"] = "Credential was revoked by the issuer: " + \
                            rev["payload"].get("reason", "no reason given")
        else:
            res["detail"] = f"Authentic. Issued by {issuer} and recorded in block #{blk.index}."
        return res

    def validate_chain(self) -> dict:
        """Full audit: hash links, PoW, Merkle roots, signatures, rules."""
        problems = []
        issuers = {}
        for i, b in enumerate(self.chain):
            if b.compute_hash() != b.hash:
                problems.append({"block": i, "error": "Block hash does not match its contents (data altered)"})
            if not b.hash.startswith("0" * b.difficulty):
                problems.append({"block": i, "error": "Proof-of-work invalid"})
            if merkle_root([t["tx_id"] for t in b.transactions]) != b.merkle_root:
                problems.append({"block": i, "error": "Merkle root mismatch (transactions altered)"})
            if i > 0 and b.prev_hash != self.chain[i - 1].hash:
                problems.append({"block": i, "error": "Broken link to previous block"})
            for tx in b.transactions:
                if sha256(canonical({k: v for k, v in tx.items() if k != "tx_id"})) != tx["tx_id"]:
                    problems.append({"block": i, "error": "Transaction id mismatch"})
                if not tx_signature_ok(tx):
                    problems.append({"block": i, "error": "Invalid transaction signature"})
                if tx["type"] == "REGISTER_ISSUER":
                    if tx["signer"] != self.regulator:
                        problems.append({"block": i, "error": "Issuer registered by non-regulator"})
                    issuers[tx["payload"]["public_key"]] = 1
                elif tx["signer"] not in issuers:
                    problems.append({"block": i, "error": "Transaction by unregistered institution"})
        return {"valid": not problems, "blocks": len(self.chain), "problems": problems}

    # ---- persistence
    def to_dict(self):
        return {"regulator": self.regulator, "pending": self.pending,
                "chain": [b.to_dict() for b in self.chain]}

    @classmethod
    def from_dict(cls, d):
        c = cls.__new__(cls)
        c.regulator = d["regulator"]
        c.pending = d["pending"]
        c.chain = [Block.from_dict(b) for b in d["chain"]]
        return c
