import copy
import unittest
import blockchain as bc
from blockchain import *

bc.DIFFICULTY = 2  # fast tests
import blockchain
blockchain.Block.__init__.__defaults__ = (None, 0, 2)  # timestamp, nonce, difficulty


def setup():
    reg, uni, other = KeyPair(), KeyPair(), KeyPair()
    c = CredentialChain(reg.public_hex)
    c.add_transaction(make_tx("REGISTER_ISSUER", {"name": "Uni A", "public_key": uni.public_hex}, reg))
    c.mine_pending()
    return c, reg, uni, other


CRED = {"serial": "A1", "student_name": "Jane Doe", "award": "BSc CS"}


class Tests(unittest.TestCase):
    def test_issue_and_verify(self):
        c, _, uni, _ = setup()
        c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni))
        c.mine_pending()
        r = c.verify_credential(CRED)
        self.assertEqual(r["status"], "VALID")
        self.assertTrue(r["merkle_proof_valid"])
        self.assertTrue(c.validate_chain()["valid"])

    def test_forged_credential_not_found(self):
        c, _, uni, _ = setup()
        c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni))
        c.mine_pending()
        fake = dict(CRED, award="BSc CS First Class")
        self.assertEqual(c.verify_credential(fake)["status"], "NOT_FOUND")

    def test_unregistered_issuer_rejected(self):
        c, _, _, other = setup()
        with self.assertRaises(ValueError):
            c.add_transaction(make_tx("ISSUE", {"hash": "ab"}, other))

    def test_only_regulator_registers(self):
        c, _, uni, other = setup()
        with self.assertRaises(ValueError):
            c.add_transaction(make_tx("REGISTER_ISSUER", {"name": "X", "public_key": other.public_hex}, uni))

    def test_bad_signature_rejected(self):
        c, _, uni, _ = setup()
        tx = make_tx("ISSUE", {"hash": "ab"}, uni)
        tx["payload"]["hash"] = "cd"
        with self.assertRaises(ValueError):
            c.add_transaction(tx)

    def test_duplicate_issue_rejected(self):
        c, _, uni, _ = setup()
        c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni))
        c.mine_pending()
        with self.assertRaises(ValueError):
            c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni))

    def test_revocation(self):
        c, _, uni, other = setup()
        h = credential_hash(CRED)
        c.add_transaction(make_tx("ISSUE", {"hash": h}, uni)); c.mine_pending()
        c.add_transaction(make_tx("REVOKE", {"hash": h, "reason": "fraud"}, uni)); c.mine_pending()
        r = c.verify_credential(CRED)
        self.assertEqual(r["status"], "REVOKED")
        self.assertIn("fraud", r["detail"])

    def test_tamper_detected(self):
        c, _, uni, _ = setup()
        c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni)); c.mine_pending()
        c.chain[1].transactions[0]["payload"]["name"] = "Evil"
        a = c.validate_chain()
        self.assertFalse(a["valid"])

    def test_chain_link_break_detected(self):
        c, _, uni, _ = setup()
        for i in range(3):
            c.add_transaction(make_tx("ISSUE", {"hash": f"h{i}"}, uni)); c.mine_pending()
        c.chain[1].prev_hash = "f" * 64
        self.assertFalse(c.validate_chain()["valid"])

    def test_merkle_proof(self):
        leaves = [sha256(str(i).encode()) for i in range(7)]
        root = merkle_root(leaves)
        for i in range(7):
            self.assertTrue(verify_merkle_proof(leaves[i], merkle_proof(leaves, i), root))
        self.assertFalse(verify_merkle_proof(leaves[0], merkle_proof(leaves, 1), root))

    def test_roundtrip_persistence(self):
        c, _, uni, _ = setup()
        c.add_transaction(make_tx("ISSUE", {"hash": credential_hash(CRED)}, uni)); c.mine_pending()
        c2 = CredentialChain.from_dict(copy.deepcopy(c.to_dict()))
        self.assertEqual(c2.verify_credential(CRED)["status"], "VALID")
        self.assertTrue(c2.validate_chain()["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
