# CertChain — Blockchain Academic Credential Verification

CertChain is a teaching prototype for the BCT 2403 Distributed Ledgers & Blockchain course. It demonstrates how academic credentials can be issued, verified, and revoked using a small permissioned blockchain implemented from scratch in Python.

The prototype addresses a practical trust problem: paper certificates and centralized records can be forged, altered, slow to verify, or unavailable when an institution loses its archives. CertChain lets an employer verify a credential in seconds using a public ledger, while keeping the student's personal record off-chain.

> **Important:** This is an educational single-node prototype, not a production credential platform. The limitations and production considerations are documented below.

## Why use a blockchain?

Academic credentials involve multiple parties—regulators, universities, graduates, and employers—that may not share one trusted database administrator. A blockchain is useful here because it provides a shared, append-only history with tamper evidence:

| Problem with a conventional registry | What CertChain demonstrates |
|---|---|
| A single administrator can silently alter a record | Hash-linked blocks, transaction IDs, signatures, and Merkle roots expose changes |
| Employers may wait days for registrar confirmation | Verification is a local hash lookup plus cryptographic proof |
| Letterheads and stamps do not prove who issued a credential | Registered institutions sign transactions with Ed25519 keys |
| A full certificate on a public ledger would expose personal data | Only a SHA-256 fingerprint is stored on-chain |
| Revocation by deletion hides history | Revocation is a signed, append-only event |
| Graduates depend on one institution's archive | The credential file can be retained by the graduate and checked against the ledger |

Blockchain does not prove that a university entered truthful information. It proves that an authorized issuer signed and recorded a particular fingerprint and that the record has not been silently changed afterward.

## System architecture

CertChain uses a **permissioned** blockchain. A regulator, represented in the demo by the Commission for University Education (CUE), registers institutions. Registered institutions can issue credentials and revoke credentials they issued. Anyone with the credential file can verify it against the ledger.

```mermaid
flowchart LR
    R[Regulator / CUE\nregisters issuers] --> L[(Permissioned ledger)]
    U[University\nEd25519 signs credential hash] --> L
    U --> G[Graduate\nkeeps credential JSON privately]
    G --> E[Employer\nrecomputes hash and verifies]
    E --> L
    L --> V[VALID / REVOKED / NOT_FOUND]
```

### Components

- **`blockchain.py`** — The core ledger engine: canonical JSON, SHA-256 hashing, Ed25519 signatures, Merkle trees and proofs, blocks, proof-of-work, transaction validation, chain auditing, and JSON persistence.
- **`server.py`** — A standard-library HTTP server that exposes issuing, verification, revocation, ledger inspection, tamper simulation, restoration, and reset operations.
- **`static/index.html`** — A browser interface with three views: University Portal, Employer Verification, and Ledger & Attack Demo.
- **`data/`** — Runtime-generated ledger and key files. These are intentionally not source-controlled because private keys are generated locally for each demo run.
- **`test_certchain.py`** — Unit tests covering the cryptographic and ledger rules.
- **`CertChain_Presentation.pptx`** — The accompanying course presentation.

### On-chain versus off-chain data

The ledger stores the credential fingerprint, issuer public key, transaction signature, timestamps, block information, registered institutions, and revocation records. The credential JSON itself remains with the graduate and is shared with an employer when verification is needed. The credential contains the student's name, student ID, award, classification, graduation date, institution, and a random serial number.

A random serial number makes each credential fingerprint unique and makes it harder to guess a credential by hashing likely combinations of a student's name and grade. The design is privacy-preserving, but the demo's ledger and server are not a complete privacy system: production deployments would need careful metadata, access-control, and key-management policies.

## How issuing works

1. The university portal creates a credential JSON object with a random serial number and the academic details.
2. CertChain serializes the object as deterministic, sorted JSON and computes its SHA-256 fingerprint.
3. The issuing institution creates an `ISSUE` transaction containing only that fingerprint and signs the transaction with its Ed25519 private key.
4. The chain validates the signature, confirms that the signer is a registered institution, and rejects duplicate issuance.
5. Pending transactions are grouped into a block. Their transaction IDs are summarized by a Merkle root.
6. The block is mined by searching for a nonce that makes its SHA-256 hash start with the configured number of zeroes (`DIFFICULTY = 4` in the demo).
7. The block stores the previous block hash, creating a linked history. The full chain is persisted to `data/chain.json`.
8. The graduate receives the credential JSON and can download it from the browser interface.

## How verification works

1. An employer receives the candidate's credential JSON, either pasted into the verification form or loaded from a JSON file.
2. CertChain recomputes the SHA-256 fingerprint locally from the exact credential contents.
3. The ledger is searched for an `ISSUE` transaction with that fingerprint.
4. If found, CertChain constructs and checks a Merkle inclusion proof against the block's Merkle root.
5. The issuer registration, transaction signature, block link, proof-of-work, and chain audit can be checked as part of the ledger validation.
6. A matching revocation event changes the result to `REVOKED`.

The interface reports one of three outcomes:

- **`VALID`** — The credential fingerprint is recorded, the issuer is recognized, and the credential has not been revoked.
- **`REVOKED`** — The credential was recorded but the original issuer later added a signed revocation event.
- **`NOT_FOUND`** — The fingerprint is not on the ledger, commonly because the credential is forged or one field was changed.

Changing a single character changes the entire SHA-256 fingerprint, so changing a grade or award produces no ledger match.

## Revocation and permissions

Records are never deleted. The original issuing institution creates a signed `REVOKE` transaction containing the credential fingerprint and a reason, and that event is mined into a later block. The chain rejects revocations for unknown credentials, revocations by a different institution, and duplicate revocations.

The regulator alone can register issuers. An unregistered key cannot issue or revoke credentials. These rules demonstrate permissioned participation while retaining an auditable history.

## Core concepts implemented from scratch

CertChain deliberately avoids a blockchain framework so that the main mechanisms are visible in `blockchain.py`:

- **Canonical serialization** — Sorted, compact JSON ensures the same object produces the same bytes before hashing or signing.
- **SHA-256 fingerprints** — Credentials and block headers are hashed with SHA-256.
- **Hash pointers** — Every block stores the previous block hash. Changing an earlier block breaks later links.
- **Transaction IDs** — Each signed transaction receives a deterministic transaction ID.
- **Ed25519 digital signatures** — Every transaction is signed and validated against the signer's public key.
- **Merkle trees** — Transactions are summarized in a Merkle root; inclusion proofs require only a sibling path rather than the entire block.
- **Proof-of-work** — A nonce is searched until the block hash has the required leading zeroes.
- **Transaction pool and mining** — Valid transactions enter a pending pool, then become part of a mined block.
- **Permissioned admission** — Only the regulator can register issuers; only registered issuers can issue; only the original issuer can revoke.
- **Append-only state** — Revocation is represented by a new transaction, preserving history.
- **Full-chain auditing** — The validator checks block hashes, links, proof-of-work, Merkle roots, transaction IDs, signatures, and issuer rules.
- **Persistence and recovery** — Blocks are serialized to JSON and loaded back into the chain without losing verification behavior.

## Technologies used

- Python 3
- Python standard library: `http.server`, `json`, `hashlib`, `secrets`, `unittest`, and related modules
- `cryptography` for Ed25519 key generation, signing, and signature verification
- HTML, CSS, and browser JavaScript for the single-page demo interface
- JSON for credentials, transactions, and local ledger persistence
- Mermaid syntax in this README for the architecture diagram

Install the only external Python dependency with:

```bash
python3 -m pip install cryptography
```

## Running the demo

From the project directory:

```bash
python3 server.py
```

Open [http://localhost:8000](http://localhost:8000).

The application creates fresh runtime files under `data/` on first start. This keeps demo private keys out of source control. To use a different port:

```bash
python3 server.py 8080
```

### Suggested five-minute demonstration

1. In **University Portal**, issue a credential and click **Sign & record on blockchain**.
2. In **Employer Verification**, verify the generated credential and observe `AUTHENTIC` plus a valid Merkle proof.
3. Click **Simulate forgery**, change the credential, and verify again. The result is `NOT FOUND`.
4. In **Ledger & Attack Demo**, tamper with a block. The audit should flag the altered transaction, signature, or hash.
5. Restore the original ledger, then revoke the credential from the University Portal and verify it again. The result becomes `REVOKED`.

## HTTP API

The demo server exposes these endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/state` | Return the ledger, registered institutions, and audit result |
| `POST` | `/api/issue` | Create, sign, mine, and persist a credential |
| `POST` | `/api/verify` | Verify a credential object against the chain |
| `POST` | `/api/revoke` | Add a signed revocation transaction |
| `POST` | `/api/tamper` | Demo-only direct alteration of a block |
| `POST` | `/api/restore` | Restore the pre-tamper demo snapshot |
| `POST` | `/api/reset` | Rebuild the demo ledger |

## Tests

Run the automated test suite with:

```bash
python3 -m unittest -v
```

The tests cover issuing and verification, altered credentials, issuer permissions, signature failures, duplicate issuance, revocation, tamper detection, broken hash links, Merkle proofs for odd and even leaf counts, and persistence round trips.

The test module lowers the mining difficulty to keep tests fast; the running demo retains the teaching difficulty of four leading zeroes.

## Limitations and future work

This project intentionally makes several simplifications:

- It is a single-node demo, not a peer-to-peer network with replicated consensus.
- The demo server signs on behalf of institutions; production institutions should sign locally and submit signed transactions.
- Proof-of-work is included for teaching. A permissioned production network would more likely use Proof-of-Authority, PBFT, or another fault-tolerant consensus mechanism.
- The system proves what an authorized issuer recorded, not that the academic claim was truthful.
- Runtime JSON persistence is not a secure database or a hardened key-management solution.
- The HTTP server is a demonstration server and does not include production authentication, authorization, TLS, rate limiting, or operational monitoring.

Potential extensions include a multi-node PoA/PBFT network, QR-coded verification links, W3C Verifiable Credentials, a student wallet with selective disclosure, hardware-backed issuer keys, and integration with regulator systems.

## Security and privacy note

Never commit `data/keys.json` or any real institutional private key. The `.gitignore` excludes generated key and chain files. Use test identities only, and treat all demo credentials and keys as disposable.

## License

No license has been specified for this course prototype. Add a license before redistributing it publicly.
