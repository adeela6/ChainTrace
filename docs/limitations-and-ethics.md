# Limitations and Ethics

Owner: B. Reviewer: D. Threat IDs (TM-xx) refer to [threat-model.md](threat-model.md).

ChainTrace is a course prototype. It shows that custody records can be made tamper-evident and independently checkable. This document says plainly what it does **not** guarantee, and the ethical limits on how it should be used.

## Security limitations

### 1. The server holds the signing keys (TM-14)

Each analyst's Ed25519 private key is stored on the server, encrypted with `CHAINTRACE_MASTER_KEY` from `.env`. The server decrypts it only after the analyst re-enters their password. A **fully compromised server**, one where an attacker holds both the database and `.env`, or controls the running process, could sign custody events in any analyst's name.

So a signature proves that the analyst's key was used after a successful password check on that server. It does not prove the analyst personally approved that exact block.

**The stronger design** is browser-side signing with the Web Crypto API. Each key is generated and kept in the analyst's browser or on a hardware token; the server only ever sees public keys and signatures. A server compromise could then no longer forge new signatures. We didn't build it because of the time available and the complexity of key backup and recovery in the browser.

### 2. The chain head can be wiped with full database access (TM-05)

Every verification stores the chain head (`head_index`, `head_hash`), and `CHAIN_HEAD_CONSISTENT` fails if the chain later becomes shorter or its head block changes (tested by T5b). But the head is stored in the same database. Someone with full access to the database file can drop the append-only triggers and delete the newest blocks, the stored verification results and the audit rows **together**. No check inside the system can notice that.

**The real anchor is an exported head kept off the machine.** Every case report export and audit export carries the head at export time. Keep a copy somewhere the server can't reach: attached to the case file, emailed to a supervisor, or printed. Comparing it with a fresh verification proves the history wasn't cut back.

### 3. Detection, not prevention (TM-01, TM-02)

The triggers stop edits made through normal access, but anyone with file access can drop them (the T1 test does exactly that). ChainTrace **detects** changes when a verification runs; it doesn't stop them from happening, and it can't detect anything between verification runs.

### 4. Other limits

| Limit | Why it matters | Threat |
|---|---|---|
| The audit log isn't hash-linked | Someone with database access can edit audit rows without detection; only custody events are in the signed ledger | TM-15 |
| Database + `.env` stolen together | All private keys can be decrypted | TM-13 |
| `SESSION_COOKIE_SECURE=false` in development | The session cookie travels over plain HTTP; it must be `true` behind HTTPS in any real use | TM-11 |
| Rate limits are kept in memory | They reset when the server restarts and aren't shared between processes; slow guessing from many IPs is slowed down, not stopped | TM-09 |
| A hash proves "unchanged since registration" | ChainTrace says nothing about where a file came from or what happened to it before it was uploaded | none |
| Server clock timestamps | Times come from the server's clock, not a trusted timestamping service (RFC 3161) | none |
| Allowed types can carry malware | `.pdf` and `.zip` files are stored, never opened or run, by the server, but whoever downloads them must treat them as hostile | TM-12 |
| No password change, reset, MFA or key rotation | Accounts depend on one password; a leaked key can't be retired except by deactivating the user | none |
| Case creators choose members | A creator can add any active analyst or viewer; review membership through the `CASE_MEMBER_CHANGED` audit events | TM-20 |
| One SQLite file, one process | Verification time grows linearly with the chain (about 0.5 ms per block, 5.0 s at 10,000 blocks in the last run; see [test-results.md](test-results.md#metrics)) | none |
| Three service modules import from the web layer | Password hashing and viewer redaction live in `app/api`; see [completion-audit.md](completion-audit.md) | none |

## Ethics

**Synthetic data only.** Every file, user and case in the repository, the tests and the demo is made up. There is no real evidence, personal data or malware. Anyone extending the project should keep it that way.

**Not a certified forensic tool.** ChainTrace hasn't been reviewed against any legal standard for evidence handling, and rules on chain of custody and admissibility differ between countries. It must not be used for real investigations, or presented as proof in a real proceeding, without independent legal and technical review.

**Privacy and data minimisation.**
- Viewers see hashes and roles, never file names, titles, reasons or usernames. This is enforced by the server, not just hidden on screen (tested by T6).
- The audit log never stores passwords, session IDs, CSRF tokens, keys or file contents (AUD-05, T6).
- One known compromise: a failed login records the username exactly as typed, and people sometimes type a password into the username field by mistake. The audit log should therefore be readable only by admins, as it is.

**Append-only conflicts with erasure.** Blocks and audit rows can't be deleted, which is the point. Privacy laws such as the GDPR give people a right to have personal data erased. The ledger stores user IDs rather than names, which limits the damage. A real deployment would still need a documented legal basis for keeping these records, and a retention policy.

**Accountability depends on who holds the keys.** Because the server signs on the analyst's behalf (limitation 1), the people operating the server must be trusted, and their own actions audited. Admins are deliberately never custodians, so the people managing the system can't also move evidence.

**Dual-use tools.** `scripts/demo_tamper.py` drops the protection triggers and edits the ledger, to show that verification catches it. It refuses to run when `CHAINTRACE_ENV=production`, and it should never be deployed to or run on a real system.
