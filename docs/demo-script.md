# ChainTrace Demo Script

Owner: D. Everyone presents their own part (presenter in brackets). About 13 minutes.

## Before the demo

```bash
python scripts/reset_db.py --yes
python scripts/seed_demo_data.py
python scripts/run.py --no-reload
```

- Open http://127.0.0.1:8000 in two browser windows: a normal one and a private one, so two users can be logged in at once.
- Open a terminal in the repo folder (venv active) for the tamper steps.
- Have `docs/test-results.md` open in a tab for the closing summary.
- Rehearse once end to end. After a rehearsal, run the two reset lines again.

Demo logins: `ahmed`, `sara`, `bilal` (analysts) and `vera` (viewer), password `demo-password-1`; the admin from `.env`.

## 1. The idea (A, 1 min)

Evidence files stay in normal storage. Their SHA-256 hashes and every custody event go into a signed, hash-linked, append-only ledger that anyone can re-verify. Show the architecture diagram.

## 2. Roles and least privilege (A, 1.5 min)

1. Log in as the **admin**. Show the **Users** page: the admin creates accounts and changes roles.
2. Open **Settings**: lower the maximum upload size to 20 MB. The confirmation dialog shows old → new; save. (Set it back to 25 afterwards.)
3. Point out that the admin has no "new case" or "upload" buttons: admins manage the system but never touch evidence. Every check happens on the server; the buttons are only hidden.

## 3. Register evidence (C, 1.5 min)

1. Log in as **ahmed**. Open case CT-…-0002 *Server intrusion review*. Under **Members**, click **Add member** and add **bilal**: only the case creator or an admin can do this.
2. Open case CT-…-0001 *Laptop seizure* and upload a small `.txt` file. Show the SHA-256 and the REGISTER block that was added.
3. Try uploading a text file renamed to `.png`: it's rejected as `INVALID_FILE_TYPE` (checked by content, not by name).

## 4. Signed custody transfer (B, 2 min)

1. As **ahmed**, open the file just uploaded and transfer it to **sara**. The transfer dialog asks for a reason and the password again: the server signs the TRANSFER with ahmed's Ed25519 key only after re-authentication.
2. Show that custody has *not* changed yet: it's pending.
3. In the private window, log in as **sara**, open the same evidence and **accept**. The server re-hashes the file, and sara's key signs the ACCEPT. Now custody moves.
4. Show the custody timeline: two signatures per handover, so neither side can deny it.

## 5. Verification (B, 1 min)

On the dashboard, run **Verify chain**: PASS, with the number of blocks checked and the chain head (index and hash).

## 6. Tampering, live (D, 3 min)

Each step plays an attacker with direct access to the server's disk.

**Altered file (T2).** In the terminal:

```bash
python scripts/demo_tamper.py file server_access.log
```

Open `server_access.log` as ahmed and click **Verify**: FAIL, `FILE_HASH_MATCH`, naming the registered and the current hash. Run the same command again to undo it, and verify again: PASS.

**Edited record (T1).**

```bash
python scripts/demo_tamper.py block 5
```

Verify the chain: FAIL, `BLOCK_HASH_VALID` at block 5. The result names the exact check and block, never just "invalid".

**Deleted newest blocks (T5b), if time allows.** Run *Verify chain* first so the head is recorded, then `python scripts/demo_tamper.py truncate 2` and verify again: FAIL, `CHAIN_HEAD_CONSISTENT`. The remaining chain is perfectly linked; only the recorded head catches it. Exported reports carry that head, so a copy kept off the server is the real anchor.

## 7. Privacy (C, 1 min)

1. In the private window, log in as **vera** (viewer). Open the laptop case: she sees case number, evidence IDs, hashes and the custody timeline with role names only. No file names, titles, reasons or usernames.
2. As ahmed, export the case report (JSON or PDF) and show the chain head recorded in it.

## 8. Audit and tests (D, 1 min)

1. As the admin, open **Audit log**. Filter *Outcome = Failure*: the rejected upload and the failed verifications are there, naming the check and block. Clear the filter: the config change shows its old and new value, the member change shows `CASE_MEMBER_CHANGED`. No passwords, tokens or keys anywhere. Click **Export (JSON)**: the export carries the chain head.
2. Show `docs/test-results.md`: pass rate, T1-T6 / T5b / T-final results, 0 false positives and 0 false negatives, verification time at 100 / 1,000 / 10,000 blocks.

## 9. Limitations (B, 30 s)

The server holds the encrypted private keys, so a fully compromised server could sign. Browser-side signing (WebCrypto) is the stronger design. Someone with full database access could delete the blocks, verification results and audit rows together. That's why the exported chain head matters.

## If something goes wrong

| Problem | Recovery |
|---|---|
| A step fails or the data is messed up | Stop the server, `python scripts/reset_db.py --yes`, `python scripts/seed_demo_data.py`, start again (30 s). |
| Login says too many attempts | Wait one minute (5 attempts per minute per user). |
| The private window logs out the other user | Use a different browser for the second user. |
