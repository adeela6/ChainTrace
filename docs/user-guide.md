# ChainTrace User Guide

Owner: C. For analysts and viewers. Admins: see [admin-guide.md](admin-guide.md).

ChainTrace records who has held each piece of digital evidence and proves that neither the file nor its history has changed. The files stay in normal storage. Their SHA-256 fingerprints and every handover go into a signed, linked ledger that anyone with access can re-check.

## Signing in

Open the address your admin gave you (for a local install, http://127.0.0.1:8000) and sign in. After 30 minutes without activity you're signed out. Five wrong passwords in a minute lock that username out for a minute.

What you see depends on your role:

| | Analyst | Viewer |
|---|---|---|
| Cases | Cases you're a member of; create new ones | Cases you're a member of |
| Evidence | Register, transfer, accept | See IDs, hashes and the custody timeline |
| File names, titles, reasons, usernames | Yes | Hidden (redacted by the server) |
| Verify | Chain, case members' evidence | No |
| Export reports | JSON and PDF | No |

## Analysts

### Create a case

**Cases → New case.** Give it a title (up to 120 characters) and, if useful, a description (up to 1,000). You become its first member, and the only person besides an admin who can change its members.

### Add or remove case members

Open the case. Under **Members**, click **Add member** and pick a person: active analysts and viewers who aren't members yet. Analyst members can receive the case's evidence; viewers only see redacted details. **Remove** asks you to confirm. Someone who holds evidence in the case, or is about to receive a transfer, can't be removed until that's resolved.

### Register evidence

Open the case and click **Register evidence**. Allowed: `.txt`, `.log`, `.csv`, `.json`, `.pdf`, `.png`, `.jpg`, `.zip`, up to 25 MB, unless your admin changed this. Files are checked by their content, so a renamed file is refused. The server computes the SHA-256, stores the file and adds a REGISTER block signed with your key. The same file can't be registered twice in one case.

### Hand evidence over

1. Open the evidence and click **Transfer custody**. A dialog opens; nothing is sent until you submit it.
2. Choose the receiving analyst (they must be a member of the case), give a reason (it goes into the ledger), and enter your password again. The server only uses your signing key after this re-check.

Custody **doesn't move yet**: the transfer is pending until the receiver accepts. While it's pending, nobody can start another transfer of that item.

### Accept evidence

When something is sent to you, its evidence page shows **Accept custody**. Compare the SHA-256 shown with the file you received, tick the box to confirm they match, and enter your password. The server re-hashes the stored file before it signs your ACCEPT. If the file changed, the accept is refused. Once accepted, you're the custodian.

### Check integrity

- **Evidence page → Integrity check → Verify**: re-hashes that file and checks its blocks.
- **Dashboard → Verify chain**: checks the whole ledger.
- **Verifications** lists every past run. Filter by scope or result, and select up to two runs to compare them side by side.

A PASS means every link, hash, signature, custody step and file matches. A FAIL names the exact check and block, for example `FILE_HASH_MATCH` at block 2. Report a FAIL to your admin right away; don't try to "fix" anything yourself.

### Export a report

On the case page, **Download report (JSON)** or **(PDF)**. The report lists the evidence, hashes and custody history, plus the chain head at export time. Keeping a copy outside the system is what lets anyone prove later that recent history wasn't deleted.

## Viewers

Viewers can read, nothing more. You see:

- the case number, evidence IDs and their SHA-256 hashes, so you can check a copy of a file independently;
- the custody timeline, with roles (for example "analyst") instead of names;
- nothing else: file names, case titles, descriptions, transfer reasons and usernames are removed by the server, not just hidden on screen.

You can't verify, export, transfer or change members. If a button for that appears to be missing, that's by design.

## When something goes wrong

| Message | Meaning |
|---|---|
| "You are not logged in or your session has expired." | Sign in again. |
| "Re-authentication failed." | Wrong password on a transfer or accept. Too many in a row locks you out for a minute. |
| "Only the current custodian can transfer this evidence." | Someone else holds it, or a handover is still pending. |
| "The selected recipient is not valid." | The receiver must be an active analyst who is a member of the case, and not you. |
| "This file type is not allowed." | The extension isn't allowed, or the content doesn't match it. |
| "Too many attempts." | Rate limit (10 uploads or 10 transfers per minute). Wait a minute. |
| Any message with a reference | Give the reference to your admin. It finds the exact entry in the audit log. |
