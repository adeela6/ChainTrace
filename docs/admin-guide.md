# ChainTrace Administrator Guide

Owner: A. For whoever runs a ChainTrace server and holds the admin account. Installing and starting the app is in [setup-guide.md](setup-guide.md).

An admin manages the system but never handles evidence. Admins can't create cases, register files, or transfer or accept custody. That separation is deliberate (least privilege).

## The first admin

On the first start with an empty database, ChainTrace creates one admin from `SEED_ADMIN_USERNAME` and `SEED_ADMIN_PASSWORD` in `.env`. After that, `.env` is no longer read for the admin: changing the password there does nothing. Every other account is created by an admin.

## Users

**Users** page (or `POST /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}`).

| Task | How | Notes |
|---|---|---|
| Create a user | Username (3-32 letters, digits, `_` or `.`), password (10+ characters), role | Usernames are unique regardless of case. Analysts get an Ed25519 signing key pair at once; its fingerprint is shown in the list. |
| Change a role | Edit the user | Promoting someone to analyst gives them a key pair. Old keys are never deleted, because old blocks must still verify. |
| Deactivate | Edit the user, untick Active | Their sessions end immediately. They can't be a transfer recipient or be added to a case. |
| Last admin | | The last active admin can't be demoted or deactivated. |

Every change writes `USER_CREATED` or `ROLE_CHANGED` to the audit log, with old and new values.

## Case members

A case's members are the people who can see it. Only analyst members can receive its evidence.

- The analyst who created a case, or any admin, manages its members (`POST /api/v1/cases/{id}/members`, `DELETE /api/v1/cases/{id}/members/{user_id}`; candidates at `GET /api/v1/cases/{id}/members/candidates`).
- Only active analysts and viewers can be added.
- Nobody can be removed while they hold evidence in the case: the creator, the current custodian of any item, or the receiver of a pending transfer. Finish or redirect the handover first.
- Every change, refusal and denial is written as `CASE_MEMBER_CHANGED` with the case, the user and `added` or `removed`.

## Settings

**Settings** page (or `GET` / `PUT /api/v1/admin/config`).

| Setting | Range | Effect |
|---|---|---|
| Maximum upload size | above 0, up to 25 MB | Applies to the next upload. The request itself is capped at 26 MB. |
| Allowed file types | any of txt, log, csv, json, pdf, png, jpg, zip | Files are checked by content (magic bytes or valid UTF-8), not just by extension. Nobody can allow `.exe`. |

Each change writes `CONFIG_CHANGED` with the old and the new value. Saving without a real change writes nothing.

## Audit log

**Audit log** page (or `GET /api/v1/admin/audit`, export at `GET /api/v1/admin/audit/export`).

- Filter by event type, outcome, actor, target, request ID and time range. Exporting writes an `AUDIT_EXPORTED` event.
- The log holds every security-relevant action, including failures and denials. It never holds passwords, session IDs, CSRF tokens, keys or file contents; failed logins record only the username typed.
- The audit log is not the ledger. The ledger (blocks) records custody; the audit log records what people did.

## Verification and the chain head

Run **Verify chain** regularly, from the dashboard or `POST /api/v1/verify/chain`. Each run stores the chain head (`head_index`, `head_hash`). A later run fails with `CHAIN_HEAD_CONSISTENT` if the chain has become shorter or that block has changed.

Someone with full access to the server's disk could delete the blocks, the stored results and the audit rows together. **Keep an exported case report, which carries the head, somewhere off the server.** That copy is the real anchor.

## Backups and keys

- Back up the SQLite file, `storage/evidence/` and `.env` **together**. Without the matching `CHAINTRACE_MASTER_KEY`, the stored private keys can't be decrypted and nobody can sign again.
- Never commit `.env` or put the master key in a ticket, chat or log.
- Losing the master key: existing blocks still verify (only public keys are needed), but no new transfers can be signed.

## Running it for real

| Setting | Development | Real deployment |
|---|---|---|
| `CHAINTRACE_ENV` | `development` | `production` (the reset and tamper scripts then refuse to run) |
| `SESSION_COOKIE_SECURE` | `false` | `true`, behind HTTPS |
| `SEED_ADMIN_PASSWORD` | anything 10+ characters | a strong, unique password; see below |

There is no "change my password" route yet. To rotate the first admin's password, create a second admin, deactivate the first, and keep `.env` free of live passwords.

## Starting over (development only)

```bash
python scripts/reset_db.py --yes      # stop the server first
python scripts/seed_demo_data.py      # optional demo data
```
