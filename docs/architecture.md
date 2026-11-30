# ChainTrace Architecture

Owner: A. Reviewers: B (engine, ledger), C (frontend).

ChainTrace keeps evidence files in ordinary storage and records each file's SHA-256 and every custody event in a signed, hash-linked, append-only ledger that anyone with access can re-verify.

## Components and trust boundaries

```mermaid
flowchart LR
    subgraph TB1["Untrusted: the user's browser"]
        UI["Static pages<br/>HTML + CSS + vanilla JS<br/>app/static"]
    end

    subgraph SERVER["ChainTrace server (one FastAPI process)"]
        direction TB
        subgraph API["API layer - app/api"]
            DEPS["deps.py<br/>session cookie, CSRF, role check"]
            RL["ratelimit.py"]
            ROUTES["routes: auth, cases, members, evidence,<br/>transfers, verify, reports, admin, audit"]
            ERR["errors.py<br/>one JSON error envelope"]
        end
        SVC["Services - app/services<br/>registration, transfers, members,<br/>verification, history, users, seed"]
        ENG["Engine - app/engine<br/>hashing, keys, signing, blocks,<br/>custody, verify<br/>(no database, no web)"]
        REPO["Repository - app/repository<br/>models, ledger, audit.log(), config,<br/>append-only triggers"]
        REP["Reports - app/reports<br/>JSON + PDF (ReportLab)"]
        CORE["app/core<br/>agreed error codes"]
    end

    subgraph TB2["Trusted storage on the server's disk"]
        DB[("SQLite file<br/>users, sessions, cases, case_members,<br/>evidence, blocks*, audit_events*,<br/>verification_results*, config")]
        FILES[("storage/evidence/&lt;id&gt;.bin")]
    end

    subgraph TB3["Secret configuration"]
        ENV[".env<br/>CHAINTRACE_MASTER_KEY,<br/>SEED_ADMIN_PASSWORD"]
    end

    UI -- "HTTPS in deployment; cookie + X-CSRF-Token" --> DEPS
    DEPS --> RL --> ROUTES
    ROUTES --> SVC
    ROUTES --> REP
    SVC --> ENG
    SVC --> REPO
    SVC --> CORE
    REPO --> DB
    SVC --> FILES
    ENG -. "re-hash files" .-> FILES
    ENV -. "read at start-up" .-> SERVER
```

`*` append-only: SQLite triggers reject `UPDATE` and `DELETE` (`app/repository/triggers.py`).

| Boundary | What crosses it | Controls |
|---|---|---|
| **TB1** browser → API | Every request | Nothing from the browser is trusted. Session cookie (`HttpOnly`, `SameSite=Strict`), `X-CSRF-Token` on every state-changing request, role check before any lookup, membership check (404), Pydantic `extra="forbid"`, rate limits, one error envelope with no internals. The frontend only hides buttons. |
| **TB2** server → database and storage | Reads and writes of rows and files | The app trusts its own writes; the verifier assumes anything on disk may have been changed since, and re-checks hashes, links, signatures, custody and file contents. Triggers stop casual edits; verification catches deliberate ones. |
| **TB3** server → master key | `CHAINTRACE_MASTER_KEY` from `.env` | Kept out of the database, so a stolen database alone doesn't reveal private signing keys. Never logged or exported. |

### Layers

| Layer | Folder | May import | Notes |
|---|---|---|---|
| API | `app/api` | services, repository, reports, core | Routes stay thin: auth, validation, then a service call. |
| Services | `app/services` | engine, repository, core | Business rules (custody, membership, registration). Known limitation: three imports into `app/api` remain (password hashing, viewer redaction), see [completion-audit.md](completion-audit.md). |
| Engine | `app/engine` | nothing from the app | Pure functions; the same custody rules run on append and during verification. |
| Repository | `app/repository` | engine (block conversion) | The only code that talks SQL. `audit.log()` is the only way to write an audit row. |
| Core | `app/core` | nothing | Agreed error codes shared by every layer. |

## Data flow: register, transfer, accept

```mermaid
sequenceDiagram
    autonumber
    actor A as Analyst (sender)
    actor B as Analyst (receiver)
    participant API as API (deps + routes)
    participant S as Services
    participant E as Engine
    participant R as Repository / SQLite
    participant F as storage/evidence

    Note over A,API: TB1: every request carries the session cookie and X-CSRF-Token
    A->>API: POST /cases/{id}/evidence (file)
    API->>API: session, CSRF, role=analyst, rate limit, case membership
    API->>S: register_evidence()
    S->>F: write temp file, check size and magic bytes
    S->>E: hash_file() -> SHA-256
    S->>E: build_block(REGISTER), signed with A's key
    S->>R: append_block() + audit EVIDENCE_REGISTERED (one transaction)
    S->>F: rename to <id>.bin

    A->>API: POST /evidence/{id}/transfers (to B, reason, password)
    API->>S: reauthenticate (Argon2) then create_transfer()
    S->>R: write lock, replay this evidence's blocks
    S->>E: check_transfer(): custodian? nothing pending? B valid?
    S->>E: build_block(TRANSFER), signed with A's key
    S->>R: append + audit TRANSFER_CREATED (custody unchanged: pending)

    B->>API: POST /transfers/{id}/accept (password)
    API->>S: reauthenticate then accept_transfer()
    S->>F: re-hash the stored file
    S->>E: check_accept(): receiver? still pending? hash unchanged?
    S->>E: build_block(ACCEPT), signed with B's key
    S->>R: append + move custody to B + audit TRANSFER_ACCEPTED
```

## Data flow: verification

```mermaid
flowchart LR
    REQ["POST /verify/chain | case/{id} | evidence/{id}"] --> LOAD["Load every block,<br/>every user's public key,<br/>evidence files in scope"]
    LOAD --> V["engine.verify_chain()<br/>per block: PREV_HASH_LINK, INDEX_SEQUENTIAL,<br/>BLOCK_HASH_VALID, SIGNATURE_VALID, CUSTODY_CONTINUITY<br/>then FILE_HASH_MATCH per file<br/>then CHAIN_HEAD_CONSISTENT"]
    ANCHOR["Longest head ever recorded<br/>(verification_results)"] --> V
    V --> STORE["Store result (append-only)<br/>+ audit VERIFICATION_RUN with head_index, head_hash"]
    STORE --> OUT["Result: PASS/FAIL, first_failure,<br/>every failed check with block index"]
    OUT --> EXPORT["Case report exports carry the head:<br/>keep a copy off the server"]
```

## Entry points

| Entry point | Who can reach it | Main controls |
|---|---|---|
| `POST /api/v1/auth/login` | Anyone on the network | Argon2id, same answer for every failure, 5 tries/min per IP + username, `LOGIN_FAILED` audit |
| Other `/api/v1/*` routes | Logged-in users | Session, CSRF, role, membership, validation, rate limits, audit |
| Static site `/` | Anyone | Only files under `app/static`; anything but GET/HEAD is a 404 envelope |
| `/docs` (OpenAPI) | Anyone | Describes routes only; every call still needs a session |
| SQLite file, `storage/` | Anyone with server disk access | Triggers (casual edits), verification (deliberate edits), master key not stored there |
| `.env` | Server operator | Not in git; holds the master key and first admin password |
| Scripts in `scripts/` | Server operator | Local only; `reset_db.py` and `demo_tamper.py` refuse `CHAINTRACE_ENV=production` |
