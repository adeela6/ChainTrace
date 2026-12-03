# Completion Audit

Checked against the code on `d/evaluation-and-packaging` (Nov 30, 2026), not against the docs. Baseline: `pytest`, 279 passed.

Status: **done** = works and has tests · **partial** = works but something is missing · **missing** = not there.

## Rubric deliverables

| Owner | Item | Status | Evidence | Plan |
|---|---|---|---|---|
| All | Each FR working and backed by tests | done | FR-1 `test_cases_evidence.py`; FR-2 `unit/test_hashing.py`, T2; FR-3 `test_transfers.py`, T3, T4; FR-4 `unit/test_blocks.py`, T1, T5; FR-5 `test_verify.py`, `unit/test_verify.py`, T1-T5b; FR-6 `test_audit_admin.py`, T6 | Traceability table in the final report |
| All | Code quality and layer separation | partial | `app/engine` imports nothing from the web or DB layers. On `a/layer-cleanup` the error definitions moved to `app/core/errors.py`, so services no longer import `app.api.errors`. Three imports of real logic remain (known limitation): `services/transfers.py` → `app.api.security.verify_password`, `services/users.py` → `app.api.security.hash_password` (Argon2), `services/history.py` → `app.api.views.evidence_view` (viewer redaction) | Known limitation; left as is |
| D | Security design: assets, threats, entry points, controls | done (`a/case-members`) | `docs/threat-model.md`: assets, attackers, trust boundaries, 20 threats with mitigation and test, entry points (detailed in `docs/architecture.md`) | none |
| D | Evaluation: expected vs actual, metrics | done | `docs/test-results.md` (T1-T6, T5b, T-final rows; metrics section); `scripts/measure_metrics.py` | Regenerate at the end |
| C (all write) | Final report | missing | none | `docs/final-report` branch |
| D | Setup and user instructions | done | `README.md`, `docs/setup-guide.md`, `docs/admin-guide.md` (`a/case-members`), `docs/user-guide.md` (`c/admin-pages`) | none |
| D | Live demo: workflow and a security case | done (`c/admin-pages`) | `docs/demo-script.md` uses the Settings, Members and Audit log pages; `scripts/demo_tamper.py` | Rehearsal is for the team |
| D | Clean repo: README, pinned deps, no secrets | done | `git ls-files` has no `.env`, `*.db`, `storage/` files or keys; `.gitignore` covers them; `requirements.txt` fully pinned | `make_dev.py` and `make_dev_user.py` in the repo root are left over; listed for you, not deleted |

## A: API, schema, auth

| Owner | Item | Status | Evidence | Plan |
|---|---|---|---|---|
| A | FR-1 registration (validation, storage, REGISTER block) | done | `POST /cases/{id}/evidence`; `test_upload_*`, `test_filename_*`, `test_duplicates`, T-final | none |
| A | FR-6 audit list and export | done | `GET /admin/audit`, `GET /admin/audit/export`; `test_audit_admin.py`, T6, `test_misuse::test_every_audit_event_type...` | none |
| A | `POST` / `PATCH /admin/users` | done | `app/api/admin.py`; `test_admin.py` (create, boundaries, last-admin rule, no secrets) | none |
| A | `GET` / `PUT /admin/config`, CONFIG_CHANGED with old and new | done | `test_config_*`, `test_lowering_the_size_limit...`, AUD-04 in `test_misuse` | none |
| A | `POST /verify/case/{id}` | done | `app/api/verify.py`; `test_altered_file_fails_its_case_only`, `test_verification_permissions` | none |
| A | Viewer redaction on the server | done | `app/api/views.py`, `services/history.py`; `test_viewer_gets_redacted_data`, `test_evidence_detail_and_viewer_redaction`, T6 | none |
| A | REAUTH_FAILED, NOT_RECEIVER, TRANSFER_NOT_PENDING, INVALID_RECIPIENT | done | `test_wrong_password_is_403...`, `test_accept_rules`, `test_invalid_recipients_all_look_the_same` | none |
| A | Add / remove case members | done (`a/case-members`) | `app/api/members.py`, `app/services/members.py`; `tests/api/test_members.py` (13 tests); seed script now uses the route | A to confirm the rules below |
| A | Architecture and data-flow diagrams with trust boundaries | done (`a/case-members`) | `docs/architecture.md`: component diagram with TB1-TB3, sequence diagram for register/transfer/accept, verification flow, entry points | none |
| A | Administrator guide | done (`a/case-members`) | `docs/admin-guide.md` | Page names refer to the pages added on `c/admin-pages` |

## B: engine

| Owner | Item | Status | Evidence | Plan |
|---|---|---|---|---|
| B | FR-2 to FR-5 engine | done | `app/engine/*`; 121 unit tests in `tests/unit/` | none |
| B | CHAIN_HEAD_CONSISTENT; head in results, audit and exports | done | `services/verification.py`, `reports`; `test_clean_chain_passes_and_is_recorded`, `test_report_records_the_chain_head_at_export`, T5b | none |
| B | Engine unit tests | done | hashing, keys, signing, blocks, custody, verify (incl. engine-level T1-T6). On `b/limitations-ethics`: `tests/unit/test_engine_edges.py` (18 tests) for paths coverage found untested; engine coverage from unit tests 94% → 98%. No engine bug found, no engine code changed | none |
| B | Limitations and ethics statement | done (`b/limitations-ethics`) | `docs/limitations-and-ethics.md`: server-held keys vs WebCrypto, exported head as the real anchor, detection not prevention, other limits; synthetic data, not a certified tool, privacy, erasure, dual-use tools | B to review |

## C: UI and reports

| Owner | Item | Status | Evidence | Plan |
|---|---|---|---|---|
| C | Dashboard, verification history with filters | done | `dashboard.html`, `verifications.html` (scope and result filters) | none |
| C | Confirmation dialogs | done (`c/admin-pages`) | Dialogs before transfer and accept (with password re-entry), user changes, config changes (old → new listed) and member removal | none |
| C | Case report export JSON + PDF (ReportLab) | done | `GET /cases/{id}/export`; `test_reports.py`. Viewers can't export; reports carry no secrets | none |
| C | Audit-log page | done (`c/admin-pages`) | `audit.html` / `audit.js`: event, outcome and time filters, paging, JSON export | none |
| C | Config page | done (`c/admin-pages`) | `settings.html` / `settings.js`: size limit and allowed types, confirmation dialog | none |
| C | User management screen | done | `users.html` / `users.js` (create, edit role, deactivate); labels checked by `test_frontend.py` | none |
| C | Case-member screen | done (`c/admin-pages`) | Members section on `case.html`: list, add (candidates), remove with confirmation; creator and admins only | none |
| C | Accessibility (automatable part) | done (`c/admin-pages`) | `tests/api/test_frontend.py`: every control on every page has a label, every dialog a title, every button a type; no `innerHTML` or inline handlers; every API call matches a real route. Global `:focus-visible` outline | Screenshots for the manual checks (keyboard walk-through, contrast) are still for a person |
| C | User guide (analyst + viewer) | done (`c/admin-pages`) | `docs/user-guide.md` | none |
| C | Final report assembly | missing | none | `docs/final-report` |

## D: tests and threat model

| Owner | Item | Status | Evidence | Plan |
|---|---|---|---|---|
| D | Threat model, 8+ threats → mitigation → test | done | 19 threats in `docs/threat-model.md` | Add entry points (above) |
| D | Every test ID in the threat model is real | done (`a/case-members`) | Every ID maps to a real test (table below). Added on `a/case-members`: API-XFER-04, one permission-matrix test, exact 25 MB / 25 MB + 1 upload, 1000 / 1001-character transfer reason (`tests/api/test_matrix_and_limits.py`) | none |

### Threat-model test IDs → real tests

| ID | Test |
|---|---|
| T1-T6, T5b, T-final | `tests/evaluation/` |
| API-AUTH-01 | `test_auth.py::test_login_success` |
| API-AUTH-02 | `test_auth.py::test_failed_logins_look_identical_and_log_only_the_username` |
| API-AUTH-03 | `test_auth.py::test_login_rate_limit_is_per_ip_and_username` |
| API-AUTH-04 | `test_auth.py::test_idle_session_expires` |
| API-AUTH-05 | `test_auth.py::test_logout_needs_the_csrf_header` |
| API-AUTH-07 | `test_admin.py::test_create_user_and_login` |
| API-CSRF-01 | `test_auth.py::test_logout_needs_the_csrf_header`, `test_transfers.py::test_only_analysts_can_transfer_or_accept`, T-final |
| API-CSRF-02 | `test_misuse.py::test_csrf_token_from_another_session_is_rejected` |
| API-ERR-01 / 02 | `test_step1.py::test_unknown_route_uses_error_envelope`; `assert_error()` in every evaluation test |
| API-INJ-01 | `test_misuse.py::test_sql_like_input_is_stored_as_plain_text` |
| API-INJ-02 | `test_reports.py::test_pdf_report` (API side); browser side is a manual check |
| API-LEDGER-01 | `test_misuse.py::test_append_only_tables_reject_update_and_delete`, `test_step1.py::test_blocks_are_append_only` |
| API-LEDGER-02 | `test_misuse.py::test_simultaneous_transfers_never_share_a_block_index` |
| API-REG-04 / 05 | `test_cases_evidence.py::test_filename_cannot_touch_paths` / `test_upload_rate_limit` |
| API-XFER-03 | `test_transfers.py::test_wrong_password_is_403_and_logs_no_secret` |
| API-XFER-04 | `test_matrix_and_limits.py::test_transfer_rate_limit_is_10_per_minute_per_user` |
| Permission matrix | `test_matrix_and_limits.py::test_permission_matrix` (13 routes × 5 columns), `test_members.py` |
| Validation boundaries | `test_matrix_and_limits.py::test_upload_size_limit_boundary`, `::test_transfer_reason_length_boundary`, plus `test_admin.py`, `test_cases_evidence.py` |
| TM-20 | `test_members.py` |
| API-XFER-05 | `test_transfers.py::test_invalid_recipients_all_look_the_same` |
| AUD-01 / AUD-05 | `test_misuse.py::test_every_audit_event_type...` / T6 |
| TM-13 key test | `unit/test_keys.py::test_encrypted_key_does_not_contain_plain_key`, `test_decrypt_with_wrong_master_key_fails` |

## Decisions (D, Nov 30, 2026; A to confirm)

1. **Case members:** agreed as proposed below.
2. **Audit event:** a new 19th type, `CASE_MEMBER_CHANGED` (details: `case_id`, `user_id`, `action` = `added` / `removed`), kept in one constant. `ROLE_CHANGED` is not used, because the audit log would then say something that didn't happen. D tells the team; `test_misuse` and the docs move to 19 types.
3. **Layer separation:** list the imports from `app/services/` into `app/api/`; move the ones that are only errors, schemas or constants to a neutral module on `a/layer-cleanup` (no behaviour change); record real logic as a known limitation.
4. **Missing D tests** (API-XFER-04, permission matrix, size and length limits) go on `a/case-members`, tests only.

## Proposal for A to confirm: case members

- **Routes:** `POST /api/v1/cases/{id}/members` with body `{"user_id"}` (201), and `DELETE /api/v1/cases/{id}/members/{user_id}` (200).
- **Who:** an admin, or the analyst who created the case. Others: viewer → 403 (role check, before any lookup); analyst who isn't a member → 404; member who isn't the creator → 403 (they already know the case exists, so this reveals nothing).
- **Who can be added:** an active analyst or viewer. Admins never (they aren't custodians). Anyone else → 422 `INVALID_RECIPIENT`? **No:** that code is for transfers. Use `400 VALIDATION_ERROR` with one generic message, so the reply doesn't reveal which rule failed.
- **Who can't be removed:** the case creator, the current custodian of any evidence in the case, or the receiver of a pending transfer. Removing them would strand evidence. → `400 VALIDATION_ERROR`.
- **Rate limit:** none agreed; none added.
- **Audit:** none of the 18 event types is about case membership. Closest is `ROLE_CHANGED` (it already covers deactivation, i.e. a change to someone's access), with details `{"case_id", "membership": "added" | "removed"}`, target the user. **Flag for the team:** if you'd rather have a 19th type `CASE_MEMBER_CHANGED`, that changes the agreed list, and `test_misuse` (which checks exactly 18) would need updating. I won't do that without a team decision.
- No schema change: `case_members` already exists.
