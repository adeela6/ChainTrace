"""The agreed error codes and the exception that carries them.

Lives here, outside app/api, so services can raise agreed errors without
importing the web layer. app/api/errors.py re-exports these names and turns
an AppError into the agreed JSON envelope.
"""

ERROR_CODES: dict[str, tuple[int, str]] = {
    "VALIDATION_ERROR": (400, "Missing or invalid fields."),
    "INVALID_FILE_TYPE": (400, "This file type is not allowed."),
    "FILE_TOO_LARGE": (413, "The file is larger than the allowed size."),
    "UNAUTHENTICATED": (401, "You are not logged in or your session has expired."),
    "INVALID_CREDENTIALS": (401, "Invalid username or password."),
    "FORBIDDEN": (403, "You are not allowed to do this."),
    "CSRF_FAILED": (403, "CSRF token missing or invalid."),
    "REAUTH_FAILED": (403, "Re-authentication failed."),
    "NOT_FOUND": (404, "Not found."),
    "NOT_CUSTODIAN": (409, "Only the current custodian can transfer this evidence."),
    "NOT_RECEIVER": (409, "Only the receiver can accept this transfer."),
    "TRANSFER_NOT_PENDING": (409, "This transfer is not pending."),
    "DUPLICATE_TRANSFER": (409, "A transfer for this evidence already exists or is pending."),
    "DUPLICATE_EVIDENCE": (409, "This file is already registered in this case."),
    "INVALID_SIGNATURE": (422, "Signature check failed."),
    "HASH_MISMATCH": (422, "File hash differs from the ledger."),
    "INVALID_RECIPIENT": (422, "The selected recipient is not valid."),
    "RATE_LIMITED": (429, "Too many attempts. Please try again later."),
    "INTERNAL_ERROR": (500, "Something went wrong."),
}


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def err(code: str, message: str | None = None) -> AppError:
    """Usage: raise err("NOT_CUSTODIAN")"""
    status, default_message = ERROR_CODES[code]
    return AppError(status, code, message or default_message)
