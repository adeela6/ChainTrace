// Shared helper for calling the ChainTrace API.
// Every page imports from this file instead of calling fetch() directly, so the
// CSRF header, the error format and session handling live in one place.

const API_BASE = "/api/v1";

// Kept in memory only, never in localStorage, so it can't be read back from
// browser storage. After a page reload, getCurrentUser() fetches it again.
let csrfToken = null;

// Requests that change something must carry the CSRF token.
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// An error from the API, in the team's agreed format:
// { "error": { "code": "...", "message": "...", "request_id": "..." } }
export class ApiError extends Error {
  constructor(status, code, message, requestId) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

// Calls the API and returns the JSON response, or throws an ApiError.
// Pass `json` for a JSON body, or `formData` for a file upload.
export async function apiRequest(method, path, { json, formData } = {}) {
  const headers = {};
  let body;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (formData !== undefined) {
    body = formData; // the browser sets the multipart Content-Type itself
  }
  if (STATE_CHANGING_METHODS.has(method) && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let response;
  try {
    response = await fetch(API_BASE + path, {
      method,
      headers,
      body,
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(
      0,
      "NETWORK_ERROR",
      "Could not reach the server. Check your connection and try again.",
      null,
    );
  }

  const data = await readJson(response);
  if (response.ok) {
    return data;
  }

  const error = toApiError(response.status, data);
  // An expired or missing session sends the user back to the login page.
  if (error.code === "UNAUTHENTICATED" && !isLoginPage()) {
    redirectToLogin();
  }
  throw error;
}

// Logs in and remembers the CSRF token for later requests.
export async function login(username, password) {
  const data = await apiRequest("POST", "/auth/login", {
    json: { username, password },
  });
  csrfToken = data.csrf_token;
  return data;
}

// Ends the session on the server, then returns to the login page.
export async function logout() {
  try {
    await apiRequest("POST", "/auth/logout");
  } finally {
    csrfToken = null;
    redirectToLogin();
  }
}

// Returns the logged-in user and restores the CSRF token after a reload.
// Every page except login calls this first.
export async function getCurrentUser() {
  const data = await apiRequest("GET", "/auth/me");
  csrfToken = data.csrf_token;
  return data.user;
}

// Shows an error message in `element`, with an optional hint on what to do
// next. Uses textContent, so the message is always shown as plain text and can
// never run as HTML.
export function showError(element, error, hint = "") {
  const message =
    error instanceof ApiError
      ? error.message
      : "Something went wrong. Please try again.";
  const text = hint ? `${message} ${hint}` : message;
  element.textContent = error?.requestId
    ? `${text} (reference: ${error.requestId})`
    : text;
  element.hidden = false;
}

export function clearError(element) {
  element.textContent = "";
  element.hidden = true;
}

async function readJson(response) {
  const type = response.headers.get("Content-Type") || "";
  if (!type.includes("application/json")) {
    return null;
  }
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function toApiError(status, data) {
  const error = data?.error;
  if (error && typeof error.code === "string") {
    return new ApiError(status, error.code, error.message, error.request_id);
  }
  return new ApiError(
    status,
    "UNKNOWN_ERROR",
    "Something went wrong. Please try again.",
    null,
  );
}

function isLoginPage() {
  return window.location.pathname.endsWith("login.html");
}

function redirectToLogin() {
  window.location.assign("login.html");
}
