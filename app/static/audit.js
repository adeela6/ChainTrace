// Audit log page (admins only): filter, page through and export the audit log.
// Calls GET /admin/audit and GET /admin/audit/export; the server checks the role.

import { apiRequest, clearError, showError } from "./api.js";
import { badge, formatTime, showMessage, startPage, tableCell } from "./page.js";

// The agreed event types (team doc, plus CASE_MEMBER_CHANGED added Nov 30 2026).
const EVENT_TYPES = [
  "ACCESS_DENIED", "AUDIT_EXPORTED", "CASE_CREATED", "CASE_MEMBER_CHANGED",
  "CONFIG_CHANGED", "EVIDENCE_REGISTERED", "LOGIN", "LOGIN_FAILED", "LOGOUT",
  "RATE_LIMITED", "REPORT_EXPORTED", "ROLE_CHANGED", "SESSION_EXPIRED",
  "TRANSFER_ACCEPTED", "TRANSFER_CREATED", "TRANSFER_REJECTED",
  "UPLOAD_REJECTED", "USER_CREATED", "VERIFICATION_RUN",
];
const PAGE_SIZE = 50;
const OUTCOME_KIND = { SUCCESS: "pass", FAILURE: "fail", DENIED: "warn" };

const pageError = document.getElementById("page-error");
const pageSuccess = document.getElementById("page-success");
const section = document.getElementById("audit-section");
const form = document.getElementById("filter-form");
const eventFilter = document.getElementById("event-filter");
const status = document.getElementById("audit-status");
const empty = document.getElementById("audit-empty");
const table = document.getElementById("audit-table");
const tableBody = document.getElementById("audit-body");
const prevButton = document.getElementById("prev-page");
const nextButton = document.getElementById("next-page");
const pageLabel = document.getElementById("page-label");
const exportButton = document.getElementById("export-button");

let offset = 0;
let usernames = new Map(); // user id -> username, so the table shows names

async function init() {
  let me;
  try {
    me = await startPage("audit");
  } catch (error) {
    showError(pageError, error);
    return;
  }
  if (me.role !== "admin") {
    showMessage(pageError, "Only admins can view the audit log.");
    return;
  }

  for (const type of EVENT_TYPES) {
    const option = document.createElement("option");
    option.value = type;
    option.textContent = type;
    eventFilter.append(option);
  }
  section.hidden = false;
  exportButton.hidden = false;

  try {
    const data = await apiRequest("GET", "/admin/users");
    usernames = new Map(data.users.map((u) => [u.id, u.username]));
  } catch {
    // Names are a convenience; the log still works with IDs.
  }
  await loadPage();
}

// Builds the query string from the filter form. Times are sent in UTC ("Z").
function filterQuery() {
  const params = new URLSearchParams();
  const data = new FormData(form);
  for (const name of ["event_type", "outcome"]) {
    if (data.get(name)) {
      params.set(name, data.get(name));
    }
  }
  for (const name of ["since", "until"]) {
    const value = data.get(name);
    if (value) {
      // The picker has minute precision; "To" includes that whole minute.
      const extra = name === "until" ? 59_999 : 0;
      params.set(name, new Date(new Date(value).getTime() + extra).toISOString());
    }
  }
  return params;
}

async function loadPage() {
  clearError(pageError);
  status.textContent = "Loading…";
  const params = filterQuery();
  params.set("limit", PAGE_SIZE);
  params.set("offset", offset);

  try {
    const data = await apiRequest("GET", `/admin/audit?${params}`);
    showEvents(data);
  } catch (error) {
    status.textContent = "";
    showError(pageError, error);
  }
}

function showEvents(data) {
  tableBody.replaceChildren(...data.events.map(eventRow));
  table.hidden = data.events.length === 0;
  empty.hidden = data.events.length > 0;
  empty.textContent = "No audit events match these filters.";

  const first = data.total === 0 ? 0 : data.offset + 1;
  const last = data.offset + data.events.length;
  status.textContent = `${data.total} events`;
  pageLabel.textContent = `${first}–${last} of ${data.total}`;
  prevButton.disabled = data.offset === 0;
  nextButton.disabled = last >= data.total;
}

function actorText(event) {
  if (!event.actor_id) {
    return "not logged in";
  }
  const name = usernames.get(event.actor_id) ?? `${event.actor_id.slice(0, 8)}…`;
  return event.actor_role ? `${name} (${event.actor_role})` : name;
}

function targetText(event) {
  if (!event.target_type) {
    return "";
  }
  const id = event.target_id ?? "";
  const name = usernames.get(id);
  return `${event.target_type} ${name ?? (id ? `${id.slice(0, 8)}…` : "")}`.trim();
}

function eventRow(event) {
  const details = document.createElement("code");
  details.className = "mono details-json";
  details.textContent = JSON.stringify(event.details); // textContent: never runs as HTML
  details.title = `request ${event.request_id ?? "n/a"} · ip ${event.ip ?? "n/a"}`;

  const row = document.createElement("tr");
  row.append(
    tableCell(formatTime(event.timestamp)),
    tableCell(event.event_type),
    tableCell(badge(event.outcome, OUTCOME_KIND[event.outcome] ?? "neutral")),
    tableCell(actorText(event)),
    tableCell(targetText(event)),
    tableCell(details),
  );
  return row;
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  offset = 0;
  loadPage();
});

document.getElementById("clear-filters").addEventListener("click", () => {
  form.reset();
  offset = 0;
  loadPage();
});

prevButton.addEventListener("click", () => {
  offset = Math.max(0, offset - PAGE_SIZE);
  loadPage();
});

nextButton.addEventListener("click", () => {
  offset += PAGE_SIZE;
  loadPage();
});

// Downloads the export with the same filters. The export itself is an audit
// event (AUDIT_EXPORTED) and carries the current chain head.
exportButton.addEventListener("click", async () => {
  clearError(pageError);
  exportButton.disabled = true;
  try {
    const data = await apiRequest("GET", `/admin/audit/export?${filterQuery()}`);
    const file = new Blob([JSON.stringify(data, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = url;
    link.download = `audit-export-${new Date().toISOString().replace(/[:.]/g, "")}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showMessage(
      pageSuccess,
      `Exported ${data.event_count} events. Keep a copy off the server: it records the chain head.`,
    );
    await loadPage(); // the export itself now appears in the log
  } catch (error) {
    showError(pageError, error);
  } finally {
    exportButton.disabled = false;
  }
});

init();
