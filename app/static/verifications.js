// Verification history: every integrity check that has been run, with filters,
// and up to two results shown side by side so a PASS and a FAIL can be compared.

import { apiRequest, clearError, showError } from "./api.js";
import { formatTime, startPage, tableCell } from "./page.js";
import { checkName, renderVerification, statusBadge } from "./verification.js";

const MAX_SELECTED = 2;
const SCOPE_NAMES = {
  chain: "Full chain",
  case: "Case",
  evidence: "Evidence item",
};

const pageError = document.getElementById("page-error");
const scopeFilter = document.getElementById("scope-filter");
const statusFilter = document.getElementById("status-filter");
const historyStatus = document.getElementById("history-status");
const verifyButton = document.getElementById("verify-button");

let results = [];
let selected = []; // verification_ids, oldest selection first

async function init() {
  let user;
  try {
    user = await startPage("verifications");
  } catch (error) {
    historyStatus.textContent = "";
    showError(pageError, error);
    return;
  }
  // Viewers can't run or list verifications; the server answers 403 anyway.
  verifyButton.hidden = !["admin", "analyst"].includes(user.role);
  await loadHistory();
}

async function loadHistory() {
  try {
    const data = await apiRequest("GET", "/verifications");
    // The exact response shape is A's call; accept a list or { verifications: [...] }.
    results = (Array.isArray(data) ? data : (data?.verifications ?? [])).sort(
      (a, b) => String(b.run_at).localeCompare(String(a.run_at)),
    );
    // Start by showing the newest result, so the page is never empty.
    selected = selected.filter((id) =>
      results.some((r) => r.verification_id === id),
    );
    if (selected.length === 0 && results.length > 0) {
      selected = [results[0].verification_id];
    }
    showHistory();
  } catch (error) {
    // Nothing to show (for example, a viewer opened this page directly).
    document.getElementById("history-card").hidden = true;
    document.getElementById("compare-section").hidden = true;
    showError(pageError, error);
  }
}

function showHistory() {
  const shown = results.filter(
    (result) =>
      (!scopeFilter.value || result.scope === scopeFilter.value) &&
      (!statusFilter.value || result.status === statusFilter.value),
  );

  document
    .getElementById("history-body")
    .replaceChildren(...shown.map(historyRow));
  document.getElementById("history-table").hidden = shown.length === 0;
  const empty = document.getElementById("history-empty");
  empty.hidden = shown.length > 0;
  empty.textContent =
    results.length === 0
      ? "No verifications have been run yet."
      : "No results match these filters.";
  historyStatus.textContent =
    results.length === 0 ? "" : `${shown.length} of ${results.length} results`;

  showSelected();
}

function historyRow(result) {
  const isSelected = selected.includes(result.verification_id);

  const checkbox = document.createElement("input");
  checkbox.type = "checkbox";
  checkbox.checked = isSelected;
  checkbox.setAttribute(
    "aria-label",
    `Select the ${result.status} result from ${formatTime(result.run_at)}`,
  );
  checkbox.addEventListener("change", () => toggle(result.verification_id));

  const row = document.createElement("tr");
  if (isSelected) {
    row.className = "selected";
  }
  row.append(
    tableCell(checkbox),
    tableCell(statusBadge(result.status)),
    tableCell(scopeCell(result)),
    tableCell(formatTime(result.run_at)),
    tableCell(String(result.blocks_checked)),
    tableCell(`${result.duration_ms} ms`),
    tableCell(firstFailureText(result)),
  );
  return row;
}

// Links case and evidence results to the item that was checked.
function scopeCell(result) {
  const name = SCOPE_NAMES[result.scope] ?? result.scope;
  if (!result.target_id || result.scope === "chain") {
    return name;
  }
  const link = document.createElement("a");
  const page = result.scope === "case" ? "case.html" : "evidence.html";
  link.href = `${page}?id=${encodeURIComponent(result.target_id)}`;
  link.textContent = name;
  return link;
}

function firstFailureText(result) {
  const first = result.first_failure;
  if (!first) {
    return "—";
  }
  return first.block_index == null
    ? checkName(first.check)
    : `Block ${first.block_index} · ${checkName(first.check)}`;
}

// Keeps at most two results selected; picking a third drops the oldest pick.
function toggle(id) {
  if (selected.includes(id)) {
    selected = selected.filter((item) => item !== id);
  } else {
    selected = [...selected, id].slice(-MAX_SELECTED);
  }
  showHistory();
}

function showSelected() {
  const chosen = selected
    .map((id) => results.find((result) => result.verification_id === id))
    .filter(Boolean)
    // Older result on the left, newer on the right, like a before and after.
    .sort((a, b) => String(a.run_at).localeCompare(String(b.run_at)));

  document.getElementById("compare-heading").textContent =
    chosen.length === 2 ? "Comparing two results" : "Result details";

  const grid = document.getElementById("compare-grid");
  if (chosen.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state card";
    empty.textContent = "Select a result in the table to see its details.";
    grid.replaceChildren(empty);
    return;
  }
  grid.replaceChildren(
    ...chosen.map((result, position) => {
      const card = document.createElement("article");
      card.className = "card";
      const head = document.createElement("div");
      head.className = "card-head";
      const title = document.createElement("h3");
      title.textContent =
        chosen.length === 2
          ? position === 0
            ? "Earlier"
            : "Later"
          : "Selected result";
      head.append(title);
      const body = document.createElement("div");
      body.className = "card-body";
      body.append(renderVerification(result));
      card.append(head, body);
      return card;
    }),
  );
}

verifyButton.addEventListener("click", async () => {
  clearError(pageError);
  verifyButton.disabled = true;
  verifyButton.textContent = "Verifying…";
  try {
    const result = await apiRequest("POST", "/verify/chain");
    // Show the new result next to the one that was selected before.
    selected = [...selected, result.verification_id].slice(-MAX_SELECTED);
    await loadHistory();
  } catch (error) {
    showError(pageError, error);
  } finally {
    verifyButton.disabled = false;
    verifyButton.textContent = "Verify chain now";
  }
});

scopeFilter.addEventListener("change", showHistory);
statusFilter.addEventListener("change", showHistory);

init();
