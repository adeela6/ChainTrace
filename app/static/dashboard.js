// Dashboard: a summary of the user's cases and, for admins and analysts, the
// ledger's latest verification result with a button to verify it again.

import { apiRequest, clearError, showError } from "./api.js";
import { formatTime, startPage, tableCell } from "./page.js";
import { renderVerification, statusBadge } from "./verification.js";

const pageError = document.getElementById("page-error");
const verifyButton = document.getElementById("verify-button");
const verifyError = document.getElementById("verify-error");
const verifyResult = document.getElementById("verify-result");

const RECENT_COUNT = 5;

async function init() {
  let user;
  try {
    user = await startPage("dashboard");
  } catch (error) {
    showError(pageError, error);
    return;
  }

  document.getElementById("greeting").textContent =
    `Signed in as ${user.username}.`;

  const canVerify = user.role === "admin" || user.role === "analyst";
  if (canVerify) {
    document.getElementById("ledger-card").hidden = false;
    document.getElementById("stat-ledger-box").hidden = false;
    document.getElementById("stat-blocks-box").hidden = false;
  }
  if (user.role === "admin") {
    document.getElementById("recent-heading").textContent =
      "Recent cases (all)";
  }

  await Promise.all([loadCases(), canVerify ? loadLatestVerification() : null]);
}

async function loadCases() {
  try {
    const data = await apiRequest("GET", "/cases");
    // The exact response shape is A's call; accept a list or { cases: [...] }.
    const cases = Array.isArray(data) ? data : (data?.cases ?? []);
    document.getElementById("stat-cases").textContent = String(cases.length);
    document.getElementById("stat-cases-note").textContent =
      cases.length === 1 ? "case you can access" : "cases you can access";
    showRecentCases(cases);
  } catch (error) {
    showError(pageError, error);
  }
}

function showRecentCases(cases) {
  const newestFirst = [...cases].sort((a, b) =>
    String(b.created_at).localeCompare(String(a.created_at)),
  );
  const recent = newestFirst.slice(0, RECENT_COUNT);

  const empty = document.getElementById("recent-empty");
  const table = document.getElementById("recent-table");
  if (recent.length === 0) {
    empty.textContent = "No cases yet.";
    empty.hidden = false;
    table.hidden = true;
    return;
  }

  document.getElementById("recent-body").replaceChildren(
    ...recent.map((item) => {
      const link = document.createElement("a");
      link.href = `case.html?id=${encodeURIComponent(item.id)}`;
      link.className = "mono";
      link.textContent = item.case_number;
      const row = document.createElement("tr");
      row.append(
        tableCell(link),
        tableCell(item.title ?? "Redacted"),
        tableCell(formatTime(item.created_at)),
      );
      return row;
    }),
  );
  empty.hidden = true;
  table.hidden = false;
}

async function loadLatestVerification() {
  try {
    const data = await apiRequest("GET", "/verifications");
    // The exact response shape is A's call; accept a list or { verifications: [...] }.
    const results = Array.isArray(data) ? data : (data?.verifications ?? []);
    const chainResults = results
      .filter((result) => result.scope === "chain")
      .sort((a, b) => String(b.run_at).localeCompare(String(a.run_at)));
    showLedgerStatus(chainResults[0] ?? null);
  } catch (error) {
    showError(verifyError, error);
  }
}

function showLedgerStatus(result) {
  const status = document.getElementById("stat-ledger");
  const note = document.getElementById("stat-ledger-note");
  const blocks = document.getElementById("stat-blocks");

  if (!result) {
    status.replaceChildren(statusBadgeNeutral());
    note.textContent = "Run a verification to check the chain.";
    blocks.textContent = "—";
    return;
  }

  status.replaceChildren(statusBadge(result.status));
  note.textContent = `Last verified ${formatTime(result.run_at)}`;
  blocks.textContent = String(result.blocks_checked);
  verifyResult.replaceChildren(renderVerification(result));
}

function statusBadgeNeutral() {
  const element = document.createElement("span");
  element.className = "badge badge-neutral";
  element.textContent = "Not verified yet";
  return element;
}

verifyButton.addEventListener("click", async () => {
  clearError(verifyError);
  verifyButton.disabled = true;
  verifyButton.textContent = "Verifying…";
  try {
    const result = await apiRequest("POST", "/verify/chain");
    showLedgerStatus(result);
  } catch (error) {
    showError(verifyError, error);
  } finally {
    verifyButton.disabled = false;
    verifyButton.textContent = "Verify chain";
  }
});

init();
