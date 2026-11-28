// Case page: case details, its evidence, and (for analysts) registering new evidence.

import { apiRequest, clearError, showError } from "./api.js";
import { formatSize, formatTime, startPage, tableCell } from "./page.js";

const caseId = new URLSearchParams(window.location.search).get("id");

const pageError = document.getElementById("page-error");
const heading = document.getElementById("case-heading");
const details = document.getElementById("case-details");

const evidenceSection = document.getElementById("evidence-section");
const evidenceStatus = document.getElementById("evidence-status");
const evidenceTable = document.getElementById("evidence-table");
const evidenceBody = document.getElementById("evidence-body");

const uploadSection = document.getElementById("upload");
const form = document.getElementById("upload-form");
const uploadError = document.getElementById("upload-error");
const uploadSuccess = document.getElementById("upload-success");
const uploadButton = form.querySelector("button");

async function init() {
  let user;
  try {
    user = await startPage();
  } catch (error) {
    showError(pageError, error);
    return;
  }

  if (!caseId) {
    pageError.textContent = "No case was selected. Go back and choose a case.";
    pageError.hidden = false;
    return;
  }

  // Only hides the form; the server rejects other roles with 403 anyway.
  if (user.role === "analyst") {
    uploadSection.hidden = false;
  }
  await loadCase();
}

async function loadCase() {
  let data;
  try {
    data = await apiRequest("GET", `/cases/${encodeURIComponent(caseId)}`);
  } catch (error) {
    uploadSection.hidden = true;
    showError(pageError, error);
    return;
  }

  // The exact response shape is A's call; accept { case, evidence } or a case
  // object that holds its own evidence list.
  const item = data.case ?? data;
  const evidence = data.evidence ?? item.evidence ?? [];

  heading.textContent = item.case_number;
  document.title = `${item.case_number} · ChainTrace`;
  // The server leaves out what a viewer can't see.
  document.getElementById("case-title").textContent = item.title ?? "Redacted";
  document.getElementById("case-description").textContent =
    item.description ?? (item.title == null ? "Redacted" : "None");
  document.getElementById("case-created").textContent = formatTime(
    item.created_at,
  );
  details.hidden = false;

  showEvidence(evidence);
}

function showEvidence(evidence) {
  evidenceBody.replaceChildren(...evidence.map(evidenceRow));
  evidenceTable.hidden = evidence.length === 0;
  evidenceStatus.textContent =
    evidence.length === 0
      ? "No evidence registered yet."
      : `${evidence.length} item${evidence.length === 1 ? "" : "s"}.`;
  evidenceSection.hidden = false;
}

function evidenceRow(item) {
  const link = document.createElement("a");
  link.href = `evidence.html?id=${encodeURIComponent(item.id)}`;
  link.textContent = item.original_filename ?? "Redacted file";

  const hash = document.createElement("code");
  hash.className = "hash";
  hash.textContent = item.sha256;

  const row = document.createElement("tr");
  row.append(
    tableCell(link),
    tableCell(hash),
    tableCell(formatSize(item.size_bytes)),
    tableCell(formatTime(item.registered_at)),
  );
  return row;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(uploadError);
  uploadSuccess.hidden = true;
  uploadButton.disabled = true;
  uploadButton.textContent = "Uploading…";

  try {
    const created = await apiRequest(
      "POST",
      `/cases/${encodeURIComponent(caseId)}/evidence`,
      { formData: new FormData(form) },
    );
    form.reset();
    uploadSuccess.textContent = created?.sha256
      ? `Evidence registered. SHA-256: ${created.sha256}`
      : "Evidence registered.";
    uploadSuccess.hidden = false;
    await loadCase();
  } catch (error) {
    showError(uploadError, error);
  } finally {
    uploadButton.disabled = false;
    uploadButton.textContent = "Register evidence";
  }
});

init();
