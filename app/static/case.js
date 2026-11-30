// Case page: case details, its evidence, report export (admins and analysts),
// and (for analysts) registering new evidence.

import { apiRequest, clearError, showError } from "./api.js";
import {
  formatSize,
  formatTime,
  hashElement,
  showMessage,
  startPage,
  tableCell,
} from "./page.js";

const caseId = new URLSearchParams(window.location.search).get("id");

const pageError = document.getElementById("page-error");
const pageSuccess = document.getElementById("page-success");
const heading = document.getElementById("case-heading");

const exportButtons = document.querySelectorAll(".export-button");
const uploadButton = document.getElementById("upload-button");
const dialog = document.getElementById("upload-dialog");
const form = document.getElementById("upload-form");
const uploadError = document.getElementById("upload-error");
const submitButton = form.querySelector('button[type="submit"]');

async function init() {
  let user;
  try {
    user = await startPage("cases");
  } catch (error) {
    showError(pageError, error);
    return;
  }

  if (!caseId) {
    heading.textContent = "No case selected";
    showMessage(pageError, "Go back to Cases and choose a case to open.");
    return;
  }

  const loaded = await loadCase();
  if (loaded && user.role === "analyst") {
    uploadButton.hidden = false;
  }
  if (loaded && (user.role === "admin" || user.role === "analyst")) {
    exportButtons.forEach((button) => (button.hidden = false));
  }
}

// The page asks for the report wrapped in JSON, then saves it as a normal file.
// Download managers like IDM grab raw PDF responses (the page then gets an
// empty file), but they leave JSON alone.
async function downloadReport(button) {
  const format = button.dataset.format;
  const label = button.textContent;
  clearError(pageError);
  button.disabled = true;
  button.textContent = "Preparing…";

  try {
    const report = await apiRequest(
      "GET",
      `/cases/${encodeURIComponent(caseId)}/export?format=${format}&wrapped=true`,
    );
    // Base64 text back into the file's bytes.
    const bytes = Uint8Array.from(atob(report.content_base64), (c) => c.charCodeAt(0));
    const file = new Blob([bytes], { type: report.content_type });

    const url = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = url;
    link.download = report.filename; // e.g. CT-2026-0001-report.pdf
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000); // free the memory once it's saved
  } catch (error) {
    showError(pageError, error);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

exportButtons.forEach((button) =>
  button.addEventListener("click", () => downloadReport(button)),
);

async function loadCase() {
  let data;
  try {
    data = await apiRequest("GET", `/cases/${encodeURIComponent(caseId)}`);
  } catch (error) {
    heading.textContent = "Case unavailable";
    showError(pageError, error);
    return false;
  }

  // The exact response shape is A's call; accept { case, evidence } or a case
  // object that holds its own evidence list.
  const item = data.case ?? data;
  const evidence = data.evidence ?? item.evidence ?? [];
  const redacted = item.title == null; // the server leaves out what a viewer can't see

  heading.textContent = redacted ? "Case details redacted" : item.title;
  document.getElementById("case-number").textContent = item.case_number;
  document.getElementById("crumb-case").textContent = item.case_number;
  document.title = `${item.case_number} · ChainTrace`;

  document.getElementById("case-description").textContent = redacted
    ? "Redacted"
    : (item.description ?? "No description");
  document.getElementById("case-created").textContent = formatTime(
    item.created_at,
  );
  document.getElementById("case-count").textContent = String(evidence.length);
  document.getElementById("case-details").hidden = false;

  showEvidence(evidence);
  return true;
}

function showEvidence(evidence) {
  const empty = document.getElementById("evidence-empty");
  const table = document.getElementById("evidence-table");

  document
    .getElementById("evidence-body")
    .replaceChildren(...evidence.map(evidenceRow));
  table.hidden = evidence.length === 0;
  empty.hidden = evidence.length > 0;
  empty.textContent = "No evidence registered in this case yet.";
  document.getElementById("evidence-section").hidden = false;
}

function evidenceRow(item) {
  const link = document.createElement("a");
  link.href = `evidence.html?id=${encodeURIComponent(item.id)}`;
  link.textContent = item.original_filename ?? "Redacted file";

  const row = document.createElement("tr");
  row.append(
    tableCell(link),
    tableCell(hashElement(item.sha256)),
    tableCell(formatSize(item.size_bytes)),
    tableCell(formatTime(item.registered_at)),
  );
  return row;
}

uploadButton.addEventListener("click", () => {
  form.reset();
  clearError(uploadError);
  dialog.showModal();
});

dialog.querySelector("[data-close]").addEventListener("click", () => {
  dialog.close();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(uploadError);
  submitButton.disabled = true;
  submitButton.textContent = "Uploading…";

  try {
    const data = await apiRequest(
      "POST",
      `/cases/${encodeURIComponent(caseId)}/evidence`,
      { formData: new FormData(form) },
    );
    const created = data?.evidence ?? data; // the API answers { evidence: {...} }
    dialog.close();
    showMessage(
      pageSuccess,
      created?.sha256
        ? `Evidence registered. SHA-256: ${created.sha256}`
        : "Evidence registered.",
    );
    await loadCase();
  } catch (error) {
    showError(uploadError, error);
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Register evidence";
  }
});

init();
