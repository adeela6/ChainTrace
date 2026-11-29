// Cases page: lists the cases the user may see, and lets analysts create one.

import { apiRequest, clearError, showError } from "./api.js";
import { formatTime, showMessage, startPage, tableCell } from "./page.js";

const pageError = document.getElementById("page-error");
const pageSuccess = document.getElementById("page-success");
const filterInput = document.getElementById("case-filter");
const status = document.getElementById("cases-status");
const empty = document.getElementById("cases-empty");
const table = document.getElementById("cases-table");
const tableBody = document.getElementById("cases-body");

const newCaseButton = document.getElementById("new-case-button");
const dialog = document.getElementById("new-case-dialog");
const form = document.getElementById("new-case-form");
const formError = document.getElementById("new-case-error");
const submitButton = form.querySelector('button[type="submit"]');

let cases = [];

async function init() {
  let user;
  try {
    user = await startPage("cases");
  } catch (error) {
    status.textContent = "";
    showError(pageError, error);
    return;
  }

  if (user.role === "analyst") {
    newCaseButton.hidden = false;
  }
  if (user.role === "admin") {
    document.getElementById("list-intro").textContent =
      "Every case in the system.";
  }
  await loadCases();
}

async function loadCases() {
  try {
    const data = await apiRequest("GET", "/cases");
    // The exact response shape is A's call; accept a list or { cases: [...] }.
    cases = Array.isArray(data) ? data : (data?.cases ?? []);
    cases.sort((a, b) =>
      String(b.created_at).localeCompare(String(a.created_at)),
    );
    showCases();
  } catch (error) {
    status.textContent = "";
    showError(pageError, error);
  }
}

function showCases() {
  const term = filterInput.value.trim().toLowerCase();
  const shown = cases.filter(
    (item) =>
      !term ||
      item.case_number?.toLowerCase().includes(term) ||
      item.title?.toLowerCase().includes(term),
  );

  tableBody.replaceChildren(...shown.map(caseRow));
  table.hidden = shown.length === 0;
  empty.hidden = shown.length > 0;
  empty.textContent =
    cases.length === 0 ? "No cases yet." : "No cases match the filter.";
  status.textContent =
    cases.length === 0 ? "" : `${shown.length} of ${cases.length} cases`;
}

function caseRow(item) {
  const link = document.createElement("a");
  link.href = `case.html?id=${encodeURIComponent(item.id)}`;
  link.className = "mono";
  link.textContent = item.case_number;

  const row = document.createElement("tr");
  row.append(
    tableCell(link),
    tableCell(item.title ?? "Redacted"), // the server leaves out what a viewer can't see
    tableCell(formatTime(item.created_at)),
  );
  return row;
}

newCaseButton.addEventListener("click", () => {
  form.reset();
  clearError(formError);
  dialog.showModal();
});

dialog.querySelector("[data-close]").addEventListener("click", () => {
  dialog.close();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(formError);
  submitButton.disabled = true;

  // form.elements is used because form.title is the form's own title attribute.
  const body = { title: form.elements.title.value.trim() };
  const description = form.elements.description.value.trim();
  if (description) {
    body.description = description;
  }

  try {
    const data = await apiRequest("POST", "/cases", { json: body });
    const created = data?.case ?? data; // the API answers { case: {...} }
    dialog.close();
    showMessage(
      pageSuccess,
      created?.case_number
        ? `Case ${created.case_number} created.`
        : "Case created.",
    );
    await loadCases();
  } catch (error) {
    showError(formError, error);
  } finally {
    submitButton.disabled = false;
  }
});

filterInput.addEventListener("input", showCases);

init();
