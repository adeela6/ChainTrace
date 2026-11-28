// Cases page: lists the cases the user may see, and lets analysts create one.

import { apiRequest, clearError, showError } from "./api.js";
import { formatTime, startPage, tableCell } from "./page.js";

const pageError = document.getElementById("page-error");
const listHeading = document.getElementById("list-heading");
const filterInput = document.getElementById("case-filter");
const status = document.getElementById("cases-status");
const table = document.getElementById("cases-table");
const tableBody = document.getElementById("cases-body");

const newCaseSection = document.getElementById("new-case");
const form = document.getElementById("new-case-form");
const formError = document.getElementById("new-case-error");
const formSuccess = document.getElementById("new-case-success");
const submitButton = form.querySelector("button");

let cases = [];

async function init() {
  let user;
  try {
    user = await startPage();
  } catch (error) {
    status.textContent = "";
    showError(pageError, error);
    return;
  }

  // Only hides the form; the server rejects other roles with 403 anyway.
  if (user.role === "analyst") {
    newCaseSection.hidden = false;
  }
  if (user.role === "admin") {
    listHeading.textContent = "All cases";
  }
  await loadCases();
}

async function loadCases() {
  try {
    const data = await apiRequest("GET", "/cases");
    // The exact response shape is A's call; accept a list or { cases: [...] }.
    cases = Array.isArray(data) ? data : (data?.cases ?? []);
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

  if (cases.length === 0) {
    status.textContent = "No cases yet.";
  } else if (shown.length === 0) {
    status.textContent = "No cases match the filter.";
  } else {
    status.textContent = `Showing ${shown.length} of ${cases.length} cases.`;
  }
}

function caseRow(item) {
  const link = document.createElement("a");
  link.href = `case.html?id=${encodeURIComponent(item.id)}`;
  link.textContent = item.case_number;

  const row = document.createElement("tr");
  row.append(
    tableCell(link),
    tableCell(item.title ?? "Redacted"), // the server leaves out what a viewer can't see
    tableCell(formatTime(item.created_at)),
  );
  return row;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(formError);
  formSuccess.hidden = true;
  submitButton.disabled = true;

  // form.elements is used because form.title is the form's own title attribute.
  const body = { title: form.elements.title.value.trim() };
  const description = form.elements.description.value.trim();
  if (description) {
    body.description = description;
  }

  try {
    await apiRequest("POST", "/cases", { json: body });
    form.reset();
    formSuccess.textContent = "Case created.";
    formSuccess.hidden = false;
    await loadCases();
  } catch (error) {
    showError(formError, error);
  } finally {
    submitButton.disabled = false;
  }
});

filterInput.addEventListener("input", showCases);

init();
