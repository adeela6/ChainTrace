// Settings page (admins only): upload size limit and allowed file types.
// Calls GET and PUT /admin/config. A confirmation dialog lists the changes first.

import { apiRequest, clearError, showError } from "./api.js";
import { showMessage, startPage } from "./page.js";

const pageError = document.getElementById("page-error");
const pageSuccess = document.getElementById("page-success");
const section = document.getElementById("settings-section");
const form = document.getElementById("settings-form");
const maxInput = document.getElementById("max-upload");
const typeOptions = document.getElementById("type-options");

const dialog = document.getElementById("confirm-dialog");
const confirmList = document.getElementById("confirm-list");
const confirmError = document.getElementById("confirm-error");
const confirmButton = document.getElementById("confirm-button");

let current = null; // the config as the server last returned it
let pending = null; // the body to send once confirmed

async function init() {
  let me;
  try {
    me = await startPage("settings");
  } catch (error) {
    showError(pageError, error);
    return;
  }
  if (me.role !== "admin") {
    showMessage(pageError, "Only admins can change settings.");
    return;
  }
  await loadConfig();
}

async function loadConfig() {
  try {
    current = await apiRequest("GET", "/admin/config");
  } catch (error) {
    showError(pageError, error);
    return;
  }
  maxInput.value = current.max_upload_mb;
  typeOptions.replaceChildren(
    ...current.supported_types.map((type) => typeCheckbox(type)),
  );
  section.hidden = false;
}

function typeCheckbox(type) {
  const label = document.createElement("label");
  label.className = "checkbox";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.name = "allowed_types";
  input.value = type;
  input.checked = current.allowed_types.includes(type);
  input.setAttribute("aria-describedby", "types-hint");
  const text = document.createElement("span");
  text.textContent = `.${type}`;
  label.append(input, text);
  return label;
}

function chosenTypes() {
  return [...form.querySelectorAll('input[name="allowed_types"]:checked')]
    .map((input) => input.value)
    .sort();
}

// Works out what changed and asks for confirmation before saving.
form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearError(pageError);
  pageSuccess.hidden = true;

  const body = {};
  const changes = [];
  const size = Number(maxInput.value);
  if (size !== Number(current.max_upload_mb)) {
    body.max_upload_mb = size;
    changes.push(`Maximum upload size: ${current.max_upload_mb} MB → ${size} MB`);
  }
  const types = chosenTypes();
  if (types.length === 0) {
    showMessage(pageError, "Keep at least one allowed file type.");
    return;
  }
  if (types.join(",") !== [...current.allowed_types].sort().join(",")) {
    body.allowed_types = types;
    changes.push(
      `Allowed types: ${current.allowed_types.join(", ")} → ${types.join(", ")}`,
    );
  }
  if (changes.length === 0) {
    showMessage(pageSuccess, "Nothing changed.");
    return;
  }

  pending = body;
  confirmList.replaceChildren(
    ...changes.map((text) => {
      const item = document.createElement("li");
      item.textContent = text;
      return item;
    }),
  );
  clearError(confirmError);
  dialog.showModal();
  confirmButton.focus();
});

confirmButton.addEventListener("click", async () => {
  confirmButton.disabled = true;
  try {
    current = await apiRequest("PUT", "/admin/config", { json: pending });
    dialog.close();
    showMessage(pageSuccess, "Settings saved. The change is in the audit log.");
    await loadConfig();
  } catch (error) {
    showError(confirmError, error);
  } finally {
    confirmButton.disabled = false;
  }
});

dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());

init();
