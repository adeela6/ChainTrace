// Users page (admins only): list accounts, create one, change a role or
// deactivate. The server enforces every rule; the page only explains them.

import { apiRequest, clearError, showError } from "./api.js";
import {
  badge,
  formatTime,
  showMessage,
  startPage,
  tableCell,
} from "./page.js";

const ROLE_HINTS = {
  analyst:
    "Creates cases, registers and transfers evidence. Gets a signing key.",
  viewer: "Read-only. Sees redacted case and evidence details.",
  admin: "Manages users and settings, sees every case. Doesn't sign blocks.",
};

const pageError = document.getElementById("page-error");
const pageSuccess = document.getElementById("page-success");
const section = document.getElementById("users-section");
const filterInput = document.getElementById("user-filter");
const status = document.getElementById("users-status");
const empty = document.getElementById("users-empty");
const table = document.getElementById("users-table");
const tableBody = document.getElementById("users-body");

const newButton = document.getElementById("new-user-button");
const newDialog = document.getElementById("new-user-dialog");
const newForm = document.getElementById("new-user-form");
const newError = document.getElementById("new-user-error");
const newRole = document.getElementById("new-role");

const editDialog = document.getElementById("edit-user-dialog");
const editForm = document.getElementById("edit-user-form");
const editError = document.getElementById("edit-user-error");
const editRole = document.getElementById("edit-role");
const editActive = document.getElementById("edit-active");
const editWarning = document.getElementById("edit-warning");

let me = null;
let users = [];
let editing = null; // the user open in the edit dialog

async function init() {
  try {
    me = await startPage("users");
  } catch (error) {
    showError(pageError, error);
    return;
  }

  if (me.role !== "admin") {
    showMessage(pageError, "Only admins can manage users.");
    return;
  }
  newButton.hidden = false;
  section.hidden = false;
  await loadUsers();
}

async function loadUsers() {
  status.textContent = "Loading users…";
  try {
    const data = await apiRequest("GET", "/admin/users");
    users = data.users;
    showUsers();
  } catch (error) {
    status.textContent = "";
    showError(pageError, error);
  }
}

function showUsers() {
  const term = filterInput.value.trim().toLowerCase();
  const shown = users.filter(
    (user) =>
      !term ||
      user.username.toLowerCase().includes(term) ||
      user.role.includes(term),
  );

  tableBody.replaceChildren(...shown.map(userRow));
  table.hidden = shown.length === 0;
  empty.hidden = shown.length > 0;
  empty.textContent = "No users match the filter.";
  status.textContent = `${shown.length} of ${users.length} users`;
}

function userRow(user) {
  const name = document.createElement("span");
  name.textContent = user.username;
  if (user.id === me.id) {
    const you = document.createElement("span");
    you.className = "muted";
    you.textContent = " (you)";
    name.append(you);
  }

  const key = document.createElement("code");
  key.className = "mono";
  key.textContent = user.key_fingerprint
    ? `${user.key_fingerprint.slice(0, 16)}…`
    : "—";
  if (user.key_fingerprint) {
    key.title = user.key_fingerprint;
  }

  const edit = document.createElement("button");
  edit.type = "button";
  edit.className = "btn btn-secondary btn-small";
  edit.textContent = "Edit";
  edit.setAttribute("aria-label", `Edit ${user.username}`);
  edit.addEventListener("click", () => openEdit(user));
  const actionCell = tableCell(edit);
  actionCell.className = "row-action";

  const row = document.createElement("tr");
  row.append(
    tableCell(name),
    tableCell(badge(user.role, "neutral")),
    tableCell(
      user.is_active ? badge("Active", "pass") : badge("Deactivated", "fail"),
    ),
    tableCell(key),
    tableCell(formatTime(user.created_at)),
    actionCell,
  );
  return row;
}

// ---------- New user ----------

newButton.addEventListener("click", () => {
  newForm.reset();
  clearError(newError);
  showRoleHint(newRole);
  newDialog.showModal();
});

newRole.addEventListener("change", () => showRoleHint(newRole));

newForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(newError);
  const submit = newForm.querySelector('button[type="submit"]');
  submit.disabled = true;

  const body = {
    username: newForm.elements.username.value.trim(),
    password: newForm.elements.password.value,
    role: newRole.value,
  };
  try {
    const data = await apiRequest("POST", "/admin/users", { json: body });
    newDialog.close();
    showMessage(
      pageSuccess,
      `Created ${data.user.role} "${data.user.username}". They can sign in now.`,
    );
    await loadUsers();
  } catch (error) {
    showError(newError, error);
  } finally {
    submit.disabled = false;
  }
});

// ---------- Edit user ----------

function openEdit(user) {
  editing = user;
  clearError(editError);
  document.getElementById("edit-username").textContent = user.username;
  editRole.value = user.role;
  editActive.checked = user.is_active;
  showRoleHint(editRole);
  showEditWarning();
  editDialog.showModal();
}

editRole.addEventListener("change", () => {
  showRoleHint(editRole);
  showEditWarning();
});
editActive.addEventListener("change", showEditWarning);

// Spells out what the change will do before it is saved.
function showEditWarning() {
  const notes = [];
  const self = editing.id === me.id;
  if (editing.is_active && !editActive.checked) {
    notes.push(
      self
        ? "You are deactivating your own account and will be signed out."
        : `${editing.username} will be signed out immediately.`,
    );
  }
  if (editing.role === "admin" && editRole.value !== "admin") {
    notes.push(
      self
        ? "You are removing your own admin rights and will lose this page."
        : `${editing.username} will lose admin rights.`,
    );
  }
  if (editing.role !== "analyst" && editRole.value === "analyst") {
    notes.push("A signing key will be created for them.");
  }
  editWarning.textContent = notes.join(" ");
  editWarning.hidden = notes.length === 0;
}

editForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(editError);

  const body = {};
  if (editRole.value !== editing.role) {
    body.role = editRole.value;
  }
  if (editActive.checked !== editing.is_active) {
    body.is_active = editActive.checked;
  }
  if (Object.keys(body).length === 0) {
    editDialog.close(); // nothing changed
    return;
  }

  const submit = editForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const data = await apiRequest(
      "PATCH",
      `/admin/users/${encodeURIComponent(editing.id)}`,
      { json: body },
    );
    editDialog.close();
    if (editing.id === me.id && (body.is_active === false || body.role)) {
      window.location.reload(); // our own access changed; let the server decide
      return;
    }
    showMessage(pageSuccess, `Saved changes to "${data.user.username}".`);
    await loadUsers();
  } catch (error) {
    showError(editError, error);
  } finally {
    submit.disabled = false;
  }
});

// ---------- Shared ----------

function showRoleHint(select) {
  document.getElementById(`${select.id}-hint`).textContent =
    ROLE_HINTS[select.value];
}

for (const dialog of [newDialog, editDialog]) {
  dialog.querySelector("[data-close]").addEventListener("click", () => {
    dialog.close();
  });
}

filterInput.addEventListener("input", showUsers);

init();
