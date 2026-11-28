// Shared setup for every page after login: the header and small display helpers.

import { getCurrentUser, logout } from "./api.js";

// Loads the logged-in user and fills in the page header.
// If the session has ended, getCurrentUser() sends the user to the login page.
export async function startPage() {
  const user = await getCurrentUser();
  document.getElementById("current-user").textContent =
    `${user.username} (${user.role})`;
  document
    .getElementById("logout-button")
    .addEventListener("click", () => logout());
  return user;
}

// Turns "2026-11-10T08:30:00.123Z" into the viewer's local date and time.
export function formatTime(isoTime) {
  if (!isoTime) {
    return "";
  }
  return new Date(isoTime).toLocaleString();
}

// Builds a table cell from text or an element. Text is always set with
// textContent, so data from the server can never run as HTML.
export function tableCell(content) {
  const cell = document.createElement("td");
  if (content instanceof Node) {
    cell.append(content);
  } else {
    cell.textContent = content ?? "";
  }
  return cell;
}
