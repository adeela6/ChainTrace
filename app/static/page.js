// Shared setup for every page after login: the sidebar, the top bar and small
// display helpers. Everything from the server is shown with textContent, so it
// can never run as HTML.

import { getCurrentUser, logout } from "./api.js";

// Sidebar links. `roles` lists who sees the link; the server still checks
// every request, so hiding a link is only for convenience.
const NAV_ITEMS = [
  {
    key: "dashboard",
    label: "Dashboard",
    href: "dashboard.html",
    icon: "dashboard",
    roles: ["admin", "analyst", "viewer"],
  },
  {
    key: "cases",
    label: "Cases",
    href: "cases.html",
    icon: "folder",
    roles: ["admin", "analyst", "viewer"],
  },
  {
    key: "verifications",
    label: "Verifications",
    href: "verifications.html",
    icon: "shield",
    roles: ["admin", "analyst"],
  },
  {
    key: "users",
    label: "Users",
    href: "users.html",
    icon: "users",
    roles: ["admin"],
  },
  {
    key: "audit",
    label: "Audit log",
    href: "audit.html",
    icon: "list",
    roles: ["admin"],
  },
  {
    key: "settings",
    label: "Settings",
    href: "settings.html",
    icon: "settings",
    roles: ["admin"],
  },
];

// Simple line icons (24x24 SVG paths).
const ICONS = {
  logo: "M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Zm-3.5 10.5 2.5 2.5 4.5-5",
  dashboard: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  folder:
    "M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z",
  shield: "M12 3 5 6v5c0 4.4 2.9 8.3 7 9.6 4.1-1.3 7-5.2 7-9.6V6l-7-3Z",
  users:
    "M16 20v-1.5a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4V20M9.5 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM21 20v-1.5a4 4 0 0 0-3-3.9M15.5 4.1a3.5 3.5 0 0 1 0 6.8",
  logout: "M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l-4-4 4-4M6 12h10",
  copy: "M9 9h10v10H9zM5 15V5h10",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  settings:
    "M4 7h10M18 7h2M4 17h4M12 17h8M14 4v6M8 14v6",
};

export function icon(name, size = 20) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

// Loads the logged-in user and builds the sidebar and top bar.
// `activePage` is the NAV_ITEMS key of the current page.
// If the session has ended, getCurrentUser() sends the user to the login page.
export async function startPage(activePage) {
  const user = await getCurrentUser();
  buildSidebar(user, activePage);
  buildTopbar(user);
  return user;
}

function buildSidebar(user, activePage) {
  const brand = document.createElement("a");
  brand.className = "brand";
  brand.href = "dashboard.html";
  brand.append(icon("logo", 26), "ChainTrace");

  const nav = document.createElement("nav");
  nav.className = "nav";
  nav.setAttribute("aria-label", "Main");
  for (const item of NAV_ITEMS) {
    if (!item.roles.includes(user.role)) {
      continue;
    }
    const link = document.createElement("a");
    link.href = item.href;
    link.append(icon(item.icon), item.label);
    if (item.key === activePage) {
      link.setAttribute("aria-current", "page");
    }
    nav.append(link);
  }

  document.getElementById("sidebar").replaceChildren(brand, nav);
}

function buildTopbar(user) {
  const chip = document.createElement("div");
  chip.className = "user-chip";
  const name = document.createElement("span");
  name.textContent = user.username;
  chip.append(name, badge(user.role, "neutral"));

  const signOut = document.createElement("button");
  signOut.type = "button";
  signOut.className = "btn btn-secondary btn-small";
  signOut.append(icon("logout", 16), "Sign out");
  signOut.addEventListener("click", () => logout());

  document.getElementById("topbar").replaceChildren(chip, signOut);
}

// A status pill. `kind` is "pass", "fail", "warn" or "neutral".
export function badge(text, kind = "neutral") {
  const element = document.createElement("span");
  element.className = `badge badge-${kind}`;
  element.textContent = text;
  return element;
}

// A SHA-256 hash with a copy button, so it can be checked against another tool.
// By default it is shortened, with the full value in a tooltip; pass
// { full: true } to show all 64 characters.
export function hashElement(hash, { full = false } = {}) {
  const wrapper = document.createElement("span");
  wrapper.className = full ? "hash hash-wrap" : "hash";
  if (!hash) {
    return wrapper;
  }

  const text = document.createElement("code");
  text.textContent = full ? hash : `${hash.slice(0, 10)}…${hash.slice(-6)}`;
  text.title = hash;

  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "btn btn-secondary btn-small";
  copy.setAttribute("aria-label", "Copy full SHA-256 hash");
  copy.append(icon("copy", 14));
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(hash);
      copy.replaceChildren("Copied");
    } catch {
      copy.replaceChildren("Copy failed");
    }
    setTimeout(() => copy.replaceChildren(icon("copy", 14)), 1500);
  });

  wrapper.append(text, copy);
  return wrapper;
}

// Turns "2026-11-10T08:30:00.123Z" into the viewer's local date and time.
export function formatTime(isoTime) {
  if (!isoTime) {
    return "";
  }
  return new Date(isoTime).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

// Turns a byte count into "512 B", "14.2 KB" or "3.1 MB".
export function formatSize(bytes) {
  if (bytes == null) {
    return "";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// Builds a table cell from text or an element.
export function tableCell(content) {
  const cell = document.createElement("td");
  if (content instanceof Node) {
    cell.append(content);
  } else {
    cell.textContent = content ?? "";
  }
  return cell;
}

// Shows a success or error message in an alert box.
export function showMessage(element, text) {
  element.textContent = text;
  element.hidden = false;
}
