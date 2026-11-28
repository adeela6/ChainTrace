// Evidence page: details, the custody timeline from the ledger, transfer and
// accept (both signed after a password re-check), and an integrity check.

import { apiRequest, clearError, showError } from "./api.js";
import {
  badge,
  formatSize,
  formatTime,
  hashElement,
  showMessage,
  startPage,
} from "./page.js";
import { renderVerification } from "./verification.js";

const evidenceId = new URLSearchParams(window.location.search).get("id");
const byId = (id) => document.getElementById(id);

const pageError = byId("page-error");
const pageSuccess = byId("page-success");

// Extra advice for errors the user can fix themselves.
const ERROR_HINTS = {
  REAUTH_FAILED: "Check your password and try again.",
  INVALID_RECIPIENT: "Choose an active analyst who is a member of this case.",
  NOT_CUSTODIAN: "Only the analyst who holds the evidence can transfer it.",
  DUPLICATE_TRANSFER:
    "This evidence already has a transfer waiting to be accepted.",
  NOT_RECEIVER: "Only the analyst the evidence was sent to can accept it.",
  TRANSFER_NOT_PENDING: "This transfer has already been accepted.",
};

const EVENT_LABELS = {
  REGISTER: "Evidence registered",
  TRANSFER: "Transfer started",
  ACCEPT: "Custody accepted",
};

let user;
let evidence;
let history = [];
let members = [];
let pending = null;

async function init() {
  try {
    user = await startPage("cases");
  } catch (error) {
    showError(pageError, error);
    return;
  }

  if (!evidenceId) {
    byId("evidence-heading").textContent = "No evidence selected";
    showMessage(pageError, "Go back to a case and choose an evidence item.");
    return;
  }

  byId("verify-card").hidden = !["admin", "analyst"].includes(user.role);
  await load();
}

async function load() {
  let data;
  try {
    data = await apiRequest(
      "GET",
      `/evidence/${encodeURIComponent(evidenceId)}`,
    );
  } catch (error) {
    byId("evidence-heading").textContent = "Evidence unavailable";
    byId("verify-card").hidden = true;
    showError(pageError, error);
    return;
  }

  // The exact response shape is A's call; accept { evidence, history } or an
  // evidence object that holds its own history.
  evidence = data.evidence ?? data;
  history = (data.history ?? data.blocks ?? evidence.history ?? [])
    .map(normalizeBlock)
    .sort((a, b) => a.index - b.index);
  members = await loadCaseMembers(evidence.case_id);
  pending = findPendingTransfer(history);
  render();
}

// Blocks may carry `payload` as an object or as the stored JSON text.
function normalizeBlock(block) {
  let payload = block.payload;
  if (payload == null && block.payload_json) {
    try {
      payload = JSON.parse(block.payload_json);
    } catch {
      payload = {};
    }
  }
  return { ...block, payload: payload ?? {} };
}

// Loads the case for the breadcrumb and, if A's API provides it, the list of
// case members to choose a transfer recipient from.
async function loadCaseMembers(caseId) {
  if (!caseId) {
    return [];
  }
  try {
    const data = await apiRequest(
      "GET",
      `/cases/${encodeURIComponent(caseId)}`,
    );
    const item = data.case ?? data;
    const crumb = byId("crumb-case");
    crumb.textContent = item.case_number;
    crumb.href = `case.html?id=${encodeURIComponent(caseId)}`;
    return data.members ?? item.members ?? [];
  } catch {
    return [];
  }
}

// A transfer is pending until an ACCEPT block names the same transfer_id.
function findPendingTransfer(blocks) {
  const accepted = new Set(
    blocks
      .filter((block) => block.event_type === "ACCEPT")
      .map((block) => block.payload.transfer_id),
  );
  return (
    blocks
      .filter(
        (block) =>
          block.event_type === "TRANSFER" &&
          !accepted.has(block.payload.transfer_id),
      )
      .at(-1) ?? null
  );
}

// Viewers only ever see role names, never usernames.
function nameOf(userId) {
  if (user.role === "viewer" || !userId) {
    return "An analyst";
  }
  if (userId === user.id) {
    return "You";
  }
  const member = members.find((item) => item.id === userId);
  return member?.username ?? `Analyst ${userId.slice(0, 8)}`;
}

function render() {
  const fileName = evidence.original_filename ?? "Redacted file";
  byId("evidence-heading").textContent = fileName;
  byId("crumb-evidence").textContent = fileName;
  byId("evidence-id").textContent = `Evidence ID ${evidence.id}`;
  document.title = `${fileName} · ChainTrace`;

  byId("detail-hash").replaceChildren(
    hashElement(evidence.sha256, { full: true }),
  );
  byId("detail-size").textContent = formatSize(evidence.size_bytes);
  byId("detail-type").textContent = evidence.mime_type ?? "";
  byId("detail-registered").textContent = formatTime(evidence.registered_at);
  const custodian = byId("detail-custodian");
  custodian.replaceChildren(nameOf(evidence.current_custodian_id));
  if (evidence.current_custodian_id === user.id) {
    custodian.append(" ", badge("You hold this", "pass"));
  }
  byId("details-card").hidden = false;

  byId("transfer-button").hidden = !(
    user.role === "analyst" &&
    evidence.current_custodian_id === user.id &&
    !pending
  );
  renderPendingBanner();
  renderTimeline();
}

function renderPendingBanner() {
  const banner = byId("pending-banner");
  const acceptButton = byId("accept-button");
  if (!pending) {
    banner.hidden = true;
    return;
  }

  const { from_user_id: from, to_user_id: to } = pending.payload;
  const when = formatTime(pending.timestamp);
  acceptButton.hidden = to !== user.id;

  if (to === user.id) {
    byId("pending-title").textContent = "This evidence is waiting for you";
    byId("pending-text").textContent =
      `${nameOf(from)} started a transfer to you on ${when}. Check the file's hash, then accept to take custody.`;
  } else if (from === user.id) {
    byId("pending-title").textContent = "Waiting for the receiver to accept";
    byId("pending-text").textContent =
      `You started a transfer to ${nameOf(to)} on ${when}. You stay the custodian until they accept.`;
  } else {
    byId("pending-title").textContent = "Transfer in progress";
    byId("pending-text").textContent =
      `${nameOf(from)} is handing this evidence to ${nameOf(to).toLowerCase()}.`;
  }
  banner.hidden = false;
}

function renderTimeline() {
  const list = byId("timeline");
  const events = history.filter((block) => EVENT_LABELS[block.event_type]);
  if (events.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state";
    empty.textContent = "No custody events recorded yet.";
    list.replaceChildren(empty);
  } else {
    list.replaceChildren(...events.map(timelineItem));
  }
  byId("timeline-card").hidden = false;
}

function timelineItem(block) {
  const item = document.createElement("li");
  item.className = `timeline-item event-${block.event_type.toLowerCase()}`;

  const head = document.createElement("div");
  head.className = "timeline-head";
  const title = document.createElement("strong");
  title.textContent = EVENT_LABELS[block.event_type];
  const time = document.createElement("span");
  time.className = "muted";
  time.textContent = formatTime(block.timestamp);
  head.append(title, time, badge(`Block ${block.index}`, "neutral"));
  if (block === pending) {
    head.append(badge("Awaiting acceptance", "warn"));
  }

  const summary = document.createElement("p");
  summary.textContent = describeEvent(block);
  item.append(head, summary);

  if (block.event_type === "TRANSFER") {
    const reason = document.createElement("p");
    reason.className = "muted";
    reason.textContent = block.payload.reason
      ? `Reason: ${block.payload.reason}`
      : "Reason: redacted";
    item.append(reason);
  }

  const meta = document.createElement("div");
  meta.className = "timeline-meta";
  meta.append("Block hash ", hashElement(block.block_hash));
  if (block.key_fingerprint) {
    const key = document.createElement("code");
    key.textContent = block.key_fingerprint;
    meta.append(" · Signed with key ", key);
  }
  item.append(meta);
  return item;
}

function describeEvent(block) {
  const actor = nameOf(block.actor_id);
  switch (block.event_type) {
    case "REGISTER":
      return `${actor} registered the file and recorded its SHA-256 hash.`;
    case "TRANSFER":
      return `${nameOf(block.payload.from_user_id)} signed a handover to ${nameOf(block.payload.to_user_id).toLowerCase()}.`;
    case "ACCEPT":
      return `${actor} confirmed the hash matched and took custody.`;
    default:
      return "";
  }
}

function showActionError(element, error) {
  showError(element, error, ERROR_HINTS[error?.code]);
}

// ---------- Transfer ----------

const transferDialog = byId("transfer-dialog");
const transferForm = byId("transfer-form");
const transferError = byId("transfer-error");
const recipientSelect = byId("recipient-select");
const recipientId = byId("recipient-id");

byId("transfer-button").addEventListener("click", () => {
  transferForm.reset();
  clearError(transferError);
  byId("transfer-file").textContent =
    evidence.original_filename ?? "this evidence";

  // Only active analysts in this case, other than the sender, can receive it.
  const recipients = members.filter(
    (member) =>
      member.role === "analyst" &&
      member.id !== user.id &&
      member.is_active !== false,
  );
  const haveMemberList = members.length > 0;
  byId("recipient-select-field").hidden = !haveMemberList;
  byId("recipient-id-field").hidden = haveMemberList;
  recipientSelect.required = haveMemberList;
  recipientId.required = !haveMemberList;

  const options = recipients.map((member) => {
    const option = document.createElement("option");
    option.value = member.id;
    option.textContent = member.username;
    return option;
  });
  if (options.length === 0) {
    const none = document.createElement("option");
    none.value = "";
    none.textContent = "No other analysts in this case";
    options.push(none);
  }
  recipientSelect.replaceChildren(...options);

  transferDialog.showModal();
});

transferForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(transferError);
  const submit = transferForm.querySelector('button[type="submit"]');
  submit.disabled = true;

  const toUserId = byId("recipient-select-field").hidden
    ? recipientId.value.trim()
    : recipientSelect.value;
  const receiver = nameOf(toUserId).toLowerCase();

  try {
    await apiRequest(
      "POST",
      `/evidence/${encodeURIComponent(evidenceId)}/transfers`,
      {
        json: {
          to_user_id: toUserId,
          reason: byId("transfer-reason").value.trim(),
          password: byId("transfer-password").value,
        },
      },
    );
    transferDialog.close();
    await load();
    showMessage(
      pageSuccess,
      `Transfer signed and added to the ledger. Custody moves when ${receiver} accepts.`,
    );
  } catch (error) {
    showActionError(transferError, error);
  } finally {
    byId("transfer-password").value = "";
    submit.disabled = false;
  }
});

// ---------- Accept ----------

const acceptDialog = byId("accept-dialog");
const acceptForm = byId("accept-form");
const acceptError = byId("accept-error");

byId("accept-button").addEventListener("click", () => {
  acceptForm.reset();
  clearError(acceptError);
  const reason = pending.payload.reason
    ? ` Reason: ${pending.payload.reason}`
    : "";
  byId("accept-summary").textContent =
    `${nameOf(pending.payload.from_user_id)} is handing you ${evidence.original_filename ?? "this evidence"}.${reason}`;
  byId("accept-hash").textContent =
    pending.payload.evidence_sha256 ?? evidence.sha256;
  acceptDialog.showModal();
});

acceptForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(acceptError);
  const submit = acceptForm.querySelector('button[type="submit"]');
  submit.disabled = true;

  try {
    await apiRequest(
      "POST",
      `/transfers/${encodeURIComponent(pending.payload.transfer_id)}/accept`,
      { json: { password: byId("accept-password").value } },
    );
    acceptDialog.close();
    await load();
    showMessage(
      pageSuccess,
      "You now hold this evidence. Your acceptance was signed and added to the ledger.",
    );
  } catch (error) {
    showActionError(acceptError, error);
  } finally {
    byId("accept-password").value = "";
    submit.disabled = false;
  }
});

// ---------- Verify ----------

const verifyButton = byId("verify-button");

verifyButton.addEventListener("click", async () => {
  const verifyError = byId("verify-error");
  clearError(verifyError);
  verifyButton.disabled = true;
  verifyButton.textContent = "Verifying…";
  try {
    const result = await apiRequest(
      "POST",
      `/verify/evidence/${encodeURIComponent(evidenceId)}`,
    );
    byId("verify-result").replaceChildren(renderVerification(result));
  } catch (error) {
    showError(verifyError, error);
  } finally {
    verifyButton.disabled = false;
    verifyButton.textContent = "Verify evidence";
  }
});

for (const button of document.querySelectorAll("[data-close]")) {
  button.addEventListener("click", () => button.closest("dialog").close());
}

init();
