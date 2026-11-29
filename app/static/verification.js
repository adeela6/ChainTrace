// Shows a verification result (the team's agreed schema) in plain language:
// PASS or FAIL, what was checked, and exactly which check failed on which block.

import { badge, formatTime, hashElement } from "./page.js";

// Readable names for the engine's check codes, in the agreed check order.
const CHECK_NAMES = {
  PREV_HASH_LINK: "Link to previous block",
  INDEX_SEQUENTIAL: "Block numbering",
  BLOCK_HASH_VALID: "Block contents unchanged",
  SIGNATURE_VALID: "Signature",
  CUSTODY_CONTINUITY: "Custody handoff rules",
  FILE_HASH_MATCH: "Evidence file unchanged",
  CHAIN_HEAD_CONSISTENT: "No blocks removed from the end",
};

const SCOPE_NAMES = {
  chain: "Full chain",
  case: "Case",
  evidence: "Evidence item",
};

export function checkName(code) {
  return CHECK_NAMES[code] ?? code;
}

export function statusBadge(status) {
  return status === "PASS"
    ? badge("PASS · intact", "pass")
    : badge("FAIL · tampering detected", "fail");
}

// Builds the full result panel.
export function renderVerification(result) {
  const panel = document.createElement("div");

  const summary = document.createElement("div");
  summary.className = "verification-summary";
  const scope = document.createElement("span");
  scope.className = "muted";
  scope.textContent = `${SCOPE_NAMES[result.scope] ?? result.scope} · ${formatTime(result.run_at)}`;
  summary.append(statusBadge(result.status), scope);
  panel.append(summary);

  const facts = document.createElement("dl");
  facts.className = "details verification-facts";
  addFact(facts, "Blocks checked", String(result.blocks_checked));
  addFact(facts, "Time taken", `${result.duration_ms} ms`);
  const head = document.createElement("span");
  head.append(`Block ${result.head_index} `, hashElement(result.head_hash));
  addFact(facts, "Chain head", head);
  addFact(facts, "Engine version", result.engine_version);
  panel.append(facts);

  if (result.status !== "PASS" && result.checks?.length) {
    panel.append(failureList(result));
  }
  return panel;
}

function addFact(list, label, value) {
  const term = document.createElement("dt");
  term.textContent = label;
  const detail = document.createElement("dd");
  detail.append(value ?? "");
  list.append(term, detail);
}

function failureList(result) {
  const section = document.createElement("div");
  section.className = "failures";

  const title = document.createElement("h3");
  title.textContent = `Failed checks (${result.checks.length})`;
  section.append(title);

  const list = document.createElement("ul");
  for (const check of result.checks) {
    const isFirst =
      result.first_failure?.check === check.check &&
      result.first_failure?.block_index === check.block_index;

    const item = document.createElement("li");
    item.className = isFirst ? "failure first" : "failure";

    const heading = document.createElement("div");
    heading.className = "failure-head";
    const where = document.createElement("strong");
    where.textContent =
      check.block_index == null
        ? checkName(check.check)
        : `Block ${check.block_index} · ${checkName(check.check)}`;
    heading.append(where);
    if (isFirst) {
      heading.append(badge("First failure", "fail"));
    }

    const reason = document.createElement("p");
    reason.textContent = check.reason;

    item.append(heading, reason);
    if (check.expected || check.actual) {
      const compare = document.createElement("p");
      compare.className = "mono compare";
      compare.textContent = `expected ${check.expected ?? "—"} · found ${check.actual ?? "—"}`;
      item.append(compare);
    }
    list.append(item);
  }
  section.append(list);
  return section;
}
