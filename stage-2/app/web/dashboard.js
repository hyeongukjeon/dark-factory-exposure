"use strict";

const PAGE_SIZE = 50;
const $ = (id) => document.getElementById(id);

let token = null;     // the token of the last successful open; refresh and filtering keep it
let latest = 0;       // number of the newest read; answers to older ones are ignored

class NotOps extends Error {}

/** A header value that carries `text` as UTF-8 bytes. */
function headerBytes(text) {
  return Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join("");
}

async function get(path, withToken) {
  let request;
  try {
    request = new Request(path, {
      headers: { Authorization: "Bearer " + headerBytes(withToken) },
      cache: "no-store",
    });
  } catch {
    throw new NotOps();   // no header can carry it, so it is nobody's token
  }
  const response = await fetch(request);
  if (response.status === 401 || response.status === 403) throw new NotOps();
  if (!response.ok) throw new Error("the service answered " + response.status);
  // Integers too long for a JavaScript number are kept as the digits sent.
  const text = (await response.text()).replace(/([:[,])(\d{16,})(?=[,}\]])/g, '$1"$2"');
  return JSON.parse(text);
}

function cell(tag, className, testId, text) {
  const element = document.createElement(tag);
  element.className = className;
  if (testId) element.dataset.testid = testId;
  element.textContent = text;
  return element;
}

function exposureRow(exposure) {
  const id = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
  const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
  const row = cell("div", "row", id, "");
  const badge = cell("span", "badge", id + "-state", state);
  badge.dataset.state = state;
  row.append(
    cell("span", "ids", null, `${exposure.deployment_id} · ${exposure.advisory_id}`),
    cell("strong", "package", id + "-package", `${exposure.ecosystem} ${exposure.package}`),
    cell("span", "version", id + "-version", exposure.version),
    cell("span", "due", id + "-due", String(exposure.fix_by)),
    badge,
  );
  return row;
}

function showSummary(summary) {
  for (const name of ["day", "open_exposures", "overdue", "exploited_open", "risk"]) {
    const value = document.querySelector(`[data-testid="summary-${name.replaceAll("_", "-")}"]`);
    value.textContent = String(summary[name]);
    value.parentElement.classList.toggle(
      "alarm", Boolean(value.parentElement.dataset.alarm) && summary[name] > 0);
  }
}

function showExposures(listed, ecosystem) {
  const rows = listed.exposures;
  $("exposures").replaceChildren(...rows.map(exposureRow));
  const where = ecosystem ? ` in ${ecosystem}` : "";
  $("shown").textContent = listed.has_more
    ? `Showing the first ${rows.length}${where}; more are open.`
    : `${rows.length}${where}, by deployment and advisory`;
  $("empty").hidden = rows.length > 0;
  $("empty").textContent = `No open exposures${where}.`;
}

/** Remove every part of the fleet from the page. */
function clearFleet() {
  $("fleet").hidden = true;
  $("welcome").hidden = false;
  $("exposures").replaceChildren();
  for (const value of document.querySelectorAll(".summary dd")) value.textContent = "";
  $("shown").textContent = "";
}

/** Read summary and exposures with `withToken` and show them, unless a newer read began. */
async function read(withToken) {
  const number = ++latest;
  const ecosystem = $("ecosystem").value;
  const query = `limit=${PAGE_SIZE}` + (ecosystem ? `&ecosystem=${ecosystem}` : "");
  $("error").hidden = true;
  $("notice").hidden = true;
  $("progress").hidden = false;
  try {
    const [summary, listed] = await Promise.all(
      [get("/summary", withToken), get("/exposures?" + query, withToken)]);
    if (number !== latest) return;
    token = withToken;
    showSummary(summary);
    showExposures(listed, ecosystem);
    $("welcome").hidden = true;
    $("fleet").hidden = false;
  } catch (failure) {
    if (number !== latest) return;
    if (failure instanceof NotOps) {
      token = null;
      clearFleet();
      $("error").textContent = "That is not the ops token. Check it and open the fleet again.";
      $("error").hidden = false;
    } else {
      $("notice").textContent = $("fleet").hidden
        ? "Could not read the fleet. Check the service and try again."
        : "Could not refresh. What you see may be out of date.";
      $("notice").hidden = false;
    }
  }
  $("progress").hidden = true;
}

function open() {
  token = null;
  clearFleet();
  read($("token").value);
}

$("access").addEventListener("submit", (event) => {
  event.preventDefault();
  open();
});

$("refresh").addEventListener("click", () => {
  if (token === null) open();
  else read(token);
});

$("ecosystem").addEventListener("change", () => {
  // Rows of another ecosystem must not stand under the new choice while it loads.
  $("exposures").replaceChildren();
  $("empty").hidden = true;
  $("shown").textContent = "";
  if (token !== null) read(token);
});
