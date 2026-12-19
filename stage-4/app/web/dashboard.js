"use strict";

const PAGE_SIZE = 50;
const $ = (id) => document.getElementById(id);

let token = null;     // the token of the last successful open; refresh and filtering keep it
let asOf = "";        // the past day asked for; "" is the fleet as it is now
let shown = null;     // the `asOf` of what is on the page, or null when nothing is
let latest = 0;       // number of the newest read; answers to older ones are ignored

class NotOps extends Error {}
class RefusedDay extends Error {}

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
  if (response.status === 422 && path.includes("as_of=")) {
    // the service says which days it can read
    throw new RefusedDay((await response.json()).error.message.replace(/^as_of is a day/, "Days"));
  }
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
  // its own prefix: an advisory may be named "…-via", and that is its row's test id
  const via = cell("span", "via", `via-${exposure.deployment_id}/${exposure.advisory_id}`,
    exposure.via.length ? exposure.via.join(", ") : "no top-level package");
  via.dataset.none = String(exposure.via.length === 0);
  const badge = cell("span", "badge", id + "-state", state);
  badge.dataset.state = state;
  const status = cell("span", "status", null, "");
  status.append(badge);
  if (exposure.accepted_until !== null) {
    status.append(cell("span", "accepted", `accepted-${exposure.deployment_id}/${exposure.advisory_id}`,
      `accepted until ${exposure.accepted_until}`));
    row.classList.add("is-accepted");
  }
  row.append(
    cell("span", "ids", null, `${exposure.deployment_id} · ${exposure.advisory_id}`),
    cell("strong", "package", id + "-package", `${exposure.ecosystem} ${exposure.package}`),
    cell("span", "version", id + "-version", exposure.version),
    via,
    cell("span", "due", id + "-due", String(exposure.fix_by)),
    status,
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

function showExposures(listed, ecosystem, day) {
  const rows = listed.exposures;
  $("exposures").replaceChildren(...rows.map(exposureRow));
  const where = ecosystem ? ` in ${ecosystem}` : "";
  $("shown").textContent = listed.has_more
    ? `Showing the first ${rows.length}${where}; more ${day ? "were" : "are"} open.`
    : `${rows.length}${where}, by deployment and advisory`;
  $("empty").hidden = rows.length > 0;
  $("empty").textContent = day
    ? `No exposures${where} were open at the end of day ${day}.`
    : `No open exposures${where}.`;
}

/** Say, unmistakably, when the page shows the past. */
function showWhen(day) {
  $("fleet").classList.toggle("is-past", day !== "");
  $("past").hidden = day === "";
  $("past").textContent = day === "" ? ""
    : `Showing the past: the fleet as it stood at the end of day ${day}. This is not the present.`;
  $("now").hidden = day === "";
  $("exposures-title").textContent =
    day === "" ? "Open exposures" : `Exposures open at the end of day ${day}`;
}

/** Remove every part of the fleet from the page. */
function clearFleet() {
  $("fleet").hidden = true;
  $("welcome").hidden = false;
  $("exposures").replaceChildren();
  for (const value of document.querySelectorAll(".summary dd")) value.textContent = "";
  $("shown").textContent = "";
  showWhen("");
  shown = null;
}

function complain(banner, message) {
  $(banner).textContent = message;
  $(banner).hidden = false;
}

function busy(reading) {
  $("progress").hidden = !reading;
  $("fleet").setAttribute("aria-busy", String(reading));
}

/** A day the service will not show: go back to what was there, and say why. */
function refuseDay(withToken, refused, why) {
  token = withToken;      // the token was accepted: only the day was not
  asOf = shown === null || shown === refused ? "" : shown;
  const instead = asOf === "" ? "the fleet as it is now" : `the end of day ${asOf}`;
  read(withToken).then(() => complain("notice",
    `Day ${refused} cannot be shown. ${why}. Showing ${instead}.`));
}

/** Read summary and exposures with `withToken` and show them, unless a newer read began. */
async function read(withToken) {
  const number = ++latest;
  const ecosystem = $("ecosystem").value;
  const day = asOf;
  const past = day ? `&as_of=${encodeURIComponent(day)}` : "";
  const query = `limit=${PAGE_SIZE}` + (ecosystem ? `&ecosystem=${ecosystem}` : "") + past;
  $("error").hidden = true;
  $("notice").hidden = true;
  busy(true);
  try {
    const [summary, listed] = await Promise.all(
      [get("/summary" + past.replace("&", "?"), withToken), get("/exposures?" + query, withToken)]);
    if (number !== latest) return;
    token = withToken;
    shown = day;
    showSummary(summary);
    showWhen(day);
    showExposures(listed, ecosystem, day);
    $("welcome").hidden = true;
    $("fleet").hidden = false;
  } catch (failure) {
    if (number !== latest) return;
    if (failure instanceof NotOps) {
      token = null;
      asOf = "";
      $("asof").value = "";
      clearFleet();
      complain("error", "That is not the ops token. Check it and open the fleet again.");
    } else if (failure instanceof RefusedDay) {
      busy(false);
      refuseDay(withToken, day, failure.message);
      return;
    } else {
      complain("notice", $("fleet").hidden
        ? "Could not read the fleet. Check the service and try again."
        : "Could not refresh. What you see may be out of date.");
    }
  }
  busy(false);
}

/** Ask for another day (or "" for now), keeping the token and the ecosystem. */
function goTo(day) {
  if (day !== "" && !/^[0-9]+$/.test(day)) {
    complain("notice", "A day is a whole number, such as 12. The view below is unchanged.");
    return;
  }
  asOf = day;
  // rows of another day must not stand under the new one while it loads
  $("exposures").replaceChildren();
  $("empty").hidden = true;
  $("shown").textContent = "";
  if (token !== null) read(token);
}

function open() {
  token = null;
  asOf = "";
  $("asof").value = "";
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

$("when").addEventListener("submit", (event) => {
  event.preventDefault();
  goTo($("asof").value.trim());
});

$("now").addEventListener("click", () => {
  $("asof").value = "";
  goTo("");
});

$("ecosystem").addEventListener("change", () => {
  // Rows of another ecosystem must not stand under the new choice while it loads.
  $("exposures").replaceChildren();
  $("empty").hidden = true;
  $("shown").textContent = "";
  if (token !== null) read(token);
});
