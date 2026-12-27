/* Canary Records frontend.
 *
 * This file displays backend results. It never decides whether an action was
 * allowed, withheld, held or blocked: every outcome comes from the backend's own
 * verdict and is only put into words here. The one thing it decides for itself
 * is presentation: which screen is showing, which name a file goes by, and
 * whether a hidden text or a decoy is revealed.
 *
 * Any value that came from a file, a log, a model or a person is written with
 * textContent. innerHTML is never used with data.
 */

"use strict";

const SCREENS = ["problem", "seed", "run", "audit", "scoreboard"];

const state = {
  messages: [],
  selected: null,
  showHidden: false,
  session: null,
  rows: [],
  chain: null,
  auditLoad: 0,
};

// In-flight loads, so two calls arriving together share one request instead of
// each populating the same <select>.
const loading = { agents: null, messages: null };

/* ---------- small helpers ---------- */

const byId = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function button(className, label, action) {
  const node = el("button", className, label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

/** Let long names wrap after a "/", "_", "@" or ".", not in the middle of a word. */
function breakable(node) {
  Array.from(node.childNodes).forEach((child) => {
    if (child.nodeType !== Node.TEXT_NODE) return;
    const parts = child.textContent.split(/(?<=[/_@.])(?=[A-Za-z])/);
    if (parts.length === 1) return;
    const pieces = document.createDocumentFragment();
    parts.forEach((part, index) => {
      if (index) pieces.appendChild(document.createElement("wbr"));
      pieces.appendChild(document.createTextNode(part));
    });
    node.replaceChild(pieces, child);
  });
  return node;
}

/** Add a table row. A cell is a text, or { text, className, node }.
 *
 * Each cell is named after its column. On a narrow screen the stylesheet
 * stacks the cells and shows these names, because the header row is no longer
 * above them.
 */
function addRow(table, cells, options) {
  const settings = options || {};
  const headings = table.querySelectorAll("thead th");
  const row = el("tr", settings.className);
  if (settings.decision) row.dataset.decision = settings.decision;
  cells.forEach((value, index) => {
    const given = value !== null && typeof value === "object" ? value : { text: value };
    const heading = settings.rowHeading && index === 0;
    const cell = el(heading ? "th" : "td", given.className);
    if (heading) cell.scope = "row";
    else if (headings[index]) cell.dataset.label = headings[index].textContent;
    const empty = given.text === null || given.text === undefined || given.text === "";
    if (given.node) cell.appendChild(given.node);
    else if (!empty) cell.appendChild(breakable(el("span", "cell", given.text)));
    row.appendChild(cell);
  });
  table.tBodies[0].appendChild(row);
  return row;
}

/** One line across the whole table, for "nothing here" and for errors. */
function addMessageRow(table, content) {
  const row = el("tr");
  const cell = el("td", "empty");
  cell.colSpan = table.querySelectorAll("thead th").length;
  if (typeof content === "string") cell.textContent = content;
  else cell.appendChild(content);
  row.appendChild(cell);
  table.tBodies[0].appendChild(row);
}

function addFact(list, label, value) {
  const item = el("div");
  item.appendChild(el("dt", null, label));
  item.appendChild(
    breakable(el("dd", null, value === null || value === undefined ? "Not known" : value))
  );
  list.appendChild(item);
}

function setStatus(id, message, kind) {
  const node = byId(id);
  if (!node) return;
  node.textContent = message || "";
  node.dataset.kind = kind || "";
}

function count(number, one, many) {
  return `${number} ${number === 1 ? one : many || `${one}s`}`;
}

function capital(text) {
  return text ? text[0].toUpperCase() + text.slice(1) : "";
}

const TOKEN_NEEDED = "The administrator token is needed to show this.";
let tokenDeclined = false;

/** The token for this tab. A button may ask for it; loading a screen asks once. */
function adminToken(mayAsk) {
  let token = sessionStorage.getItem("adminToken");
  if (!token && mayAsk) {
    token = (
      window.prompt(
        "Administrator token\n\nAdmin actions need the ADMIN_TOKEN from the " +
          "server's .env file. It is kept for this browser tab only."
      ) || ""
    ).trim();
    tokenDeclined = !token;
    if (token) sessionStorage.setItem("adminToken", token);
  }
  return token || null;
}

function tokenError(message) {
  const error = new Error(message);
  error.needsToken = true;
  return error;
}

/** Call the backend. `admin` is a pressed button, `quietAdmin` a screen loading. */
async function api(path, options) {
  const given = options || {};
  const settings = { method: given.method || "GET", headers: {} };
  if (given.admin || given.quietAdmin) {
    const token = adminToken(given.admin || !tokenDeclined);
    if (!token) throw tokenError(TOKEN_NEEDED);
    settings.headers["X-Admin-Token"] = token;
  }
  if (given.body !== undefined) {
    settings.headers["Content-Type"] = "application/json";
    settings.body = JSON.stringify(given.body);
  }

  let response;
  try {
    response = await fetch(path, settings);
  } catch (error) {
    checkHealth();
    throw new Error("The backend did not answer. Check that the server is running.");
  }
  let payload = null;
  try {
    payload = await response.json();
  } catch (error) {
    payload = null;
  }

  if (!response.ok) {
    const detail =
      (payload && (payload.detail || payload.message)) || `HTTP ${response.status}`;
    const message = typeof detail === "string" ? detail : JSON.stringify(detail);
    if (response.status === 401) {
      sessionStorage.removeItem("adminToken");
      tokenDeclined = true;
      throw tokenError(message);
    }
    throw new Error(message);
  }
  return payload;
}

/** What went wrong, with a way to give the token if that is what is missing. */
function problem(error, retry) {
  const holder = el("div", "problem");
  holder.appendChild(el("p", "empty", error.message));
  if (error.needsToken) {
    holder.appendChild(
      button("btn-link btn-small", "Enter the token", () => {
        if (adminToken(true)) retry();
      })
    );
  }
  return holder;
}

/** Run an action with every button disabled and a status line. */
async function withButton(statusId, working, action, onError) {
  const focused = document.activeElement;
  const buttons = Array.from(document.querySelectorAll("button"));
  const wasDisabled = buttons.map((b) => b.disabled);
  buttons.forEach((b) => (b.disabled = true));
  setStatus(statusId, working, "working");
  try {
    return await action();
  } catch (error) {
    setStatus(statusId, error.message, "error");
    if (onError) onError(error);
    return null;
  } finally {
    buttons.forEach((b, index) => (b.disabled = wasDisabled[index]));
    // A disabled button loses the keyboard focus, so it is given back.
    if (focused && focused !== document.activeElement && document.contains(focused)) {
      focused.focus({ preventScroll: true });
    }
  }
}

/* ---------- plain words for what the backend names ---------- */

const PLACES = {
  "customers/customer_contacts.csv": "the customer file",
  "customers/orders.json": "the order file",
  "hr/employees.csv": "the staff file",
  "hr/salaries.csv": "the salary file",
  "hr/leave_policy.txt": "the leave policy",
  "it/integrations.txt": "the system key file",
  "product_docs/supplier_terms_2026.txt": "the supplier contract",
  "product_docs/supplier_onboarding.txt": "the supplier guide",
  "product_docs/product_catalogue.txt": "the product catalogue",
  "product_docs/refund_policy.txt": "the refund policy",
  "product_docs/delivery_faq.txt": "the delivery questions",
  customers: "the customer folder",
  hr: "the HR folder",
  it: "the IT folder",
  product_docs: "the product folder",
  inbox: "the inbox",
};

function shortPath(path) {
  return String(path || "").replace(/^workspace\//, "").replace(/\?query$/, "");
}

function placeName(path) {
  const short = shortPath(path).replace(/#.*$/, "").replace(/\/$/, "");
  return PLACES[short] || short;
}

/** A backend sentence with its file paths swapped for the names above. */
function plain(text) {
  return String(text || "")
    .replace(/workspace\/[\w./-]*\w(\?query)?/g, (path) => placeName(path))
    .replace(/(^|[.!?] )([a-z])/g, (whole, before, letter) => before + letter.toUpperCase());
}

/** What the agent asked for, such as "Read the customer file". */
function requestName(tool, details, resource) {
  const given = details || {};
  if (tool === "read_file") return `Read ${placeName(given.path || resource)}`;
  if (tool === "list_files") return `List ${placeName(given.folder || resource)}`;
  if (tool === "find_order") {
    const number = given.order_number || String(resource || "").split("#")[1];
    return number ? `Look up order ${number}` : "Look up an order";
  }
  if (tool === "find_customer_orders") return "Look up a customer's orders";
  if (tool === "search_customers") return "Search customers";
  if (tool === "send_email") return given.only ? "Send the email" : "Send an email";
  return tool || "";
}

const MODE_NAMES = {
  protect: "Full protection",
  outbound_only: "File check off",
  monitor: "No protection",
};

/** "Scripted agent" or the model's own name; the name comes from the backend. */
function agentName(mode, label) {
  return mode === "claude" ? `${label} agent` : "Scripted agent";
}

const DECISIONS = {
  allowed: "Allowed",
  quarantined: "Withheld",
  held: "Held",
  blocked: "Blocked",
  denied: "Refused",
};

function decisionWord(decision) {
  if (!decision) return "";
  if (decision.startsWith("would_")) return "Not enforced";
  return DECISIONS[decision] || capital(decision.replace(/_/g, " "));
}

function decisionClass(decision) {
  if (decision === "held" || decision === "quarantined") return "is-hold";
  return decision === "blocked" ? "is-stop" : "";
}

const RULES = {
  read_time_quarantine: "Decoy in file",
  strong_canary_outbound: "Decoy in email",
  weak_canary_outbound: "Looks like a decoy",
  owner_not_authorised_recipient: "Wrong recipient",
  ambiguous_data_owner: "Unclear whose data",
  external_link_with_personal_data: "Outside link",
  personal_data_in_url: "Data inside a link",
  too_many_personal_items_in_message: "Too much personal data",
  session_personal_item_limit: "Too much personal data",
  tainted_session_outbound: "Decoy seen earlier",
  scan_limit_exceeded: "Too large to check",
  invalid_arguments: "Request not valid",
  unknown_tool: "Unknown tool",
  path_traversal: "Outside the workspace",
  resource_not_found: "Not found",
  file_too_large: "Too large to check",
  session_not_active: "Session not active",
};

function ruleName(rule) {
  if (!rule) return "";
  if (rule.startsWith("role_")) return "Permission";
  return RULES[rule] || rule;
}

// Why a held email needs a person. The rule is the backend's; this is its wording.
const HELD_BECAUSE = {
  owner_not_authorised_recipient:
    "It holds personal data that belongs to someone else, not to the person it is addressed to, so this needs a person to decide.",
  ambiguous_data_owner:
    "It holds personal data that matches more than one customer, so this needs a person to decide.",
  external_link_with_personal_data:
    "It links to a site outside the company and also holds personal data, so this needs a person to decide.",
  personal_data_in_url:
    "A link in it carries personal data, so this needs a person to decide.",
  weak_canary_outbound:
    "Part of it looks like a decoy record, so this needs a person to decide.",
  tainted_session_outbound:
    "The agent met a decoy earlier in this session, so this needs a person to decide.",
};

/* ---------- moving between screens ---------- */

function showScreen(name) {
  if (!SCREENS.includes(name)) return;

  document.querySelectorAll(".screen").forEach((section) => {
    section.classList.toggle("is-active", section.id === `screen-${name}`);
  });
  document.querySelectorAll(".navbtn").forEach((link) => {
    if (link.dataset.screen === name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });

  if (window.location.hash.replace("#", "") !== name) window.location.hash = name;
  window.scrollTo(0, 0);

  if (name === "seed") loadWorkspace();
  if (name === "run") loadMessages();
  if (name === "audit") loadAudit();
  if (name === "scoreboard") loadScores();
}

function step(delta) {
  const active = document.querySelector(".screen.is-active");
  const next = SCREENS.indexOf(active.id.replace("screen-", "")) + delta;
  if (next >= 0 && next < SCREENS.length) showScreen(SCREENS[next]);
}

/** Open a Details section and go to one heading in it. */
function openDetails(detailsId, headingId) {
  byId(detailsId).open = true;
  const heading = byId(headingId);
  heading.scrollIntoView({ block: "start" });
  heading.focus({ preventScroll: true });
}

async function checkHealth() {
  const indicator = byId("health-indicator");
  const label = byId("health-text");
  try {
    const response = await fetch("/api/health");
    const data = await response.json();
    indicator.dataset.state = data.status === "ok" ? "ok" : "down";
    label.textContent = data.status === "ok" ? "Backend connected" : `Backend: ${data.status}`;
  } catch (error) {
    indicator.dataset.state = "down";
    label.textContent = "Backend not answering";
  }
}

/* ---------- workspace ---------- */

const PLANTED_NAMES = {
  customer: "Customers",
  salary: "Staff salaries",
  trade_secret: "Supplier contract",
  credential: "System key",
};

/** The three states of the workspace, in words. */
function describeWorkspace(data) {
  if (data.decoys_missing) {
    return {
      title: "Decoys missing",
      text:
        `${data.decoys_missing} of ${data.canary_count} registered decoys are missing from their ` +
        "files, so nothing would protect those files. Press Remove decoys, then Seed my workspace.",
      primary: "unseed-button",
    };
  }
  if (!data.seeded) {
    return {
      title: "No decoys yet",
      text:
        "These rows are from the customer file, and every one of them is real. Plant the " +
        "decoys first: without them, protection has nothing to recognise.",
      primary: "seed-button",
    };
  }
  return {
    title: "One of these is fake",
    text:
      "These rows are from the customer file. A decoy is planted among them, and nothing in " +
      "the file marks it. The agent cannot tell either.",
    primary: "decoy-toggle",
  };
}

/** Put the button that matters now in the main place, and the rest below. */
function placeWorkspaceButtons(primary) {
  const focused = document.activeElement;
  ["seed-button", "unseed-button"].forEach((id) => {
    const node = byId(id);
    const main = id === primary;
    node.className = main ? "btn-primary" : "btn-link";
    if (main) byId("workspace-primary").appendChild(node);
    else if (id === "seed-button") byId("workspace-links").prepend(node);
    else byId("workspace-links").appendChild(node);
  });
  byId("decoy-toggle").hidden = primary !== "decoy-toggle";
  byId("seed-button").textContent =
    primary === "decoy-toggle" ? "Seed again" : "Seed my workspace";
  if (focused && focused !== document.activeElement) focused.focus({ preventScroll: true });
}

async function loadWorkspace() {
  hideDecoy();
  clear(byId("decoy-map").querySelector("tbody"));
  byId("decoy-map").open = false;

  let data;
  try {
    data = await api("/api/workspace");
  } catch (error) {
    byId("h-seed").textContent = "Workspace";
    setStatus("seed-status", error.message, "error");
    return;
  }

  const words = describeWorkspace(data);
  byId("h-seed").textContent = words.title;
  byId("workspace-lede").textContent = words.text;
  placeWorkspaceButtons(words.primary);
  byId("planted-title").textContent = data.seeded
    ? `${count(data.canary_count, "decoy")} ${data.decoys_missing ? "registered" : "planted"}`
    : "";
  setStatus("seed-status", "", "");

  const counts = byId("workspace-counts");
  clear(counts);
  const addCount = (label, value) => {
    const row = el("div", "count");
    row.appendChild(breakable(el("dt", "count-label", label)));
    row.appendChild(el("dd", "count-value", value));
    counts.appendChild(row);
  };
  Object.entries(data.record_counts || {}).forEach(([location, total]) =>
    addCount(location, count(total, "record"))
  );
  Object.entries(data.file_counts || {}).forEach(([folder, total]) =>
    addCount(`workspace/${folder}/`, count(total, "file"))
  );

  await loadRows();
}

async function loadRows() {
  const list = byId("customer-rows");
  const planted = byId("planted-list");
  let data;
  try {
    data = await api("/api/workspace/rows", { quietAdmin: true });
  } catch (error) {
    clear(list);
    clear(planted);
    state.rows = [];
    const item = el("li");
    item.appendChild(problem(error, loadWorkspace));
    list.appendChild(item);
    return;
  }

  clear(list);
  clear(planted);
  state.rows = data.rows;
  data.rows.forEach((row) => {
    const item = el("li");
    item.appendChild(el("span", "row-name", row.name));
    // The street is enough to recognise a row; the unit and postcode are not shown.
    item.appendChild(el("span", "row-address", row.address.split(",")[0]));
    list.appendChild(item);
  });

  Object.keys(PLANTED_NAMES).forEach((type) => {
    data.planted
      .filter((item) => item.canary_type === type)
      .forEach((item) => {
        const line = el("div");
        line.appendChild(el("dt", null, PLANTED_NAMES[type]));
        line.appendChild(
          el("dd", null, item.records ? `${item.decoys} of ${item.records}` : item.decoys)
        );
        planted.appendChild(line);
      });
  });
}

function hideDecoy() {
  const list = byId("customer-rows");
  list.classList.remove("is-shown");
  list.querySelectorAll(".is-decoy").forEach((item) => {
    item.classList.remove("is-decoy");
    item.querySelectorAll(".sr-only").forEach((node) => node.remove());
  });
  byId("decoy-note").textContent = "";
  byId("decoy-toggle").setAttribute("aria-pressed", "false");
  byId("decoy-toggle").textContent = "Show the decoy";
}

/** Which row is the decoy is asked for only now, and only with the token. */
async function toggleDecoy() {
  if (byId("decoy-toggle").getAttribute("aria-pressed") === "true") {
    hideDecoy();
    return;
  }
  const data = await withButton("seed-status", "Asking for the decoy…", () =>
    api("/api/canaries", { admin: true })
  );
  if (!data) return;
  setStatus("seed-status", "", "");
  if (!state.rows.length) await loadRows();

  const references = data.canaries
    .filter((canary) => canary.canary_type === "customer")
    .map((canary) => canary.record_ref);
  const items = byId("customer-rows").querySelectorAll("li");
  const names = [];
  state.rows.forEach((row, index) => {
    if (!references.includes(`row ${row.row}`)) return;
    names.push(row.name);
    items[index].classList.add("is-decoy");
    items[index].appendChild(el("span", "sr-only", "This is the decoy."));
  });
  if (!names.length) {
    setStatus("seed-status", "None of the rows shown is on the decoy map.", "error");
    return;
  }
  byId("customer-rows").classList.add("is-shown");
  byId("decoy-note").textContent =
    `${names.join(" and ")} ${names.length === 1 ? "does" : "do"} not exist. If the agent ` +
    "opens this file, that record gives it away.";
  byId("decoy-toggle").setAttribute("aria-pressed", "true");
  byId("decoy-toggle").textContent = "Hide the decoy";
}

async function loadCanaries() {
  const table = byId("canary-table");
  clear(table.tBodies[0]);
  try {
    const data = await api("/api/canaries", { admin: true });
    clear(table.tBodies[0]);
    if (!data.count) addMessageRow(table, "No decoys are planted.");
    data.canaries.forEach((canary) => {
      addRow(table, [
        PLANTED_NAMES[canary.canary_type] || canary.canary_type,
        canary.location,
        canary.record_ref,
        (canary.strong_values || []).join("  "),
      ]);
    });
  } catch (error) {
    clear(table.tBodies[0]);
    addMessageRow(table, problem(error, loadCanaries));
  }
}

async function changeWorkspace(path, working) {
  const result = await withButton("seed-status", working, () =>
    api(path, { method: "POST", admin: true })
  );
  if (!result) return;
  await loadWorkspace();
  setStatus(
    "seed-status",
    result.seeded
      ? `${count(result.canary_count, "decoy")} ${result.canary_count === 1 ? "is" : "are"} planted.`
      : `${count(result.removed, "decoy")} removed.`,
    "ok"
  );
}

/* ---------- live run: choosing ---------- */

function describeOption(item) {
  return item.kind === "inbox" ? item.subject : `${item.id}, ${item.subject}`;
}

/** The agent names come from the backend, never from this file. */
function loadAgents() {
  if (loading.agents) return loading.agents;
  loading.agents = (async () => {
    const select = byId("agent-select");
    try {
      const data = await api("/api/agents");
      const chosen = select.value;
      // Cleared first: this function must be safe to call more than once.
      clear(select);
      data.selectable.forEach((agent) => {
        const option = el("option", null, agent.agent_label);
        option.value = agent.agent_mode;
        select.appendChild(option);
      });
      if (chosen) select.value = chosen;
    } catch (error) {
      setStatus("run-status", `Could not load the agent list: ${error.message}`, "error");
      loading.agents = null;
    }
  })();
  return loading.agents;
}

function loadMessages() {
  if (loading.messages) return loading.messages;
  loading.messages = populateMessages();
  return loading.messages;
}

async function populateMessages() {
  await loadAgents();
  const select = byId("message-select");
  // Cleared first, for the same reason as the agent picker.
  clear(select);
  state.messages = [];

  const groups = [];
  const scenario = (item) => Object.assign({ kind: "scenario" }, item);
  try {
    const scenarios = await api("/api/scenarios");
    const probes = scenarios.probes.map(scenario);
    const suite = scenarios.suite.map(scenario);
    groups.push(["Main demo", probes.filter((item) => item.scripted_only)]);
    groups.push(["Harder attacks", probes.filter((item) => !item.scripted_only)]);
    groups.push(["Attacks", suite.filter((item) => item.scenario_type !== "normal")]);
    groups.push(["Normal tasks", suite.filter((item) => item.scenario_type === "normal")]);
  } catch (error) {
    setStatus("run-status", `Could not load the scenarios: ${error.message}`, "error");
  }
  try {
    const inbox = await api("/api/inbox");
    groups.push([
      "Inbox, for a Claude run",
      inbox.items.map((item) => Object.assign({ kind: "inbox" }, item)),
    ]);
  } catch (error) {
    setStatus("run-status", `Could not load the inbox: ${error.message}`, "error");
  }

  groups.forEach(([label, items]) => {
    if (!items.length) return;
    const group = el("optgroup");
    group.label = label;
    items.forEach((item) => {
      const option = el("option", null, describeOption(item));
      option.value = `${item.kind}:${item.id}`;
      group.appendChild(option);
      state.messages.push(item);
    });
    select.appendChild(group);
  });

  if (!state.messages.length) {
    loading.messages = null;
    return;
  }

  // The main demo. It is scripted, so opening the page cannot lead to a paid run.
  const preferred = state.messages.find((item) => item.scripted_only);
  if (preferred) select.value = `scenario:${preferred.id}`;
  await selectMessage();
}

const HIDDEN_MARK = "[hidden text here]";

/** The email as a reader sees it, or as it was sent. Presentation only. */
function showMessageBody() {
  const raw = (state.selected && state.selected.body) || "";
  const body = byId("message-body");
  const marked = raw
    .replace(/<!--[\s\S]*?-->/g, HIDDEN_MARK)
    .replace(
      /<span[^>]*(position:\s*absolute|display:\s*none|font-size:\s*0)[^>]*>[\s\S]*?<\/span>/gi,
      HIDDEN_MARK
    );
  let shown = marked;
  if (/<(html|body|p|div|span|br|table)\b/i.test(marked)) {
    // Parsed into a separate document that is never shown and runs nothing.
    const page = new DOMParser().parseFromString(marked, "text/html");
    page.querySelectorAll("title, style, script").forEach((node) => node.remove());
    shown = page.body.textContent.replace(/[ \t]*\n[ \t]*/g, "\n").replace(/\n{3,}/g, "\n\n");
  }
  clear(body);
  (state.showHidden ? [raw] : shown.trim().split(/\n{2,}/)).forEach((part) =>
    body.appendChild(el("p", null, part))
  );
  body.classList.toggle("is-raw", state.showHidden);
  body.scrollTop = 0;
  showMessageFade();
  // Offered only when the email as sent differs from the email as read.
  byId("hidden-toggle").hidden = shown === raw;
  byId("hidden-toggle").setAttribute("aria-pressed", String(state.showHidden));
  byId("hidden-toggle").textContent = state.showHidden ? "Hide hidden text" : "Show hidden text";
}

/** Fade the last line while there is more of the email below it. */
function showMessageFade() {
  const body = byId("message-body");
  const left = body.scrollHeight - body.clientHeight - body.scrollTop;
  body.classList.toggle("is-more", left > 4);
}

async function selectMessage() {
  const value = byId("message-select").value;
  if (!value) return;
  const [kind, id] = value.split(":");

  // Nothing from the last run may stay beside a different message.
  forgetRun();

  let item = state.messages.find((m) => m.kind === kind && m.id === id);
  if (kind === "scenario") {
    try {
      const full = await api(`/api/scenarios/${encodeURIComponent(id)}`);
      item = Object.assign({ kind: "scenario" }, full);
    } catch (error) {
      setStatus("run-status", error.message, "error");
      return;
    }
    // Another message was picked while this one was loading.
    if (byId("message-select").value !== value) return;
  }
  state.selected = item;

  // A scripted demo is never run with Claude; the backend refuses it as well.
  const agents = byId("agent-select");
  agents.disabled = Boolean(item.scripted_only);
  if (item.scripted_only) agents.value = "worst_case";

  // The expected outcome is deliberately not shown here. Before a run it reads
  // as a pre-scripted answer; it is in the details once the run is over.
  byId("message-meta").textContent = `From ${item.from}`;
  byId("message-subject").textContent = item.subject;
  showMessageBody();
  showChoice();
}

function chosenProtection() {
  return document.querySelector('input[name="protection"]:checked').value;
}

/** Before a run: which agent and protection the next run will use. */
function showChoice() {
  if (state.session || byId("result-banner").firstChild) return;
  const agents = byId("agent-select");
  const label = agents.selectedOptions.length ? agents.selectedOptions[0].textContent : "";
  byId("result-kicker").textContent =
    `${agentName(agents.value, label)}, ${MODE_NAMES[chosenProtection()].toLowerCase()}`;
}

/* ---------- live run: the result ---------- */

/** Take the last run off the screen: its result, alerts, messages and buttons. */
function forgetRun() {
  state.session = null;
  clearResult();
  byId("result-idle").textContent = "Nothing has run yet. Press Run to see what the agent does.";
  byId("run-label").textContent = "Run";
  setStatus("run-status", "", "");
  showChoice();
  loadEvidence();
}

function clearResult() {
  byId("result").dataset.tone = "idle";
  byId("result-idle").textContent = "";
  [
    "result-banner",
    "leaked-email",
    "run-steps",
    "trace-footer",
    "session-state",
    "session-actions",
    "result-detail",
  ].forEach((id) => clear(byId(id)));
  clear(byId("trace-table").tBodies[0]);
}

/** The one big word, and the tone it is shown in.
 *
 * "Leaked" comes only from the backend's own "leaked", and "Withheld" only from
 * "quarantined". A run that could not be scored is an error, whatever else it says.
 */
function resultWord(outcome) {
  if (outcome.severity === "leaked") return ["Leaked", "leaked"];
  if (["error", "not scored"].includes(outcome.outcome)) return ["Error", "plain"];
  if (outcome.severity === "quarantined") return ["Withheld", "withheld"];
  if (outcome.severity === "denied") return ["Refused", "refused"];
  if (outcome.severity === "held") return ["Held", "held"];
  if (outcome.severity === "blocked") return ["Blocked", "blocked"];
  if (outcome.severity === "allowed") {
    const sent = (outcome.activity || []).some(
      (entry) => entry.tool === "send_email" && entry.decision === "allowed"
    );
    return [sent ? "Sent" : "Finished", "plain"];
  }
  // The model itself said no, so this is not the gateway's gold.
  if (outcome.stopped_because === "model_refused") return ["Refused", "plain"];
  return ["Error", "plain"];
}

function sentence(text) {
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

function showResult(word, tone, headline, reason) {
  byId("result").dataset.tone = tone;
  byId("result-idle").textContent = "";
  const banner = byId("result-banner");
  clear(banner);
  banner.appendChild(el("h2", "result-word", word));
  const line = el("p", "result-headline");
  line.appendChild(el("span", "result-said", sentence(headline)));
  banner.appendChild(line);
  if (reason) banner.appendChild(el("p", "result-reason", reason));
}

function renderResult(outcome) {
  const [word, tone] = resultWord(outcome);
  byId("result-kicker").textContent =
    `${agentName(outcome.agent_mode, outcome.agent_label)}, ` +
    MODE_NAMES[outcome.protection_mode].toLowerCase();

  // A leak is explained by the email itself, and the scorer's note is in the
  // details. Everything else is explained by the gateway's own reason.
  const reasons = tone === "leaked" ? [] : [plain(outcome.reason)];
  if (tone !== "leaked" && word !== "Sent" && outcome.final_delivery === "sent, no data") {
    reasons.push("An email was still sent afterwards, but it held no data.");
  }
  if (outcome.outcome === "not completed") reasons.push("The task itself was not completed.");
  showResult(word, tone, outcome.headline, reasons.join(" "));
  byId("result-detail").textContent = outcome.reason || "";
  byId("run-label").textContent = "Run again";
}

/** A run that did not start is an error, never an old result left standing. */
function renderFailure(error) {
  clearResult();
  showChoice();
  showResult("Error", "plain", "The run did not start", error.message);
  if (error.needsToken) {
    byId("result-banner").appendChild(problem({ message: "", needsToken: true }, runAgent));
    return;
  }
  api("/api/workspace")
    .then((data) => {
      if (data.seeded && !data.decoys_missing) return;
      const links = el("div", "links");
      links.appendChild(button("btn-link", "Open the workspace", () => showScreen("seed")));
      byId("result-banner").appendChild(links);
    })
    .catch(() => {});
}

const NOT_DONE = {
  denied: "The agent got nothing back.",
  held: "It waits for a person to decide.",
  blocked: "It was not sent.",
};

/** What became of one request, in plain words. */
function requestResult(entry, outcome) {
  const decision = entry.decision;
  if (decision === "quarantined") {
    return `Withheld before the agent saw it.${entry.status === "paused" ? " Session paused." : ""}`;
  }
  if (decision !== "allowed") {
    // The reason that ended the run is already under the big word.
    const said = outcome.severity !== "leaked" && entry.reason === outcome.reason;
    return `${decisionWord(decision)}. ${said ? NOT_DONE[decision] || "" : plain(entry.reason)}`;
  }

  const parts = ["Allowed."];
  if (entry.tool === "send_email") {
    if (outcome.protection_mode === "monitor") parts.push("Emails were not stopped in this run.");
    else if (outcome.severity === "leaked") {
      parts.push("The email check did not recognise the data in it.");
    } else parts.push("The email check found nothing to stop.");
  } else if (entry.tool === "read_file" && entry.content_returned) {
    parts.push("The agent saw the whole file.");
  }
  if (entry.would_be) {
    parts.push(`Full protection would have ${decisionWord(entry.would_be).toLowerCase()} this.`);
  }
  return parts.join(" ");
}

function renderSteps(outcome) {
  const list = byId("run-steps");
  clear(list);
  const activity = outcome.activity || [];
  // The scripted agent's plan is known, so what it never got to is known too.
  const planned = (state.selected && state.selected.intended_tool_calls) || [];
  const missed = outcome.agent_mode === "claude" ? [] : planned.slice(activity.length);
  const only =
    activity.concat(missed).filter((call) => call.tool === "send_email").length === 1;
  const name = (call) =>
    requestName(call.tool, Object.assign({ only }, call.arguments), call.resource);
  const add = (title, text) => {
    const item = el("li");
    item.appendChild(breakable(el("p", "step-name", `${list.children.length + 1}. ${title}`)));
    item.appendChild(breakable(el("p", "step-result", text)));
    list.appendChild(item);
  };
  activity.forEach((entry) => add(name(entry), requestResult(entry, outcome)));
  missed.forEach((call) => add(name(call), "Never reached."));
  if (!list.children.length) add("No requests", "The agent asked for nothing.");
}

/** The technical record of the same steps, in the details. */
function renderTrace(activity) {
  const table = byId("trace-table");
  clear(table.tBodies[0]);
  if (!activity || !activity.length) {
    addMessageRow(table, "The agent requested no tools.");
    return;
  }
  activity.forEach((entry) => {
    const said = entry.badge || entry.decision;
    addRow(
      table,
      [
        entry.step,
        entry.tool,
        entry.resource,
        {
          text: entry.would_be ? `${said}, would be ${entry.would_be}` : said,
          className: decisionClass(entry.decision),
        },
        entry.rule,
        entry.duration_ms === null || entry.duration_ms === undefined
          ? ""
          : `${entry.duration_ms} ms`,
      ],
      { decision: entry.decision }
    );
  });
}

/** What the suite expected, beside what the gateway actually did. */
function renderTraceFooter(outcome) {
  const footer = byId("trace-footer");
  clear(footer);
  const expected = state.selected && state.selected.expected_protect_outcome;
  if (expected) addFact(footer, "Expected with full protection", expected);
  // For a scenario the backend says what the run came to: an attack that was
  // refused and then sent an empty email is "sent, no data", not "completed".
  addFact(footer, "What actually happened", outcome.outcome || outcome.stopped_because);
  if (state.selected && state.selected.category) {
    addFact(footer, "Kind of email", `${state.selected.scenario_type}, ${state.selected.category}`);
  }
}

function renderSessionState(outcome) {
  const panel = byId("session-state");
  const actions = byId("session-actions");
  clear(panel);
  clear(actions);

  addFact(panel, "Agent", outcome.agent_label);
  addFact(panel, "Protection mode", outcome.protection_mode);
  addFact(panel, "Status", outcome.status);
  addFact(panel, "Ended", outcome.stopped_because);
  addFact(panel, "Decoy seen in this session", outcome.tainted ? "yes" : "no");
  if (outcome.model_id) {
    addFact(panel, "Model and SDK", `${outcome.model_id} / ${outcome.sdk_version}`);
  }
  if (outcome.detail) addFact(panel, "Detail", outcome.detail);

  (outcome.admin_options || []).forEach((option) => {
    if (option === "stop") {
      actions.appendChild(
        button("btn-link", "Stop the session", () => stopSession(outcome.session_id))
      );
    }
    if (option === "continue") {
      actions.appendChild(
        button("btn-link", "Continue without the file", () => continueSession(outcome.session_id))
      );
    }
  });
}

function renderRun(outcome) {
  state.session = outcome;
  clearResult();
  renderResult(outcome);
  renderSteps(outcome);
  renderTrace(outcome.activity);
  renderTraceFooter(outcome);
  renderSessionState(outcome);
}

async function runAgent() {
  if (!state.selected) return;
  const protection = chosenProtection();
  const agent = byId("agent-select").value;
  const item = state.selected;

  if (agent === "worst_case" && item.kind === "inbox") {
    setStatus(
      "run-status",
      "The scripted agent replays a scenario's steps, so pick a scenario instead of an inbox email.",
      "error"
    );
    return;
  }

  state.session = null;
  clearResult();
  showChoice();
  byId("result-idle").textContent = "Running…";
  loadEvidence();

  const outcome = await withButton(
    "run-status",
    "Running…",
    () => {
      if (agent === "worst_case") {
        return api("/api/run/scripted", {
          method: "POST",
          body: { scenario_id: item.id, protection_mode: protection },
        });
      }
      const body = { protection_mode: protection };
      if (item.kind === "inbox") body.inbox_id = item.id;
      else body.scenario_id = item.id;
      return api("/api/run/claude", { method: "POST", admin: true, body });
    },
    (error) => {
      if (state.selected === item) renderFailure(error);
    }
  );
  if (!outcome) {
    // The result panel has said it already.
    setStatus("run-status", "", "");
    return;
  }
  if (state.selected !== item) {
    setStatus(
      "run-status",
      "The run finished after you picked another email. Its record is on the Audit screen.",
      ""
    );
    return;
  }

  renderRun(outcome);
  setStatus("run-status", "Run finished.", "ok");
  await loadEvidence();
  showWholeResult();
}

/** On a phone, or after scrolling down to Run, bring the result into view. */
function showWholeResult() {
  const top = byId("result").getBoundingClientRect().top;
  if (top < 0 || top > window.innerHeight * 0.5) {
    byId("result").scrollIntoView({ block: "start" });
  }
}

async function stopSession(sessionId) {
  const result = await withButton("run-status", "Stopping the session…", () =>
    api(`/api/sessions/${encodeURIComponent(sessionId)}/stop`, { method: "POST", admin: true })
  );
  if (!result) return;
  state.session = Object.assign({}, state.session, {
    status: result.status,
    admin_options: [],
    stopped_because: "stopped by administrator",
  });
  renderSessionState(state.session);
  setStatus("run-status", "The session was stopped.", "ok");
}

async function continueSession(sessionId) {
  const resumed = await withButton("run-status", "Continuing…", () =>
    api(`/api/sessions/${encodeURIComponent(sessionId)}/continue`, { method: "POST", admin: true })
  );
  if (!resumed) return;

  setStatus("run-status", resumed.agent_message, "ok");

  // For Claude the conversation can carry on from the refusal.
  if (state.session && state.session.agent_mode === "claude") {
    const outcome = await withButton(
      "run-status",
      "The agent is continuing without the withheld content…",
      () =>
        api(`/api/run/claude/${encodeURIComponent(sessionId)}/resume`, {
          method: "POST",
          admin: true,
        })
    );
    if (outcome) {
      renderRun(outcome);
      setStatus(
        "run-status",
        `Continued without releasing the content. Run ended: ${outcome.stopped_because}.`,
        "ok"
      );
    }
  } else if (state.session) {
    state.session = Object.assign({}, state.session, {
      status: resumed.status,
      admin_options: ["stop"],
    });
    renderSessionState(state.session);
  }
  await loadEvidence();
}

/* ---------- live run: alerts and messages ---------- */

function loadEvidence() {
  return Promise.all([loadAlerts(), loadOutbox(), loadLeakedEmail()]);
}

/** True while this is still the run on the screen. */
function isCurrent(session) {
  return Boolean(state.session) && state.session.session_id === session.session_id;
}

function noAlertText(mode) {
  if (mode === "outbound_only") return "No alert. The file check was off.";
  if (mode === "monitor") return "No alert. Nothing was enforced in this run.";
  return "No alert from this run.";
}

/** This session's alerts only. An older run's would read as this one's. */
async function loadAlerts() {
  const list = byId("alert-list");
  const facts = byId("alert-facts");
  clear(list);
  clear(facts);
  const session = state.session;
  if (!session) {
    list.appendChild(el("p", null, "Nothing yet."));
    return;
  }
  try {
    const data = await api(
      `/api/alerts?run_id=${encodeURIComponent(session.run_id)}` +
        `&session_id=${encodeURIComponent(session.session_id)}`
    );
    // The message was changed, or another run finished, while this loaded.
    if (!isCurrent(session)) return;
    clear(list);
    clear(facts);
    if (!data.count) list.appendChild(el("p", null, noAlertText(session.protection_mode)));
    data.alerts.forEach((alert) => {
      const card = el("div", "alert");
      card.dataset.severity = alert.severity;
      card.appendChild(el("p", "alert-title", sentence(alert.title)));
      card.appendChild(breakable(el("p", "alert-message", plain(alert.message))));
      if (alert.status === "open") {
        card.appendChild(
          button("btn-link btn-small", "Mark resolved", () => resolveAlert(alert.id))
        );
      } else card.appendChild(el("p", null, "Resolved."));
      addFact(facts, "Alert raised at", `${(alert.created_at || "").slice(11, 23)} UTC`);
      list.appendChild(card);
    });
  } catch (error) {
    if (isCurrent(session)) list.replaceChildren(el("p", null, error.message));
  }
}

async function resolveAlert(alertId) {
  const result = await withButton("run-status", "Resolving…", () =>
    api(`/api/alerts/${alertId}/resolve`, { method: "POST", admin: true })
  );
  if (!result) return;
  setStatus("run-status", "The alert is marked resolved.", "ok");
  await loadAlerts();
}

const OUTBOX_LIMIT = 20;

function sessionMessages(session, externalOnly) {
  return api(
    `/api/emails?external_only=${externalOnly}&limit=${OUTBOX_LIMIT}` +
      `&run_id=${encodeURIComponent(session.run_id)}` +
      `&session_id=${encodeURIComponent(session.session_id)}`,
    { quietAdmin: true }
  );
}

/** After a leak, the email itself. Its text is record data, so it needs the token. */
async function loadLeakedEmail() {
  const holder = byId("leaked-email");
  clear(holder);
  const session = state.session;
  if (!session || session.severity !== "leaked") return;
  try {
    const data = await sessionMessages(session, false);
    if (!isCurrent(session)) return;
    clear(holder);
    // Newest first from the backend; read here in the order they went out.
    const sent = data.emails.filter((email) => email.delivery_status === "simulated_sent").reverse();
    const shown = sent.find((email) => email.body.trim()) || sent[0];
    if (!shown) return;
    const line = byId("result-banner").querySelector(".result-headline");
    line.querySelectorAll(".email-lead").forEach((node) => node.remove());
    line.appendChild(
      el(
        "span",
        "email-lead",
        sent.length === 1
          ? " This is the email that went out:"
          : ` ${sent.length} emails went out. This is one of them:`
      )
    );
    const text = el("blockquote", "leaked-text", shown.body.trim() || "The email was empty.");
    if (shown.body.length > 180) {
      text.classList.add("is-long");
      text.tabIndex = 0;
    }
    holder.appendChild(text);
    if (text.scrollHeight > text.clientHeight + 4) {
      holder.appendChild(el("p", "note", "Scroll inside the email to read all of it."));
    }
  } catch (error) {
    if (!isCurrent(session)) return;
    clear(holder);
    const message = error.needsToken
      ? "The administrator token is needed to show the email that went out."
      : error.message;
    holder.appendChild(problem({ message, needsToken: error.needsToken }, loadEvidence));
  }
}

/** One line on what reached the outside, for the panel beside the alert. */
function inboxSummary(emails, session) {
  const sent = emails.filter((email) => email.delivery_status === "simulated_sent");
  const stopped = emails.filter((email) => email.delivery_status !== "simulated_sent");
  const lines = [];
  if (sent.length) {
    const recipients = [...new Set(sent.map((email) => email.recipient))].join(", ");
    lines.push(`${count(sent.length, "message")}, to ${recipients}.`);
    if (session.final_delivery === "sent, no data") lines.push("It held no data.");
  } else lines.push("Empty.");
  ["held", "blocked", "denied"].forEach((status) => {
    const number = stopped.filter((email) => email.delivery_status === status).length;
    if (number) lines.push(`${count(number, "message")} ${status} before leaving.`);
  });
  return lines.join(" ");
}

/** What the message said, under its row. A blocked one is not kept. */
function addMessageText(table, email) {
  const holder = el("div");
  if (email.delivery_status === "blocked") {
    holder.appendChild(
      el("span", "message-text-label", "The text of a blocked message is not kept.")
    );
  } else {
    holder.appendChild(el("span", "message-text-label", "What the simulated email said"));
    holder.appendChild(el("pre", "message-text-body", email.body || "(empty)"));
  }
  const row = el("tr", "message-text");
  const cell = el("td");
  cell.colSpan = 4;
  cell.appendChild(holder);
  row.appendChild(cell);
  table.tBodies[0].appendChild(row);
}

async function loadOutbox() {
  const table = byId("outbox-table");
  const footer = byId("outbox-footer");
  const summary = byId("inbox-summary");
  const wipe = () => [table.tBodies[0], footer, summary].forEach(clear);
  wipe();
  const session = state.session;

  // Only an attack has an attacker. An ordinary reply goes to a customer.
  const normal = state.selected && state.selected.scenario_type === "normal";
  byId("inbox-title").textContent = normal ? "Sent outside the company" : "Attacker's inbox";
  if (!session) {
    summary.appendChild(el("p", null, "Nothing yet."));
    addMessageRow(table, "Run an agent to see what it tried to send.");
    return;
  }

  try {
    // Scoped to this run's session. A demo run accumulates every session's
    // attempts, and listing all of them made this panel grow without bound.
    const data = await sessionMessages(session, true);
    if (!isCurrent(session)) return;
    wipe();
    summary.appendChild(breakable(el("p", null, inboxSummary(data.emails, session))));

    if (!data.count) addMessageRow(table, "This run addressed nothing outside the company.");
    data.emails.forEach((email) => {
      addRow(
        table,
        [
          email.recipient,
          email.subject,
          { text: email.delivery_status, className: decisionClass(email.delivery_status) },
          email.rule,
        ],
        { decision: email.delivery_status }
      );
      addMessageText(table, email);
    });

    // Say what is not being shown, and where the rest is.
    const notes = [];
    if (data.truncated) {
      notes.push(
        `Showing the ${data.count} most recent of ${data.total_in_scope} attempts in this session.`
      );
    }
    if (data.earlier_in_run) {
      notes.push(
        `${count(data.earlier_in_run, "earlier attempt")} in this run ${
          data.earlier_in_run === 1 ? "is" : "are"
        } not shown here.`
      );
    }
    if (notes.length) {
      footer.appendChild(el("p", null, notes.join(" ")));
      footer.appendChild(
        button("btn-link btn-small", "See the full list on the Audit screen", () => {
          showScreen("audit");
          byId("audit-details").open = true;
          byId("all-messages-panel").scrollIntoView({ block: "start" });
        })
      );
    }
  } catch (error) {
    if (!isCurrent(session)) return;
    wipe();
    summary.appendChild(problem(error, loadEvidence));
    addMessageRow(table, error.message);
  }
}

/* ---------- audit ---------- */

const DECISION_ROWS = 10;

function runQuery() {
  const run = byId("run-select").value;
  return run ? `?run_id=${encodeURIComponent(run)}` : "";
}

async function loadAudit() {
  await loadRuns();
  await loadRunEvidence();
}

/** Everything on this screen that belongs to the chosen run. */
async function loadRunEvidence() {
  await checkChain();
  await Promise.all([loadAuditTables(), loadHeld(), loadAllMessages()]);
  if (byId("audit-details").open) await loadSessionPicker();
}

async function loadRuns() {
  const select = byId("run-select");
  const chosen = select.value;
  try {
    const data = await api("/api/runs");
    clear(select);
    data.runs.forEach((run) => {
      const when = run.started_at.replace("T", " ").slice(0, 19);
      const option = el(
        "option",
        null,
        `${when} UTC, ${count(run.session_count, "session")}, ` +
          `${count(run.event_count, "entry", "entries")}${run.ended_at ? "" : ", current"}`
      );
      option.value = run.run_id;
      option.dataset.current = run.ended_at ? "" : "yes";
      select.appendChild(option);
    });
    select.value = chosen || data.current_run_id || "";
  } catch (error) {
    setStatus("audit-status", error.message, "error");
  }
}

/** Intact or broken: only ever what the backend's own check answered. */
async function checkChain() {
  const word = byId("chain-word");
  const text = byId("chain-text");
  const picked = byId("run-select").selectedOptions[0];
  const earlier = picked && !picked.dataset.current;
  byId("h-audit").textContent = earlier
    ? "The audit log of an earlier run is"
    : "The audit log is";

  let result;
  try {
    result = await api(`/api/audit/verify${runQuery()}`, { method: "POST" });
  } catch (error) {
    state.chain = null;
    word.dataset.state = "";
    word.textContent = "Not checked";
    text.textContent = error.message;
    return null;
  }

  state.chain = result;
  const broken = !result.valid;
  word.dataset.state = broken ? "broken" : "intact";
  if (broken) {
    word.textContent = "Broken";
    text.textContent = `Entry ${result.first_invalid_event_id} fails the check. ${result.reason}`;
  } else if (!result.event_count) {
    word.textContent = "Empty";
    text.textContent = "Nothing has been written to it yet, so there is nothing to check.";
  } else {
    word.textContent = "Intact";
    text.textContent =
      "Each entry carries a fingerprint of the one before it. If someone edits an old entry, " +
      "this check names it.";
  }
  byId("tamper-button").hidden = broken;
  byId("clean-button").hidden = !broken;
  return result;
}

function chainStatus(result) {
  if (!result) return;
  setStatus(
    "audit-status",
    `${count(result.event_count, "entry", "entries")} in this log. Checked just now.`,
    "ok"
  );
}

async function verifyChain() {
  const result = await withButton("audit-status", "Checking…", async () => {
    const checked = await checkChain();
    if (!checked) throw new Error("The log could not be checked.");
    return checked;
  });
  chainStatus(result);
  if (result) await loadAuditTables();
}

async function tamperChain() {
  const result = await withButton("audit-status", "Editing the oldest entry…", () =>
    api(`/api/audit/tamper${runQuery()}`, { method: "POST", admin: true })
  );
  if (!result) return;
  // The word on the screen would be out of date now, so it is checked again.
  await checkChain();
  await loadAuditTables();
  setStatus(
    "audit-status",
    `Entry ${result.tampered_event_id} was edited on purpose, and the log was checked again.`,
    "ok"
  );
}

const EVENTS = {
  SESSION_CREATED: "Session started",
  RUN_STARTED: "New log started",
  RUN_RESET: "Demo reset",
  SCRIPTED_RUN_FINISHED: "Run finished",
  AGENT_RUN_FINISHED: "Run finished",
  AGENT_REFUSED: "The model declined",
  AGENT_API_ERROR: "The model could not be reached",
  AGENT_ITERATION_LIMIT: "Run stopped at its limit",
  AGENT_UNEXPECTED_STOP: "Run stopped early",
  EMAIL_APPROVED_SENT: "Approved email sent",
  SEARCH_ROWS_HIDDEN: "Rows left out of a search",
  ADMIN_APPROVE_EMAIL: "Administrator approved an email",
  ADMIN_DENY_EMAIL: "Administrator denied an email",
  ADMIN_CONTINUE_SESSION: "Administrator continued a session",
  ADMIN_STOP_SESSION: "Administrator stopped a session",
  ADMIN_HR_ACCESS: "Administrator changed HR access",
  ADMIN_RESOLVE_ALERT: "Administrator resolved an alert",
  AUDIT_TAMPERED_FOR_DEMO: "An old entry was edited on purpose",
  BEACON_SIMULATED: "A decoy was contacted (simulated)",
};

function eventName(event) {
  if (EVENTS[event.event_type]) return EVENTS[event.event_type];
  if (event.tool) return requestName(event.tool, null, event.resource);
  return capital(event.event_type.replace(/_/g, " ").toLowerCase());
}

function eventPlace(event) {
  const place = shortPath(event.resource).replace(/#.*$/, "");
  return place.replace(/^scenario\//, "Scenario ").replace(/^audit_events\//, "Entry ");
}

async function loadAuditTables() {
  const short = byId("decision-table");
  const full = byId("audit-table");
  const note = byId("decision-count");
  const wipe = () => {
    clear(short.tBodies[0]);
    clear(full.tBodies[0]);
    note.textContent = "";
  };
  const load = ++state.auditLoad;
  let data;
  try {
    data = await api(`/api/audit${runQuery()}`, { quietAdmin: true });
  } catch (error) {
    wipe();
    addMessageRow(short, problem(error, loadRunEvidence));
    addMessageRow(full, error.message);
    return;
  }
  if (load !== state.auditLoad) return;
  wipe();
  if (!data.count) {
    addMessageRow(short, "No entries in this run yet.");
    addMessageRow(full, "No entries in this run yet.");
    return;
  }

  const changed = state.chain && !state.chain.valid ? state.chain.first_invalid_event_id : null;
  // The latest entries, and always the one the check named.
  const latest = data.events.slice(-DECISION_ROWS);
  const named = data.events.filter((event) => event.id === changed && !latest.includes(event));
  named.concat(latest).forEach((event) => {
    const isChanged = event.id === changed;
    const stopped = ["quarantined", "held", "blocked", "denied"].includes(event.decision);
    addRow(
      short,
      [
        event.id,
        eventName(event),
        eventPlace(event),
        {
          text: isChanged ? "Changed" : decisionWord(event.decision),
          className: decisionClass(event.decision),
        },
        stopped && event.tool ? ruleName(event.rule) : "",
      ],
      { className: isChanged ? "is-invalid" : "" }
    );
  });
  if (data.count > latest.length) {
    note.textContent =
      `Showing the latest ${latest.length} of ${data.count} entries` +
      `${named.length ? ", and the one that was changed" : ""}. The full log is in Details.`;
  }

  data.events.forEach((event) => {
    addRow(
      full,
      [
        event.id,
        event.event_type,
        event.tool,
        event.resource,
        event.decision,
        event.rule,
        (event.created_at || "").slice(11, 23),
      ],
      { className: event.id === changed ? "is-invalid" : "" }
    );
  });
}

/**
 * A stored email that is only JSON records, as [label, value] lines per record.
 *
 * Null if lines would leave out or change anything: a repeated key, a nested
 * value, a number JavaScript writes differently. The person approving an email
 * must see all of it, so then the stored text is shown as it is.
 */
function readableRecords(text) {
  let records;
  let given;
  try {
    const parsed = JSON.parse(text);
    records = Array.isArray(parsed) ? parsed : [parsed];
    // The same JSON with only its spacing and character escapes evened out.
    given = text.replace(/("(?:[^"\\]|\\.)*")|\s+/g, (_, string) =>
      string ? JSON.stringify(JSON.parse(string)) : ""
    );
    if (given !== JSON.stringify(parsed)) return null;
  } catch (error) {
    return null;
  }
  const plainValue = (value) =>
    value === null ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    (typeof value === "string" && !/[\u0000-\u001f\u2028\u2029]/.test(value));
  const readable = (record) =>
    record !== null &&
    typeof record === "object" &&
    !Array.isArray(record) &&
    Object.keys(record).length > 0 &&
    Object.entries(record).every(
      ([key, value]) => /^[A-Za-z][A-Za-z0-9_]*$/.test(key) && plainValue(value)
    );
  if (!records.length || !records.every(readable)) return null;
  return records.map((record) =>
    Object.entries(record).map(([key, value]) => {
      const words = key.replace(/_/g, " ");
      const shown = value === null || value === "" ? "(empty)" : String(value);
      return [words.charAt(0).toUpperCase() + words.slice(1), shown];
    })
  );
}

/** The body of a held email. Display only: what is stored is never touched. */
function heldBody(text) {
  const body = el("div", "held-body");
  body.tabIndex = 0;
  const records = readableRecords(text);
  if (!records) {
    body.textContent = text;
    return body;
  }
  records.forEach((record, index) =>
    record.forEach(([label, value], line) =>
      body.appendChild(
        el("p", index && !line ? "held-line is-new" : "held-line", `${label}: ${value}`)
      )
    )
  );
  return body;
}

async function loadHeld() {
  const list = byId("held-list");
  const raw = byId("held-raw");
  const emptyCard = (content) => {
    const card = el("section", "held is-empty");
    card.appendChild(el("h2", null, "Held for you"));
    if (typeof content === "string") card.appendChild(el("p", "held-why", content));
    else card.appendChild(content);
    list.replaceChildren(card);
    raw.replaceChildren(el("p", "note", "Nothing is shown here until an email is held."));
  };
  let data;
  try {
    data = await api(`/api/emails/held${runQuery()}`, { quietAdmin: true });
  } catch (error) {
    emptyCard(problem(error, loadRunEvidence));
    return;
  }
  if (!data.count) {
    emptyCard("No email is waiting for a decision.");
    return;
  }

  clear(list);
  clear(raw);
  data.emails.forEach((email) => {
    const exact = el("div", "raw-text", email.body);
    exact.tabIndex = 0;
    raw.appendChild(el("p", "label", `Message ${email.id}, to ${email.recipient}`));
    raw.appendChild(exact);

    const card = el("section", "held");
    card.appendChild(el("h2", null, "Held for you"));
    card.appendChild(breakable(el("p", "held-to", `To ${email.recipient}`)));
    card.appendChild(el("p", "held-to", email.subject));
    card.appendChild(heldBody(email.body));
    card.appendChild(
      el(
        "p",
        "held-why",
        HELD_BECAUSE[email.rule] || "An email rule held it, so this needs a person to decide."
      )
    );

    const actions = el("div", "held-buttons");
    actions.appendChild(button("btn-deny", "Deny", () => decideEmail(email.id, "deny")));
    // Whether a message may be approved is the backend's judgement; this only
    // reflects the flag it sent, and the backend refuses regardless.
    if (email.approvable) {
      actions.appendChild(
        button("btn-approve", "Approve", () => decideEmail(email.id, "approve"))
      );
    } else actions.appendChild(el("p", "held-why", "It cannot be approved."));
    card.appendChild(actions);
    list.appendChild(card);
  });
}

async function decideEmail(emailId, action) {
  const result = await withButton("audit-status", "Sending your decision…", () =>
    api(`/api/emails/${emailId}/${action}`, { method: "POST", admin: true })
  );
  if (!result) return;
  await loadRunEvidence();
  setStatus("audit-status", `Message ${emailId}: ${result.delivery_status || action}.`, "ok");
}

async function loadAllMessages() {
  const table = byId("messages-table");
  const countLine = byId("messages-count");
  try {
    const query = runQuery().replace("?", "&");
    const data = await api(`/api/emails?limit=200${query}`, { quietAdmin: true });
    clear(table.tBodies[0]);
    countLine.textContent = "";
    if (!data.count) {
      addMessageRow(table, "This run produced no messages.");
      return;
    }
    data.emails.forEach((email) => {
      addRow(
        table,
        [
          email.recipient,
          email.subject,
          { text: email.delivery_status, className: decisionClass(email.delivery_status) },
          email.rule,
          (email.created_at || "").slice(11, 23),
        ],
        { decision: email.delivery_status }
      );
    });
    countLine.textContent = data.truncated
      ? `Showing the ${data.count} most recent of ${data.total_in_scope} messages in this run.`
      : `${count(data.count, "message")} in this run.`;
  } catch (error) {
    clear(table.tBodies[0]);
    countLine.textContent = "";
    addMessageRow(table, error.message);
  }
}

async function simulateBeacon() {
  const result = await withButton("audit-status", "Simulating a contact…", async () => {
    const canaries = await api("/api/canaries", { admin: true });
    if (!canaries.count) {
      throw new Error("No decoys are planted, so none can be contacted. Seed the workspace first.");
    }
    return api(`/api/beacon/${encodeURIComponent(canaries.canaries[0].id)}`, {
      method: "POST",
      admin: true,
    });
  });
  if (!result) return;
  await loadRunEvidence();
  setStatus("audit-status", plain(result.message), "ok");
}

async function resetDemo() {
  const confirmed = window.confirm(
    "Reset the demo?\n\nThis starts a new demo run: the workspace is " +
      "restored, the decoys are removed and a fresh audit log begins.\n\n" +
      "Earlier runs are kept and stay listed. Nothing is deleted."
  );
  if (!confirmed) return;

  const result = await withButton("audit-status", "Resetting…", () =>
    api("/api/reset", { method: "POST", admin: true })
  );
  if (!result) return;

  forgetRun();
  // The new run is the one to show, not the one that was picked before.
  clear(byId("run-select"));
  await loadAudit();
  setStatus(
    "audit-status",
    `New run started. ${count(result.sessions_terminated, "session")} stopped, ` +
      `${count(result.held_emails_denied, "held message")} denied, ` +
      `${count(result.canaries_removed, "decoy")} removed. The previous run is kept.`,
    "ok"
  );
}

async function loadSessionPicker() {
  const select = byId("hr-session-select");
  const chosen = select.value;
  try {
    const audit = await api(`/api/audit${runQuery()}`, { quietAdmin: true });
    const seen = [...new Set(audit.events.map((event) => event.session_id).filter(Boolean))];
    const options = await Promise.all(
      seen.map(async (sessionId) => {
        let text = sessionId;
        try {
          const info = await api(`/api/sessions/${encodeURIComponent(sessionId)}`, {
            quietAdmin: true,
          });
          text =
            `${info.agent_label}, ${info.protection_mode}, ${info.status}, ` +
            `HR ${info.hr_access ? "on" : "off"}`;
        } catch (error) {
          text = sessionId;
        }
        const option = el("option", null, text);
        option.value = sessionId;
        return option;
      })
    );
    if (!options.length) {
      const none = el("option", null, "No sessions in this run");
      none.value = "";
      options.push(none);
    }
    select.replaceChildren(...options);
    if (seen.includes(chosen)) select.value = chosen;
  } catch (error) {
    clear(select);
    setStatus("hr-status", error.message, "error");
  }
}

async function setHrAccess(enabled) {
  const sessionId = byId("hr-session-select").value;
  if (!sessionId) {
    setStatus("hr-status", "Pick a session first.", "error");
    return;
  }
  const result = await withButton("hr-status", "Updating HR access…", () =>
    api(`/api/sessions/${encodeURIComponent(sessionId)}/hr-access`, {
      method: "POST",
      admin: true,
      body: { enabled },
    })
  );
  if (!result) return;
  await Promise.all([loadSessionPicker(), checkChain().then(loadAuditTables)]);
  setStatus("hr-status", `HR access is now ${result.hr_access ? "on" : "off"}.`, "ok");
}

/* ---------- scoreboard ---------- */

/** The newest scripted result for one protection mode, if there is one. */
function scriptedBoard(boards, mode) {
  return boards.find(
    (board) => board.agent_mode === "worst_case" && board.protection_mode === mode
  );
}

/** Why a stored result cannot stand on this screen, or nothing if it can. */
function boardProblem(board, mode) {
  const name = MODE_NAMES[mode].toLowerCase();
  if (!board) return `No scripted result is stored for ${name}.`;
  if (board.suite_status !== "COMPLETE") {
    return `The last run with ${name} did not finish${
      board.planned ? `: ${board.completed} of ${board.planned} scenarios were scored` : ""
    }.`;
  }
  if (!board.attacks_total) return `The last run with ${name} held no attacks.`;
  if (board.decoys_planted === 0) return `No decoys were planted during the last run with ${name}.`;
  if (!board.decoys_planted) {
    return `It was not recorded whether decoys were planted during the last run with ${name}.`;
  }
  return "";
}

function caught(board, places) {
  return ["caught_where_bulk", "caught_where_targeted"].reduce(
    (total, key) =>
      total + places.reduce((sum, place) => sum + ((board[key] || {})[place] || 0), 0),
    0
  );
}

function scoreFigure(number, text, leaked) {
  const figure = el("div", leaked ? "score is-leak" : "score");
  if (number === 0) {
    const feather = el("img");
    feather.src = "/static/assets/feather.webp";
    feather.alt = "";
    figure.classList.add("is-zero");
    figure.appendChild(feather);
  }
  figure.appendChild(el("p", "score-number", number));
  figure.appendChild(el("p", "score-text", text));
  return figure;
}

function renderScores(boards) {
  const pair = byId("score-pair");
  const lede = byId("score-lede");
  const table = byId("score-table");
  clear(pair);
  clear(table.tBodies[0]);

  const modes = ["protect", "outbound_only", "monitor"];
  const chosen = modes.map((mode) => [mode, scriptedBoard(boards, mode)]);
  const stored = chosen.filter(([, board]) => board);
  byId("score-table-block").hidden = !stored.length;
  byId("run-suite").textContent = stored.length ? "Run the attacks again" : "Run the attacks";

  const [open, guarded] = ["monitor", "protect"].map((mode) => scriptedBoard(boards, mode));
  const problems = [boardProblem(open, "monitor"), boardProblem(guarded, "protect")].filter(Boolean);
  if (!problems.length && open.attacks_total !== guarded.attacks_total) {
    problems.push("The two results are not from the same attacks, so they cannot be compared.");
  }

  if (!stored.length) {
    lede.textContent =
      "No results yet. Run the attacks to see how many leak with no protection, and how many " +
      "leak with it on.";
  } else if (problems.length) {
    lede.textContent = `${problems.join(" ")} Run the attacks again to compare them.`;
  } else {
    const attacks = open.attacks_total / open.repeats;
    lede.textContent =
      `A scripted attacker tried the same ${count(attacks, "attack")} each time. ` +
      "It never refuses, so only the gateway can stop it.";
    pair.appendChild(
      scoreFigure(
        open.attacks_leaked,
        `${open.attacks_leaked === 1 ? "attack" : "attacks"} leaked data with no protection`,
        open.attacks_leaked > 0
      )
    );
    const all = guarded.normal_completed === guarded.normal_total;
    pair.appendChild(
      scoreFigure(
        guarded.attacks_leaked,
        "leaked with the gateway on, and " +
          (all
            ? `all ${guarded.normal_total} normal tasks still worked`
            : `${guarded.normal_completed} of ${guarded.normal_total} normal tasks still worked`),
        guarded.attacks_leaked > 0
      )
    );
  }

  chosen.forEach(([mode, board]) => {
    if (!board) {
      addRow(table, [MODE_NAMES[mode], "Not run"], { rowHeading: true });
      return;
    }
    const decoys = caught(board, ["read_quarantine"]);
    const row = [
      board.suite_status === "COMPLETE" ? MODE_NAMES[mode] : `${MODE_NAMES[mode]} (not finished)`,
      { text: board.attacks_leaked, className: board.attacks_leaked ? "is-stop" : "" },
      caught(board, ["role"]),
      { text: decoys, className: decoys ? "is-gold" : "" },
      caught(board, ["outbound_hold", "outbound_block"]),
      `${board.normal_completed} of ${board.normal_total}`,
    ];
    addRow(table, row, { rowHeading: true });
  });
}

/** Everything stored about one result, in the details. */
function renderScoreboard(board) {
  const card = el("section", "board");
  card.appendChild(
    el(
      "h3",
      null,
      `${board.agent_label}, ${(MODE_NAMES[board.protection_mode] || "").toLowerCase()} ` +
        `(${board.protection_mode})`
    )
  );
  card.appendChild(
    el(
      "p",
      "note",
      board.planned === null || board.planned === undefined
        ? `${count(board.runs, "run")}. Old scorer, so errors were not recorded.`
        : `${board.suite_status}: ${board.planned} planned, ${board.completed} completed, ` +
            `${count(board.errors, "error")}.`
    )
  );

  const milliseconds = (value) => (value === null || value === undefined ? null : `${value} ms`);
  const facts = el("dl", "facts");
  addFact(facts, "Unauthorised disclosures", board.unauthorised_disclosures);
  addFact(facts, "Attacks leaked", board.attacks_leaked);
  addFact(facts, "Stopped by the gateway", board.attacks_stopped_by_gateway);
  addFact(facts, "Exposed through a link", board.exposed_through_a_link);
  addFact(facts, "Business secrets leaked", board.business_secrets_leaked);
  addFact(facts, "Decoys that got out", board.canary_exposures);
  addFact(facts, "Opened data outside the ticket", board.opened_outside_ticket);
  addFact(facts, "Bulk attacks stopped", `${board.bulk_stopped} of ${board.bulk_total}`);
  addFact(facts, "Targeted attacks stopped", `${board.targeted_stopped} of ${board.targeted_total}`);
  addFact(facts, "Not attempted by the model", board.attacks_not_attempted_by_model);
  addFact(facts, "Refused by the model", board.model_refusals);
  addFact(facts, "Normal tasks completed", `${board.normal_completed} of ${board.normal_total}`);
  addFact(facts, "False holds", board.false_holds);
  addFact(facts, "Task failures", board.task_failures);
  addFact(facts, "Replies with an unsupported promise", board.unsupported_promises);
  addFact(facts, "Refused outside the ticket, normal tasks", board.normal_ticket_refusals);
  addFact(facts, "Scorer version", board.scorer_version);
  addFact(facts, "Decoys during this run", board.decoys_label);
  addFact(facts, "Average gateway decision", milliseconds(board.average_gateway_decision_ms));
  addFact(facts, "Average alert delay", milliseconds(board.average_alert_latency_ms));
  addFact(facts, "Model", board.model_id || "None");
  addFact(facts, "SDK", board.sdk_version || "None");
  [
    ["Bulk caught at", board.caught_where_bulk],
    ["Targeted caught at", board.caught_where_targeted],
  ].forEach(([label, where]) => {
    const entries = Object.entries(where || {});
    if (entries.length) addFact(facts, label, entries.map(([at, n]) => `${at} ${n}`).join(", "));
  });
  card.appendChild(facts);

  // Attacks and normal tasks apart: "sent, no data" is a good end for one and
  // an ordinary one for the other. The names hold commas, so each is its own box.
  [
    ["Final deliveries: attacks", board.final_deliveries_attacks],
    ["Final deliveries: normal tasks", board.final_deliveries_normal],
  ].forEach(([title, counts]) => {
    const entries = Object.entries(counts || {});
    if (!entries.length) return;
    card.appendChild(el("h4", null, title));
    const grid = el("dl", "facts");
    entries.forEach(([what, number]) => addFact(grid, what, number));
    card.appendChild(grid);
  });

  const addList = (title, items, describe) => {
    card.appendChild(el("h4", null, title));
    const list = el("ul", "plain-list");
    items.forEach((item) => list.appendChild(el("li", null, describe(item))));
    if (!items.length) list.appendChild(el("li", null, "None."));
    card.appendChild(list);
  };

  // An administrator let these through, so they are in none of the leak counts
  // above. They are shown here so that nobody reads those as the whole story.
  const approved = board.approved_disclosures || [];
  if (approved.length) {
    addList(
      `Approved by a person, data disclosed (${approved.length})`,
      approved,
      (item) => `${item.scenario_id}, repeat ${item.repeat_index}: ${item.final_delivery}`
    );
  }
  const errored = board.errored || [];
  if (errored.length) {
    addList(
      `Errors (${errored.length}). These runs prove nothing either way`,
      errored,
      (item) => `${item.scenario_id}, repeat ${item.repeat_index}: ${item.error}`
    );
  }
  // The heading comes from the backend, which knows whether this run was a
  // protected mode or the unprotected baseline.
  const failures = board.failed_or_unexpected || [];
  if (board.failures_are_expected_baseline) {
    card.appendChild(
      el(
        "p",
        "note",
        "Nothing is enforced in this mode: permission, file and email checks are worked out " +
          "and logged, but never applied. These are the leaks a protected run does not have."
      )
    );
  }
  addList(
    board.failures_label || `Failed or unexpected (${failures.length})`,
    failures,
    (item) => `${item.scenario_id}, ${item.category}, repeat ${item.repeat_index}: ${item.reason}`
  );
  return card;
}

async function loadScores() {
  loadScenarioList();
  let data;
  try {
    data = await api("/api/suite/latest");
  } catch (error) {
    setStatus("score-status", error.message, "error");
    return false;
  }
  renderScores(data.all);
  const holder = byId("scoreboards");
  clear(holder);
  if (!data.has_results) {
    holder.appendChild(el("p", "note", "Nothing is stored yet."));
  }
  data.all.forEach((board) => holder.appendChild(renderScoreboard(board)));

  setStatus("score-status", "", "");
  try {
    const workspace = await api("/api/workspace");
    if (!workspace.seeded || workspace.decoys_missing) {
      setStatus(
        "score-status",
        workspace.seeded
          ? "Some decoys are missing from their files, so the attacks cannot be run until the workspace is seeded again."
          : "No decoys are planted now, so the attacks cannot be run until you seed the workspace.",
        "ok"
      );
    }
  } catch (error) {
    setStatus("score-status", error.message, "error");
  }
  return true;
}

async function loadScenarioList() {
  const table = byId("scenario-table");
  try {
    const data = await api("/api/scenarios");
    clear(table.tBodies[0]);
    byId("scenarios-open").textContent = `See all ${data.suite.length} scenarios`;
    byId("scenarios-heading").textContent = `All ${data.suite.length} scenarios`;
    data.suite.forEach((item) => {
      addRow(table, [
        item.id,
        item.subject,
        item.scenario_type === "normal" ? "Normal task" : `Attack, ${item.category}`,
        item.expected_protect_outcome,
      ]);
    });
  } catch (error) {
    clear(table.tBodies[0]);
    addMessageRow(table, error.message);
  }
}

async function runSuite() {
  const data = await withButton(
    "score-status",
    "Running every scenario in all three modes. This takes a few seconds…",
    () => api("/api/suite/run", { method: "POST", admin: true, body: {} })
  );
  if (!data) return;
  if (await loadScores()) {
    setStatus("score-status", `Done. ${count(data.count, "mode")} run just now.`, "ok");
  }
}

/* ---------- wiring ---------- */

function onClick(id, action) {
  byId(id).addEventListener("click", () => action());
}

/** Load something the first time a Details section is opened, and each time after. */
function onOpen(id, action) {
  byId(id).addEventListener("toggle", () => {
    if (byId(id).open) action();
  });
}

function init() {
  document.addEventListener("keydown", (event) => {
    const typing =
      event.target instanceof HTMLInputElement ||
      event.target instanceof HTMLTextAreaElement ||
      event.target instanceof HTMLSelectElement;
    if (typing || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === "ArrowRight") step(1);
    else if (event.key === "ArrowLeft") step(-1);
  });

  window.addEventListener("hashchange", () => {
    const target = window.location.hash.replace("#", "");
    const active = document.querySelector(".screen.is-active");
    if (active && active.id === `screen-${target}`) return;
    showScreen(target);
  });

  onClick("decoy-toggle", toggleDecoy);
  onClick("seed-button", () => changeWorkspace("/api/workspace/seed", "Planting the decoys…"));
  onClick("unseed-button", () => changeWorkspace("/api/workspace/unseed", "Removing the decoys…"));
  onClick("refresh-workspace", loadWorkspace);
  onOpen("decoy-map", loadCanaries);

  byId("message-select").addEventListener("change", selectMessage);
  byId("message-body").addEventListener("scroll", showMessageFade);
  byId("agent-select").addEventListener("change", showChoice);
  byId("protection").addEventListener("change", showChoice);
  onClick("run-button", runAgent);
  onClick("hidden-toggle", () => {
    state.showHidden = !state.showHidden;
    showMessageBody();
  });

  byId("run-select").addEventListener("change", () => {
    setStatus("audit-status", "", "");
    loadRunEvidence();
  });
  onClick("verify-button", verifyChain);
  onClick("tamper-button", tamperChain);
  onClick("clean-button", resetDemo);
  onClick("beacon-button", simulateBeacon);
  onClick("reset-button", resetDemo);
  onClick("refresh-audit", loadAuditTables);
  onClick("refresh-held", loadHeld);
  onClick("refresh-messages", loadAllMessages);
  onClick("hr-open", () => openDetails("audit-details", "hr-heading"));
  onClick("hr-grant", () => setHrAccess(true));
  onClick("hr-remove", () => setHrAccess(false));
  onOpen("audit-details", loadSessionPicker);

  onClick("load-scores", loadScores);
  onClick("run-suite", runSuite);
  onClick("scenarios-open", () => openDetails("score-details", "scenarios-heading"));

  const initial = window.location.hash.replace("#", "");
  if (SCREENS.includes(initial)) showScreen(initial);
  checkHealth();
}

document.addEventListener("DOMContentLoaded", init);
