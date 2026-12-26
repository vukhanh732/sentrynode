"use strict";
// Attacker text is hostile. It only reaches the page through textContent,
// which the browser never treats as HTML. Don't use innerHTML in this file.

const $ = (id) => document.getElementById(id);

// Invisible and direction-changing characters can disguise text, so show their codes.
const clean = (value) =>
  String(value).slice(0, 500).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = clean(text);
  return node;
}

const number = (n) => Number(n).toLocaleString("en-AU");
const day = (iso, options) => new Date(iso).toLocaleDateString("en-AU", { timeZone: "UTC", ...options });
const long = { weekday: "short", day: "numeric", month: "short" };

const NOTICES = {
  sample: ["Sample data.", "I made up these attacks to test the detection rules. No real attacks are shown."],
  "local-test": ["Local test data.", "These are my own logins to the decoy on my own computer. Not for publishing."],
  live: ["Recorded data.", "Delayed by at least 24 hours, with sensitive details removed."],
};

function showNotice(mode) {
  const [title, text] = NOTICES[mode] || ["Unlabelled data.", "Do not rely on anything shown here."];
  $("notice").replaceChildren(el("strong", "", title), ` ${text}`);
}

function showFigures(totals) {
  const items = [
    [totals.attempts, "login attempts"],
    [totals.sessions, "sessions"],
    [totals.accepted, "got in"],
    [totals.alerts, "alerts raised"],
  ];
  $("figures").replaceChildren(
    ...items.map(([value, label]) => {
      const box = el("div");
      box.append(el("dt", "", label), el("dd", "", number(value)));
      return box;
    })
  );
}

function showDaily(daily) {
  const max = Math.max(...daily.map((d) => d.attempts), 1);
  const peak = daily.findIndex((d) => d.attempts === max);
  $("range").textContent = `${day(daily[0].date, { day: "numeric", month: "long" })} to ${day(daily.at(-1).date, { day: "numeric", month: "long", year: "numeric" })}, UTC`;
  let active = peak;
  const columns = daily.map((d, i) => {
    const column = el("div", "column");
    const bar = el("i");
    bar.style.height = `${(d.attempts / max) * 100}%`;
    const track = el("div", "track");
    track.append(bar);
    column.append(track, el("span", "", day(d.date, { day: "numeric" })));
    column.addEventListener("pointerenter", () => select(i));
    column.addEventListener("click", () => select(i));
    return column;
  });
  function select(i) {
    active = i;
    columns.forEach((c, n) => c.classList.toggle("on", n === i));
    $("readout").textContent = `${day(daily[i].date, long)}: ${number(daily[i].attempts)}${i === peak ? ", the busiest day" : ""}`;
  }
  $("columns").replaceChildren(...columns);
  $("columns").addEventListener("keydown", (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!move) return;
    event.preventDefault();
    select(Math.min(daily.length - 1, Math.max(0, active + move)));
  });
  select(peak);
  $("daily-table").tBodies[0].replaceChildren(
    ...daily.map((d) => {
      const row = el("tr");
      row.append(el("td", "", day(d.date, long)), el("td", "", number(d.attempts)));
      return row;
    })
  );
}

function barRow(label, value, max) {
  const row = el("tr");
  const name = el("th");
  name.scope = "row";
  const bar = el("i", "bar");
  bar.style.width = `${(value / max) * 100}%`;
  name.append(label, bar);
  row.append(name, el("td", "", number(value)));
  return row;
}

function showUsernames(names, other, hidden) {
  const max = Math.max(...names.map((n) => n.attempts), 1);
  $("usernames").tBodies[0].replaceChildren(...names.map((n) => barRow(el("code", "", n.name), n.attempts, max)));
  $("hidden-names").textContent = `${number(other)} more attempts used other common usernames. ${number(hidden)} used uncommon ones, which are hidden.`;
}

function techniqueLink(rule) {
  const label = `${rule.technique} ${rule.technique_name}`;
  // Only build a link when the ID has the exact expected shape.
  if (!/^T\d{4}(\.\d{3})?$/.test(rule.technique)) return el("span", "technique", label);
  const link = el("a", "technique", label);
  link.href = `https://attack.mitre.org/techniques/${rule.technique.replace(".", "/")}/`;
  return link;
}

function showRules(rules) {
  const max = Math.max(...rules.map((r) => r.alerts), 1);
  $("rules").tBodies[0].replaceChildren(
    ...rules.map((r) => {
      const label = el("span", "rule");
      label.append(el("b", "", r.name), techniqueLink(r));
      return barRow(label, r.alerts, max);
    })
  );
}

const hiddenOr = (value) => (value === null ? el("em", "", "hidden") : el("code", "", value));

function stepNode(step) {
  const item = el("li", step.kind);
  item.append(el("time", "", `+${step.at}s`));
  const body = el("div");
  if (step.kind === "login") {
    if (step.accepted) item.classList.add("accepted");
    body.append(hiddenOr(step.username), " / ", hiddenOr(step.password), el("span", "result", step.accepted ? "Accepted" : "Rejected"));
  } else if (step.kind === "download") {
    body.append("Tried to download: ", el("code", "", step.text));
  } else if (step.kind === "upload") {
    body.append("Uploaded a file: ", el("code", "", step.text));
  } else {
    body.append(el("code", "", step.text));
  }
  item.append(body);
  return item;
}

function showSessions(sessions, rules) {
  const names = new Map(rules.map((r) => [r.rule, r.name]));
  let timers = [];
  const stop = () => {
    timers.forEach(clearTimeout);
    timers = [];
    $("play").textContent = "Replay";
    for (const item of $("steps").children) item.classList.remove("waiting");
  };
  const summary = (s) => {
    const commands = s.steps.filter((x) => x.kind === "command").length;
    if (commands) return `Got in, ran ${commands} command${commands === 1 ? "" : "s"}`;
    return s.steps.some((x) => x.accepted) ? "Got in, ran nothing" : "Never got in";
  };
  const buttons = sessions.map((s) => {
    const button = el("button");
    button.type = "button";
    button.append(el("b", "", summary(s)), el("span", "", `${s.source} · ${day(s.started_at, { day: "numeric", month: "short" })}`));
    button.addEventListener("click", () => select(s, button));
    return button;
  });
  function select(s, button) {
    stop();
    buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
    $("session-title").textContent = summary(s);
    const time = new Date(s.started_at).toLocaleTimeString("en-AU", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", hour12: false });
    $("session-meta").textContent = clean(`${s.source} · ${day(s.started_at, long)}, ${time} UTC · ${s.duration_s} seconds`);
    $("steps").replaceChildren(...s.steps.map(stepNode));
    if (s.steps_omitted) $("steps").append(el("li", "more", `${number(s.steps_omitted)} more steps not shown`));
    const alerts = s.alerts.map((a) => el("span", "alert", names.get(a) || a));
    $("session-alerts").replaceChildren(el("b", "", alerts.length ? "Alerts raised" : "No alerts raised"), ...alerts);
  }
  $("play").addEventListener("click", () => {
    if (timers.length) return stop();
    const items = [...$("steps").children];
    items.forEach((item) => item.classList.add("waiting"));
    $("play").textContent = "Show all";
    items.forEach((item, i) => {
      timers.push(setTimeout(() => {
        item.classList.remove("waiting");
        if (i === items.length - 1) stop();
      }, 350 + i * 750));
    });
  });
  $("picker").replaceChildren(...buttons);
  // Open on the session that raised the most alerts.
  const first = sessions.reduce((best, s, i) => (s.alerts.length > sessions[best].alerts.length ? i : best), 0);
  if (sessions.length) select(sessions[first], buttons[first]);
}

function showDoor(sessions) {
  const session = sessions.find((s) => s.steps.filter((x) => x.kind === "login").length > 3 && s.steps.some((x) => x.accepted));
  if (!session) return;
  const logins = session.steps.filter((x) => x.kind === "login");
  $("knocks").replaceChildren(...logins.map((step) => {
    const item = el("li", step.accepted ? "accepted" : "");
    const pair = el("div");
    pair.append(hiddenOr(step.username), " / ", hiddenOr(step.password));
    item.append(pair, el("span", "", step.accepted ? "Accepted" : "Rejected"));
    return item;
  }));
  $("knock-source").textContent = clean(`From ${session.source}`);
  $("knock-result").textContent = `In after ${logins.length} tries`;
}

async function start() {
  try {
    const response = await fetch("data/watch.json", { cache: "no-cache" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    showNotice(data.mode);
    showDoor(data.sessions);
    showFigures(data.totals);
    showDaily(data.daily);
    showUsernames(data.usernames, data.usernames_other, data.usernames_hidden);
    showRules(data.rules);
    showSessions(data.sessions, data.rules);
  } catch (error) {
    console.error(error);
    $("notice").textContent = "The data file could not be loaded. Refresh the page to try again.";
  }
}
start();
