// ======================================================================
// Cycle tracker: accounts, tabs, several people per account, and cycle
// predictions. Everything is stored locally in this browser (localStorage).
// Nothing is sent anywhere.
// ======================================================================

// ---------- Basics ----------

const USERS_KEY = "cycleTrackerUsers";
const SESSION_KEY = "cycleTrackerSession";
const LEGACY_DATA_KEY = "cycleTrackerData"; // from the earliest single-user version
const LEGACY_AUTH_KEY = "cycleTrackerAuth";
const MIN_PASSCODE = 4;
const MAX_NAME = 30;
const USERNAME_PATTERN = /^[A-Za-z0-9._-]{3,20}$/;

function clamp(n, min, max) {
  return Math.min(max, Math.max(min, n));
}

function isISODate(s) {
  return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s);
}

function makeId() {
  return Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
}

function cleanName(name) {
  return String(name == null ? "" : name).trim().slice(0, MAX_NAME);
}

// ---------- Data shape ----------
// One account holds a list of people: { people: [ { id, name, cycleLength,
// periodLength, starts: ["YYYY-MM-DD", ...] }, ... ] }

function freshData() {
  return { people: [] };
}

function newPerson(name) {
  return { id: makeId(), name, cycleLength: 28, periodLength: 5, starts: [] };
}

function cleanPerson(p, fallbackName) {
  return {
    id: typeof p.id === "string" && p.id ? p.id : makeId(),
    name: cleanName(p.name) || fallbackName,
    cycleLength: clamp(Number(p.cycleLength) || 28, 20, 45),
    periodLength: clamp(Number(p.periodLength) || 5, 1, 10),
    starts: Array.isArray(p.starts) ? p.starts.filter(isISODate) : [],
  };
}

function cleanData(saved) {
  if (!saved || typeof saved !== "object") return freshData();

  if (Array.isArray(saved.people)) {
    const people = saved.people
      .filter((p) => p && typeof p === "object")
      .map((p, i) => cleanPerson(p, `Person ${i + 1}`));
    return { people };
  }

  // Data from the earlier one-person-per-account version becomes the first person
  if (Array.isArray(saved.starts) || "cycleLength" in saved || "periodLength" in saved) {
    return { people: [cleanPerson(saved, "Person 1")] };
  }

  return freshData();
}

// ---------- Accounts storage ----------
// Accounts live in one list: [{ key, name, salt, hash, data }].
// "key" is the lowercase username, so "Mia" and "mia" are the same account.

function loadUsers() {
  try {
    const parsed = JSON.parse(localStorage.getItem(USERS_KEY));
    if (Array.isArray(parsed)) {
      return parsed.filter(
        (u) =>
          u &&
          typeof u.key === "string" &&
          typeof u.name === "string" &&
          typeof u.salt === "string" &&
          typeof u.hash === "string"
      );
    }
  } catch (err) {
    // fall through: treat as no accounts
  }
  return [];
}

function writeUsers(users) {
  try {
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
    return true;
  } catch (err) {
    console.error("Could not save:", err);
    return false;
  }
}

function findUser(users, name) {
  const key = name.trim().toLowerCase();
  return users.find((u) => u.key === key) || null;
}

// The signed-in account for this browser tab
let currentKey = null;
let state = freshData();
let selectedId = null; // which person is open; kept per tab, not saved

function person() {
  return state.people.find((p) => p.id === selectedId) || null;
}

function ensureSelection() {
  if (!state.people.some((p) => p.id === selectedId)) {
    selectedId = state.people.length > 0 ? state.people[0].id : null;
  }
}

function nameTaken(name, exceptId) {
  const lower = name.toLowerCase();
  return state.people.some((p) => p.id !== exceptId && p.name.toLowerCase() === lower);
}

function saveState() {
  // Re-read the list right before writing, so a second tab signed in as a
  // different person never loses changes when this tab saves.
  const users = loadUsers();
  const user = users.find((u) => u.key === currentKey);
  if (!user) return;
  user.data = state;
  writeUsers(users);
}

function readLegacyData() {
  try {
    const raw = localStorage.getItem(LEGACY_DATA_KEY);
    return raw ? cleanData(JSON.parse(raw)) : null;
  } catch (err) {
    return null;
  }
}

function clearLegacyData() {
  try {
    localStorage.removeItem(LEGACY_DATA_KEY);
    localStorage.removeItem(LEGACY_AUTH_KEY);
  } catch (err) {
    // ignore
  }
}

// ---------- Passcode hashing ----------
// The passcode is never stored, only a salted PBKDF2 hash of it.

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  return new Uint8Array(hex.match(/.{2}/g).map((h) => parseInt(h, 16)));
}

async function hashPasscode(passcode, saltBytes) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passcode),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 150000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

async function checkPasscode(user, passcode) {
  const hash = await hashPasscode(passcode, hexToBytes(user.salt));
  return hash === user.hash;
}

async function createAccount(name, passcode) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPasscode(passcode, salt);

  const users = loadUsers();
  if (findUser(users, name)) return null; // username taken

  const user = {
    key: name.toLowerCase(),
    name,
    salt: bytesToHex(salt),
    hash,
    data: freshData(),
  };

  // The first account adopts anything saved by the earliest single-user version
  const adoptLegacy = users.length === 0;
  if (adoptLegacy) {
    const legacy = readLegacyData();
    if (legacy) user.data = legacy;
  }

  users.push(user);
  if (!writeUsers(users)) throw new Error("storage");
  if (adoptLegacy) clearLegacyData();
  return user;
}

// "Signed in" lasts until this tab is closed
function getSession() {
  try {
    return sessionStorage.getItem(SESSION_KEY);
  } catch (err) {
    return null;
  }
}

function setSession(key) {
  try {
    if (key) {
      sessionStorage.setItem(SESSION_KEY, key);
    } else {
      sessionStorage.removeItem(SESSION_KEY);
    }
  } catch (err) {
    // ignore: sign-in still works for this page load
  }
}

// ---------- Date helpers ----------
// All dates are local-time midnight, so there are no timezone surprises.

function parseDate(iso) {
  const [y, m, d] = iso.split("-").map(Number);
  return new Date(y, m - 1, d);
}

function toISO(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function addDays(date, n) {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate() + n);
}

function diffDays(from, to) {
  // Math.round keeps this correct across daylight saving changes
  return Math.round((to - from) / 86400000);
}

function today() {
  const now = new Date();
  return new Date(now.getFullYear(), now.getMonth(), now.getDate());
}

function fmt(date, options) {
  return date.toLocaleDateString(undefined, options);
}

const SHORT = { weekday: "short", month: "short", day: "numeric" };
const LONG = { year: "numeric", month: "short", day: "numeric" };

// ---------- Cycle math (all take one person) ----------

function sortedStarts(p) {
  return [...p.starts].sort(); // ISO strings sort in date order
}

// Mean of the most recent completed cycles (the gaps between logged period
// starts), looking at the last RECENT_CYCLES at most. Returns null until a
// second period is saved, so the first cycle uses the starting value
// (28 days by default).
const RECENT_CYCLES = 6;

function meanCycle(p) {
  const starts = sortedStarts(p);
  if (starts.length < 2) return null;

  const gaps = [];
  for (let i = 1; i < starts.length; i++) {
    gaps.push(diffDays(parseDate(starts[i - 1]), parseDate(starts[i])));
  }
  const recent = gaps.slice(-RECENT_CYCLES);
  const mean = recent.reduce((sum, g) => sum + g, 0) / recent.length;
  return { mean, count: recent.length, total: gaps.length };
}

// "the last 6 cycles" once there are more than 6, otherwise "3 saved cycles"
function basisText(count, total) {
  if (count < total) return `the last ${count} cycles`;
  return `${count} saved ${count === 1 ? "cycle" : "cycles"}`;
}

// Predictions work in whole days, so the mean is rounded (and kept in a sane range)
function wholeDays(mean) {
  return clamp(Math.round(mean), 20, 45);
}

// 28.0 -> "28", 29.333 -> "29.3"
function niceNumber(n) {
  return String(Number(n.toFixed(1)));
}

function getCycleInfo(p) {
  const starts = sortedStarts(p);
  if (starts.length === 0) return null;

  const m = meanCycle(p);
  const cycleLength = m ? wholeDays(m.mean) : p.cycleLength;
  const periodLength = p.periodLength;

  const lastStart = parseDate(starts[starts.length - 1]);
  const nextStart = addDays(lastStart, cycleLength);
  const now = today();

  const cycleDay = diffDays(lastStart, now) + 1; // day 1 = first day of period
  const daysUntil = diffDays(now, nextStart);

  // Ovulation is estimated about 14 days before the next period,
  // but never inside the period days themselves.
  const ovulationDay = Math.max(cycleLength - 14, periodLength + 2);
  const ovulationDate = addDays(lastStart, ovulationDay - 1);

  // The four phases always add up to exactly cycleLength days
  const phases = [
    { key: "period", name: "Period", desc: "Bleeding days.", length: periodLength },
    { key: "follicular", name: "Follicular phase", desc: "After the period, before ovulation.", length: ovulationDay - 2 - periodLength },
    { key: "ovulation", name: "Ovulation window", desc: "Estimated days around ovulation.", length: 3 },
    { key: "luteal", name: "Luteal phase", desc: "After ovulation, until the next period.", length: cycleLength - ovulationDay - 1 },
  ];

  return {
    cycleLength,
    periodLength,
    nextStart,
    cycleDay,
    daysUntil,
    ovulationDate,
    phases,
    mean: m ? m.mean : null,
    cycleCount: m ? m.count : 0,
    cycleTotal: m ? m.total : 0,
  };
}

function phaseForDay(day, phases) {
  let end = 0;
  for (const phase of phases) {
    end += phase.length;
    if (day <= end) return phase;
  }
  return null; // past the expected cycle length
}

function untilText(days) {
  if (days > 1) return `in ${days} days`;
  if (days === 1) return "tomorrow";
  if (days === 0) return "today";
  if (days === -1) return "1 day late";
  return `${Math.abs(days)} days late`;
}

// One-line status shown for each person in the People list
function summaryFor(p) {
  const info = getCycleInfo(p);
  if (!info) return "No periods saved yet";
  if (info.daysUntil < 0) return `Day ${info.cycleDay}, ${untilText(info.daysUntil)}`;
  return `Day ${info.cycleDay}, next period ${untilText(info.daysUntil)}`;
}

// ---------- Rendering the tracker ----------

function ringSVG(info, shownDay) {
  const size = 240;
  const c = size / 2;
  const r = 98;
  const strokeWidth = 16;
  const circumference = 2 * Math.PI * r;
  const gap = 3;

  let offset = 0;
  let arcs = "";
  for (const phase of info.phases) {
    if (phase.length <= 0) continue;
    const len = (phase.length / info.cycleLength) * circumference;
    arcs += `<circle class="arc ${phase.key}" cx="${c}" cy="${c}" r="${r}"
      stroke-width="${strokeWidth}"
      stroke-dasharray="${Math.max(len - gap, 1)} ${circumference}"
      stroke-dashoffset="${-offset}"
      transform="rotate(-90 ${c} ${c})"/>`;
    offset += len;
  }

  // Today's marker sits in the middle of today's slice of the ring
  const markerDay = clamp(shownDay, 1, info.cycleLength);
  const angle = ((markerDay - 0.5) / info.cycleLength) * 2 * Math.PI - Math.PI / 2;
  const mx = c + r * Math.cos(angle);
  const my = c + r * Math.sin(angle);

  const sub = shownDay > info.cycleLength ? `past day ${info.cycleLength}` : `of ${info.cycleLength}`;

  return `
    <svg viewBox="0 0 ${size} ${size}" role="img" aria-label="Cycle day ${shownDay} of ${info.cycleLength}">
      ${arcs}
      <circle class="marker" cx="${mx.toFixed(1)}" cy="${my.toFixed(1)}" r="11"/>
      <text class="ring-day" x="${c}" y="${c + 6}">Day ${shownDay}</text>
      <text class="ring-sub" x="${c}" y="${c + 30}">${sub}</text>
    </svg>`;
}

function legendHTML(info) {
  let start = 1;
  const items = [];
  for (const phase of info.phases) {
    if (phase.length <= 0) continue;
    const from = start;
    const to = start + phase.length - 1;
    start += phase.length;
    const range = from === to ? `day ${from}` : `days ${from}\u2013${to}`;
    items.push(`<li><span class="dot ${phase.key}"></span>${phase.name} (${range})</li>`);
  }
  return `<ul class="legend">${items.join("")}</ul>`;
}

function renderPeople() {
  const list = document.getElementById("peopleList");
  list.innerHTML = "";

  if (state.people.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-item";
    li.textContent = "Nobody added yet. Add a name below to start tracking.";
    list.append(li);
    return;
  }

  for (const p of state.people) {
    const li = document.createElement("li");

    const button = document.createElement("button");
    button.type = "button";
    button.className = "person-row";
    button.dataset.id = p.id;
    button.setAttribute("aria-current", String(p.id === selectedId));

    const name = document.createElement("strong");
    name.textContent = p.name; // textContent, so a name can never inject HTML

    const summary = document.createElement("span");
    summary.className = "summary";
    summary.textContent = summaryFor(p);

    button.append(name, summary);
    li.append(button);
    list.append(li);
  }
}

function averageText(info) {
  if (info.mean === null) {
    return `${info.cycleLength} days<span class="until">starting value until a second period is saved</span>`;
  }
  return `${niceNumber(info.mean)} days<span class="until">mean of ${basisText(info.cycleCount, info.cycleTotal)}</span>`;
}

function renderToday(p) {
  const el = document.getElementById("today");
  const info = getCycleInfo(p);

  if (!info) {
    el.innerHTML = `
      <div class="empty">
        <h2>Start with the most recent period</h2>
        <p>Save the first day of the last period below to see the next expected date and the current cycle day.</p>
      </div>`;
    return;
  }

  const current = phaseForDay(info.cycleDay, info.phases);
  const phase = current || {
    key: "late",
    name: "Past the expected start",
    desc: "The next period has not been logged yet.",
  };

  el.innerHTML = `
    <div class="ring">${ringSVG(info, info.cycleDay)}</div>
    <div class="phase">
      <strong><span class="dot ${phase.key}"></span>${phase.name}</strong>
      <span class="desc">${phase.desc}</span>
    </div>
    <dl class="facts">
      <div>
        <dt>Next period</dt>
        <dd>${fmt(info.nextStart, SHORT)}<span class="until">${untilText(info.daysUntil)}</span></dd>
      </div>
      <div>
        <dt>Ovulation (estimate)</dt>
        <dd>${fmt(info.ovulationDate, SHORT)}</dd>
      </div>
      <div class="wide">
        <dt>Average cycle</dt>
        <dd>${averageText(info)}</dd>
      </div>
    </dl>
    ${legendHTML(info)}`;
}

function renderHistory(p) {
  const list = document.getElementById("history");
  const starts = sortedStarts(p).reverse(); // newest first
  list.innerHTML = "";

  if (starts.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-item";
    li.textContent = "No periods saved yet.";
    list.append(li);
    return;
  }

  starts.forEach((iso, i) => {
    const li = document.createElement("li");

    const left = document.createElement("span");
    const label = fmt(parseDate(iso), LONG);
    left.textContent = label;

    const previous = starts[i + 1];
    if (previous) {
      const note = document.createElement("span");
      note.className = "note";
      note.textContent = `${diffDays(parseDate(previous), parseDate(iso))}-day cycle`;
      left.append(note);
    }

    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "link";
    remove.textContent = "Remove";
    remove.dataset.date = iso;
    remove.setAttribute("aria-label", `Remove ${label}`);

    li.append(left, remove);
    list.append(li);
  });
}

function renderSettings(p) {
  const cycleInput = document.getElementById("cycleLength");
  const hint = document.getElementById("cycleHint");
  const m = meanCycle(p);

  cycleInput.value = p.cycleLength;
  document.getElementById("periodLength").value = p.periodLength;
  document.getElementById("renameInput").value = p.name;

  if (m !== null) {
    cycleInput.disabled = true;
    hint.textContent = `Predictions use the mean of ${basisText(m.count, m.total)} (${niceNumber(m.mean)} days). The cycle length box only applies until a second period is saved.`;
  } else {
    cycleInput.disabled = false;
    hint.textContent = "The first cycle uses this starting value. Once a second period is saved, predictions switch to the mean of the saved cycles.";
  }
}

function render() {
  ensureSelection();
  renderPeople();

  const p = person();
  document.getElementById("personArea").hidden = !p;
  if (!p) return;

  document.getElementById("personTitle").textContent = p.name;
  renderToday(p);
  renderHistory(p);
  renderSettings(p);
}

// ---------- Tracker events ----------

const dateInput = document.getElementById("startDate");
const errorEl = document.getElementById("formError");
const personError = document.getElementById("personError");
const renameError = document.getElementById("renameError");

function clearTrackerMessages() {
  errorEl.textContent = "";
  personError.textContent = "";
  renameError.textContent = "";
}

// Pick a person from the People list
document.getElementById("peopleList").addEventListener("click", (event) => {
  const row = event.target.closest("[data-id]");
  if (!row) return;
  selectedId = row.dataset.id;
  dateInput.value = "";
  clearTrackerMessages();
  render();
});

// Add a person
document.getElementById("addPersonForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = document.getElementById("personName");
  clearTrackerMessages();

  const name = cleanName(input.value);
  if (!name) {
    personError.textContent = "Type a name first.";
    return;
  }
  if (nameTaken(name, null)) {
    personError.textContent = "Someone with that name is already added.";
    return;
  }

  const added = newPerson(name);
  state.people.push(added);
  selectedId = added.id;
  saveState();
  input.value = "";
  dateInput.value = "";
  render();
});

// Rename the open person
document.getElementById("renameInput").addEventListener("change", (event) => {
  const p = person();
  if (!p) return;
  clearTrackerMessages();

  const name = cleanName(event.target.value);
  if (!name) {
    renameError.textContent = "A name can't be empty.";
    event.target.value = p.name;
    return;
  }
  if (nameTaken(name, p.id)) {
    renameError.textContent = "Someone with that name is already added.";
    event.target.value = p.name;
    return;
  }

  p.name = name;
  saveState();
  render();
});

// Remove the open person
document.getElementById("removePersonBtn").addEventListener("click", () => {
  const p = person();
  if (!p) return;
  const sure = confirm(`Remove ${p.name} and all of their saved periods? This can't be undone.`);
  if (!sure) return;

  state.people = state.people.filter((x) => x.id !== p.id);
  ensureSelection();
  saveState();
  clearTrackerMessages();
  render();
});

// Log a period for the open person
document.getElementById("addBtn").addEventListener("click", () => {
  const p = person();
  if (!p) return;
  const value = dateInput.value;
  clearTrackerMessages();

  if (!isISODate(value)) {
    errorEl.textContent = "Pick a date first.";
    return;
  }
  if (value > toISO(today())) {
    errorEl.textContent = "That date is in the future. Pick today or earlier.";
    return;
  }
  if (p.starts.includes(value)) {
    errorEl.textContent = "That date is already saved.";
    return;
  }

  p.starts.push(value);
  p.starts.sort();
  saveState();
  dateInput.value = "";
  render();
});

document.getElementById("history").addEventListener("click", (event) => {
  const date = event.target.dataset.date;
  const p = person();
  if (!date || !p) return;
  p.starts = p.starts.filter((s) => s !== date);
  saveState();
  render();
});

document.getElementById("cycleLength").addEventListener("change", (event) => {
  const p = person();
  if (!p) return;
  p.cycleLength = clamp(Math.round(Number(event.target.value)) || 28, 20, 45);
  saveState();
  render();
});

document.getElementById("periodLength").addEventListener("change", (event) => {
  const p = person();
  if (!p) return;
  p.periodLength = clamp(Math.round(Number(event.target.value)) || 5, 1, 10);
  saveState();
  render();
});

// ---------- Tabs ----------

const TAB_NAMES = ["tracker", "account"];

function selectTab(name) {
  for (const tabName of TAB_NAMES) {
    const active = tabName === name;
    const tab = document.getElementById(`tab-${tabName}`);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    document.getElementById(`panel-${tabName}`).hidden = !active;
  }
}

document.querySelector(".tabs").addEventListener("click", (event) => {
  const tab = event.target.closest("[data-tab]");
  if (tab) selectTab(tab.dataset.tab);
});

document.querySelector(".tabs").addEventListener("keydown", (event) => {
  if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
  const current = TAB_NAMES.findIndex(
    (n) => document.getElementById(`tab-${n}`).getAttribute("aria-selected") === "true"
  );
  const step = event.key === "ArrowRight" ? 1 : TAB_NAMES.length - 1;
  const next = TAB_NAMES[(current + step) % TAB_NAMES.length];
  selectTab(next);
  document.getElementById(`tab-${next}`).focus();
});

// ---------- Sign in / create account ----------

const authEl = document.getElementById("auth");
const appEl = document.getElementById("app");
const authForm = document.getElementById("authForm");
const authMessage = document.getElementById("authMessage");
const authError = document.getElementById("authError");
const authSubmit = document.getElementById("authSubmit");
const confirmWrap = document.getElementById("confirmWrap");
const usernameInput = document.getElementById("username");
const passInput = document.getElementById("passcode");
const confirmInput = document.getElementById("passcodeConfirm");
const switchModeBtn = document.getElementById("switchModeBtn");
const forgotBtn = document.getElementById("forgotBtn");

let authMode = "signin"; // "signin" or "create"

function hasLegacyData() {
  try {
    return localStorage.getItem(LEGACY_DATA_KEY) !== null;
  } catch (err) {
    return false;
  }
}

function showAuth(mode) {
  authMode = mode;
  appEl.hidden = true;
  authEl.hidden = false;
  authForm.reset();
  authError.textContent = "";

  const creating = mode === "create";
  if (!creating) {
    authMessage.textContent = "Sign in to see your tracker.";
  } else if (loadUsers().length === 0 && hasLegacyData()) {
    authMessage.textContent = "Create an account. The periods you saved earlier will be added to it.";
  } else {
    authMessage.textContent = "Create an account. Each account has its own passcode and its own list of people.";
  }

  confirmWrap.hidden = !creating;
  passInput.autocomplete = creating ? "new-password" : "current-password";
  authSubmit.textContent = creating ? "Create account" : "Sign in";
  switchModeBtn.textContent = creating ? "Already have an account? Sign in" : "New here? Create an account";
  forgotBtn.hidden = creating;
  usernameInput.focus();
}

function signIn(user) {
  currentKey = user.key;
  state = cleanData(user.data);
  selectedId = null;
  ensureSelection();
  setSession(user.key);

  document.getElementById("whoami").textContent = user.name;
  document.getElementById("accountName").textContent = user.name;
  authForm.reset();
  authEl.hidden = true;
  appEl.hidden = false;

  dateInput.max = toISO(today());
  clearTrackerMessages();
  selectTab("tracker");
  render();
}

function signOut() {
  setSession(null);
  currentKey = null;
  state = freshData();
  selectedId = null;

  // Clear the previous person's data from the page
  document.getElementById("peopleList").innerHTML = "";
  document.getElementById("today").innerHTML = "";
  document.getElementById("history").innerHTML = "";
  document.getElementById("personTitle").textContent = "";

  showAuth(loadUsers().length > 0 ? "signin" : "create");
}

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  authError.textContent = "";
  const name = usernameInput.value.trim();
  const passcode = passInput.value;

  try {
    if (authMode === "create") {
      if (!USERNAME_PATTERN.test(name)) {
        authError.textContent = "Usernames are 3 to 20 characters: letters, numbers, dots, dashes or underscores.";
        return;
      }
      if (passcode.length < MIN_PASSCODE) {
        authError.textContent = `Use a passcode of at least ${MIN_PASSCODE} characters.`;
        return;
      }
      if (passcode !== confirmInput.value) {
        authError.textContent = "The two passcodes don't match.";
        return;
      }
      const user = await createAccount(name, passcode);
      if (!user) {
        authError.textContent = "That username is taken. Pick another.";
        return;
      }
      signIn(user);
    } else {
      const user = findUser(loadUsers(), name);
      const ok = user ? await checkPasscode(user, passcode) : false;
      if (!ok) {
        authError.textContent = "Wrong username or passcode. Try again.";
        passInput.value = "";
        passInput.focus();
        return;
      }
      signIn(user);
    }
  } catch (err) {
    authError.textContent =
      err && err.message === "storage"
        ? "Could not save the account. Check that the browser allows local storage."
        : "Could not check the passcode. Open the app from localhost (Live Server) or https and try again.";
  }
});

switchModeBtn.addEventListener("click", () => {
  showAuth(authMode === "create" ? "signin" : "create");
});

forgotBtn.addEventListener("click", () => {
  const name = usernameInput.value.trim();
  if (!name) {
    authError.textContent = "Type the username first, then press this again.";
    return;
  }
  const users = loadUsers();
  const user = findUser(users, name);
  if (!user) {
    authError.textContent = "There is no account with that username.";
    return;
  }
  const sure = confirm(
    `This deletes the account "${user.name}" and everything saved in it from this device. It can't be undone. Continue?`
  );
  if (!sure) return;

  writeUsers(users.filter((u) => u.key !== user.key));
  showAuth(loadUsers().length > 0 ? "signin" : "create");
  authMessage.textContent = "Account deleted. You can create a new one.";
});

// ---------- Account tab ----------

const changeForm = document.getElementById("changeForm");
const changeMsg = document.getElementById("changeMsg");

function setChangeMessage(text, ok) {
  changeMsg.textContent = text;
  changeMsg.classList.toggle("ok", ok);
}

document.getElementById("signOutBtn").addEventListener("click", signOut);

changeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setChangeMessage("", false);

  const current = document.getElementById("curPass").value;
  const next = document.getElementById("newPass").value;
  const confirmNext = document.getElementById("newPassConfirm").value;

  try {
    const user = loadUsers().find((u) => u.key === currentKey);
    if (!user) {
      signOut();
      return;
    }
    if (!(await checkPasscode(user, current))) {
      setChangeMessage("The current passcode is wrong.", false);
      return;
    }
    if (next.length < MIN_PASSCODE) {
      setChangeMessage(`Use a passcode of at least ${MIN_PASSCODE} characters.`, false);
      return;
    }
    if (next !== confirmNext) {
      setChangeMessage("The two new passcodes don't match.", false);
      return;
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPasscode(next, salt);

    // Re-read before writing, in case another tab changed something meanwhile
    const users = loadUsers();
    const fresh = users.find((u) => u.key === currentKey);
    if (!fresh) {
      signOut();
      return;
    }
    fresh.salt = bytesToHex(salt);
    fresh.hash = hash;
    writeUsers(users);

    changeForm.reset();
    setChangeMessage("Passcode changed.", true);
  } catch (err) {
    setChangeMessage("Could not change the passcode.", false);
  }
});

document.getElementById("deleteBtn").addEventListener("click", () => {
  const user = loadUsers().find((u) => u.key === currentKey);
  if (!user) {
    signOut();
    return;
  }
  const sure = confirm(
    `Delete the account "${user.name}" and everything saved in it, including every person and their periods? This can't be undone.`
  );
  if (!sure) return;

  writeUsers(loadUsers().filter((u) => u.key !== currentKey));
  signOut();
});

// ---------- Staying in sync across tabs ----------
// Several accounts can be signed in at once in different browser tabs. If
// another tab changes this account (or deletes it), pick that up.

function refreshFromStorage() {
  if (!currentKey) return;
  const user = loadUsers().find((u) => u.key === currentKey);
  if (!user) {
    signOut();
    return;
  }
  state = cleanData(user.data);
  dateInput.max = toISO(today());
  render(); // keeps the open person if they still exist
}

window.addEventListener("storage", (event) => {
  if (event.key === USERS_KEY && !appEl.hidden) refreshFromStorage();
});

// Also refresh when the tab becomes visible again, so the day counts are never stale
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && !appEl.hidden) refreshFromStorage();
});

// ---------- Start ----------

function start() {
  const users = loadUsers();
  const sessionKey = getSession();
  const user = sessionKey ? users.find((u) => u.key === sessionKey) : null;

  if (user) {
    signIn(user);
  } else {
    showAuth(users.length > 0 ? "signin" : "create");
  }
}

start();