const { Terminal } = globalThis, { FitAddon } = globalThis.FitAddon;

// One connection carries everything: what happens, questions and their answers, and an open computer.
let ws, number = 0; const waiting = new Map(), packed = new TextEncoder();
const send = (o) => ws?.readyState === 1 && (ws.send(o instanceof Uint8Array ? o : JSON.stringify(o)), true);
function ask(what, more, seconds) {
  return new Promise((ok, no) => {
    const id = ++number, late = setTimeout(() => { waiting.delete(id); no(new Error("The trap did not answer in time.")); }, seconds * 1000);
    waiting.set(id, { ok: (v) => { clearTimeout(late); ok(v); }, no: (e) => { clearTimeout(late); no(e); } });
    if (!send({ ask: what, id, ...more })) { waiting.delete(id); clearTimeout(late); no(new Error("There is no contact with the trap.")); }
  });
}
const $ = (id) => document.getElementById(id);
// Every word an attacker typed goes in as text, never as markup.
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const clock = (at) => new Date(at).toLocaleTimeString("en-GB");
const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const called = { web: "the website", db: "the database", backup: "the backup" };
const moved = (e) => `Went from ${called[e.from]} to ${called[e.into]}${e.port === 22 ? "" : `, port ${e.port}`}.`;
const reach = (t) => (t.computer && t.computer !== "web" ? `From ${called[t.computer]}: ` : "") + (t.name ? `Looked up ${t.name}. Stopped.` : `Tried to reach ${t.to}${t.port ? ` on port ${t.port}` : ""}. Stopped.`);

let attackers = new Map(), chosen, moment, follow = true, ready = false, live, asking, result, looking, every, poll, memory, why, computer = "web";
const theme = { background: "#12151d", foreground: "#dfe3ee", cursor: "#5fe3b1", selectionBackground: "#39415a" };
let term, fit;
function clear() { term?.dispose(); term = fit = undefined; $("glass").replaceChildren(); }
function glass(size, input) {
  clear();
  term = new Terminal({ fontFamily: "Mono, monospace", fontSize: 14, lineHeight: 1.25, theme, disableStdin: !input, cursorBlink: input, cursorInactiveStyle: input ? "outline" : "none", ...(size ? { cols: size.columns, rows: size.rows } : {}) });
  term.open($("glass")); fit = undefined;
  if (input) { fit = new FitAddon(); term.loadAddon(fit); fit.fit(); term.focus(); }
  return term;
}
/** A recording has the size the attacker's own screen had, often larger than ours. Its letters are made smaller until
 *  the longest line written on it fits, but never too small to read, and the last line is kept in view. */
function whole() {
  const g = $("glass"), css = getComputedStyle(g), wide = g.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight), high = g.clientHeight - parseFloat(css.paddingTop) - parseFloat(css.paddingBottom);
  const b = term.buffer.active; let columns = 1, rows = 1, line;
  for (let i = 0; i < term.rows; i++) { const n = b.getLine(b.viewportY + i)?.translateToString(true).length ?? 0; if (n) { rows = i + 1; columns = Math.max(columns, n); } }
  for (let size = 14; size >= 10; size -= 0.5) { term.options.fontSize = size; const s = g.querySelector(".xterm-screen"); line = s.offsetHeight / term.rows; if ((s.offsetWidth / term.cols) * columns <= wide) break; }
  g.scrollTop = Math.max(0, line * rows - high);
}

function take(e) {
  if (e.kind === "arrived") attackers.set(e.attacker, { id: e.attacker, at: e.at, inside: true, moments: [], items: [], ifs: [], polls: [], whys: [], disks: new Map(), memories: new Map(), tried: 0 });
  const a = attackers.get(e.attacker); if (!a) return;
  if (e.kind === "saved") { a.moments.push(e); a.items.push(e); if (chosen === a.id && follow && !live) { moment = e.moment; if (!asking && !looking && !every && !memory && !why) computer = place(a.id, moment); } }
  if (e.kind === "tried") { a.tried++; a.items.push(e); }
  if (e.kind === "moved") a.items.push(e);
  if (e.kind === "what-if") a.ifs.push(e);
  if (e.kind === "asked") a.polls.push(e);
  if (e.kind === "without") a.whys.push(e);
  if (e.kind === "disk") a.disks.set(`${e.moment}/${e.computer ?? "web"}`, e);
  if (e.kind === "memory") a.memories.set(`${e.moment}/${e.computer ?? "web"}`, e);
  if (e.kind === "left") a.inside = false;
}
/** Which computer the attacker was on after each thing that happened. An SSH login that is left open moves them there,
 *  and `exit` moves them back. One that only runs a command there does not: they never left. */
function way(a) {
  const at = ["web"]; return a.items.map((e, i) => {
    if (e.kind === "saved" && at.length > 1 && /^\s*(exit|logout)\b/.test(e.why)) at.pop();
    if (e.kind !== "moved") return (e.caught ?? (e.kind === "tried" ? e : {})).computer ?? at.at(-1);
    const typed = a.items.slice(i + 1).find((x) => x.kind === "saved" && !x.caught)?.why.trim() ?? "";
    if (e.from === at.at(-1) && /^ssh(\s+-[a-zA-Z]+(\s+[\w=./:-]+)?)*\s+[\w@.-]+$/.test(typed)) at.push(e.into);
    return at.at(-1);
  });
}
const place = (id, n) => { const a = attackers.get(id); return a?.moments[0]?.computers ? way(a)[a.items.findIndex((e) => e.kind === "saved" && e.moment === n)] ?? "web" : "web"; };
const draws = (tag, props, ...kids) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in props) e.setAttribute(k, props[k]); e.append(...kids); return e; };
/** When a moment is, in words. One caught in the act lies inside a command, not after it. */
const when = (m) => (m.moment === 1 ? "just after logging in" : m.caught ? `while ${m.why}` : `after ${m.why}`), typed = (m) => (m.caught ? m.during ?? "" : m.why);
function map(a) {
  const lanes = a.moments.some((m) => m.computers) ? ["web", "db", "backup"] : ["web"], n = a.items.length, on = way(a), high = (c) => ((Math.max(0, lanes.indexOf(c)) + 0.5) / lanes.length) * 100, left = (i) => (n < 2 ? 0 : (i / (n - 1)) * 100);
  document.querySelector(".map").style.setProperty("--lanes", lanes.length); $("computers").classList.toggle("alone", lanes.length === 1);
  for (const b of $("computers").querySelectorAll("button")) { b.hidden = !lanes.includes(b.dataset.computer); b.setAttribute("aria-pressed", b.dataset.computer === computer); if (b.dataset.computer === "web") b.lastElementChild.textContent = lanes.length > 1 ? "Website" : "Server"; }
  $("ticks").replaceChildren(...a.items.map((e, i) => { if (e.kind === "moved") return ""; const t = el("i", { className: `tick ${e.kind}${e.caught ? " caught" : ""}${e.moment === moment && e.kind === "saved" ? " here" : ""}`, title: e.kind === "saved" ? e.why : reach(e) }); t.style.left = left(i) + "%"; t.style.top = high(on[i]) + "%"; return t; }));
  const at = a.items.findIndex((e) => e.kind === "saved" && e.moment === moment), line = (from, to) => { const p = []; let was; for (let i = from; i <= to; i++) { const e = a.items[i]; if (e.kind === "tried" || (e.caught && was !== undefined && on[i] !== was)) continue; if (was !== undefined && on[i] !== was) p.push(`${left(i)},${high(was)}`); p.push(`${left(i)},${high((was = on[i]))}`); if (e.kind === "moved" && e.into !== was) p.push(`${left(i)},${high(e.into)}`, `${left(i)},${high(was)}`); } return p.join(" "); };
  $("path").replaceChildren(draws("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none", "aria-hidden": "true" }, draws("defs", {}, draws("linearGradient", { id: "heat", gradientUnits: "userSpaceOnUse", x1: 0, y1: 0, x2: 100, y2: 0 }, draws("stop", { offset: 0, "stop-color": "#ffc46b" }), draws("stop", { offset: 1, "stop-color": "#ff6d8d" }))), ...lanes.map((c) => draws("line", { x1: -3, x2: 103, y1: high(c), y2: high(c) })), draws("polyline", { class: "ahead", points: line(Math.max(0, at), n - 1) }), draws("polyline", { points: line(0, Math.max(0, at)) })));
  const m = a.moments.find((x) => x.moment === moment), tape = $("tape");
  $("head").hidden = at < 0; $("head").style.left = left(Math.max(0, at)) + "%"; $("now").textContent = m ? clock(m.at) : "";
  tape.setAttribute("aria-valuemax", a.moments.length); tape.setAttribute("aria-valuenow", moment ?? 1); tape.setAttribute("aria-valuetext", m ? `${clock(m.at)}, ${when(m)}` : "");
}
function draw() {
  if (!ready) return;
  const all = [...attackers.values()], inside = all.filter((a) => a.inside).length;
  $("status").textContent = inside ? `The trap is set. ${count(inside, "attacker")} inside now.` : "The trap is set. No one is inside.";
  $("empty").hidden = all.length > 0; document.querySelector("main").hidden = !all.length;
  if (!all.length) return;
  if (!attackers.has(chosen)) { chosen = all.at(-1).id; moment = all.at(-1).moments.at(-1)?.moment; follow = true; computer = place(chosen, moment); }
  $("attackers").replaceChildren(...all.reverse().map((a) => {
    const b = el("button", { type: "button", onclick: () => pick(a.id), title: `Came at ${clock(a.at)}. ${count(a.tried, "attempt")} stopped.` }, `Attacker ${a.id}`);
    if (a.inside) b.append(el("i", { className: "dot", title: "Inside now" }));
    const li = el("li", {}, b); li.setAttribute("aria-current", a.id === chosen); return li;
  }));
  const a = attackers.get(chosen); map(a);
  const seen = new Set(way(a)), whole = a.moments.some((m) => m.computers), farthest = ["backup", "db"].find((c) => seen.has(c));
  $("story").textContent = !whole ? `Attacker ${a.id} got into the server` : farthest ? `Attacker ${a.id} went from the website to ${called[farthest]}` : `Attacker ${a.id} got into the website`;
  $("sum").replaceChildren(el("span", {}, el("i", { className: "tick saved" }), `${count(a.moments.length, "moment")} saved`), el("span", {}, ...(a.tried ? [el("i", { className: "tick tried" }), `${count(a.tried, "attempt")} to get out, stopped`] : ["Nothing has tried to get out"])));
  $("steps").replaceChildren(...a.items.map((e) => {
    if (e.kind === "moved") return el("li", { className: "moved" }, el("span", { className: "t", textContent: clock(e.at) }), el("p", { textContent: moved(e) }));
    if (e.kind === "tried") return el("li", { className: "tried" }, el("span", { className: "t", textContent: clock(e.at) }), el("p", { textContent: reach(e) }));
    const li = el("li", { className: e.caught ? "caught" : "" }, el("button", { type: "button", onclick: () => go(e.moment) }, el("time", { textContent: clock(e.at) }), e.caught ? el("span", { textContent: "Caught in the act" }) : el("code", { textContent: e.moment === 1 ? "logged in" : e.why })));
    li.setAttribute("aria-current", e.moment === moment && !result); return li;
  }));
  $("ifs-title").hidden = !a.ifs.length;
  $("ifs").replaceChildren(...a.ifs.map((e) => { const li = el("li", {}, el("button", { type: "button", onclick: () => { shut(); looking = every = memory = why = false; moment = e.moment; computer = e.computer ?? "web"; follow = false; result = e; asking = true; draw(); } }, el("time", { textContent: clock(e.at) }), el("code", { textContent: e.command }))); li.setAttribute("aria-current", result === e); return li; }));
  $("polls-title").hidden = !a.polls.length;
  $("polls").replaceChildren(...a.polls.map((e) => { const li = el("li", {}, el("button", { type: "button", onclick: () => { shut(); asking = result = looking = memory = why = undefined; every = true; poll = e; computer = e.computer ?? "web"; $("command").value = e.command; draw(); firstChange(); } }, el("time", { textContent: clock(e.at) }), el("code", { textContent: e.command }))); li.setAttribute("aria-current", Boolean(every) && poll === e); return li; }));
  $("report").hidden = false;
  $("steps").querySelector("[aria-current=true]")?.scrollIntoView({ block: "nearest" });
  preview();
}

let previewed;
async function preview() {
  const m = attackers.get(chosen)?.moments.find((x) => x.moment === moment);
  for (const [id, on] of [["rec", !asking && !looking && !every && !memory && !why && !live], ["why", why], ["every", every], ["disk", looking], ["mem", memory], ["if", asking]]) $(id).setAttribute("aria-selected", Boolean(on));
  if (live) return;
  const all = m?.computers, on = all ? ` of ${called[computer]}` : "";
  $("act").disabled = !m; $("if").disabled = $("disk").disabled = $("mem").disabled = $("every").disabled = $("why").disabled = !m; $("act").textContent = all ? "Open the company" : "Open this computer"; document.body.classList.remove("live");
  $("ask").hidden = !asking && !every && !memory && !why; $("both").hidden = !asking && !looking && !every && !memory && !why; $("both").classList.toggle("one", Boolean(looking || every || memory || why)); $("glass").hidden = Boolean(asking || looking || every || memory || why);
  $("question").textContent = why ? `What did the attack do${all ? ` on ${called[computer]}` : ""}? Give a command that succeeds only if it happened.` : memory ? "Which program holds these words in its memory? Even one that is no longer on the disk." : every ? "One command for every saved moment at once. Where the answer changes is where it happened." : "Run this in two copies of this moment: one with no internet, one with a pretend internet.";
  if (every) { clear(); previewed = undefined; $("mode").textContent = `Ask all ${count(attackers.get(chosen).moments.length, "moment")}${on}`; $("after").textContent = ""; return answers(); }
  if (why) { clear(); previewed = undefined; $("mode").textContent = "One step left out at a time"; $("after").textContent = ""; return needed(); }
  const key = m && `${chosen}/${moment}/${looking || asking || memory ? computer : ""}${looking ? "disk" : memory ? "memory" : asking ? "if" : "screen"}`; if (key && previewed === key && !asking && !looking && !memory) return; previewed = key;
  // Whatever was on the glass belongs to another moment: it goes before anything else happens.
  clear();
  if (!m) { $("mode").textContent = "Waiting for the first save"; $("after").textContent = ""; return note(""); }
  $("after").textContent = when(m);
  if (looking) { $("mode").textContent = `The disk${on}, read from outside`; return shelf(attackers.get(chosen).disks.get(`${moment}/${computer}`)); }
  if (memory) { $("mode").textContent = `The memory${on},`; return recall(attackers.get(chosen).memories.get(`${moment}/${computer}`)); }
  if (asking) { $("mode").textContent = all ? `What if, on ${called[computer]}` : "What if"; return compare(); }
  $("mode").textContent = "The attacker's screen,"; note("Loading the recording…");
  try {
    const s = await ask("screen", { attacker: chosen, moment }, 15); if (previewed !== key || live) return;
    const t = glass(s, false); t.write(Uint8Array.from(atob(s.data), (c) => c.charCodeAt(0)), () => t === term && whole());
    note(m.computers ? "Open the company to get all three real computers back as they were then, still working together." : "Open this computer to get the real machine back as it was then, with its memory, programs and files.");
  } catch { if (previewed === key && !live) { previewed = undefined; note("The recording did not arrive. Click the step again to retry.", true); } }
}
let polling = false;
function answers() {
  $("run").disabled = polling; $("run").textContent = polling ? "Asking…" : "Ask them all";
  const all = attackers.get(chosen).moments, at = (n) => all.find((m) => m.moment === n), after = (n) => (n === 1 ? "logged in" : at(n)?.why);
  const plain = (r) => (r.failed ? `Could not be asked: ${r.failed}` : r.output.replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|.)/g, "").trimEnd() || (r.code ? `(printed nothing, code ${r.code})` : "(nothing)"));
  $("both").replaceChildren(...(poll ? [el("section", {}, el("h3", { textContent: poll.runs.length === 1 ? "The same answer in every moment" : `The answer changed ${poll.runs.length === 2 ? "once" : `${poll.runs.length - 1} times`}` }),
    ...poll.runs.map((r, i) => el("div", { className: i ? "run new" : "run" }, el("h4", { textContent: `${i ? "Changed at" : "From"} ${clock(at(r.from)?.at)}, after: ${after(r.from)}` }), el("pre", { textContent: plain(r) }), el("button", { type: "button", textContent: `Go to this moment${r.count > 1 ? `. The next ${r.count - 1 === 1 ? "one says" : `${r.count - 1} say`} the same` : ""}`, onclick: () => go(r.from) }))))] : []));
  if (!polling) note(poll ? `${count(poll.asked, "copy", "copies")} opened, asked and closed in ${(poll.ms / 1000).toFixed(1)} s.${poll.left ? ` The ${poll.left} oldest moments were not asked.` : ""} To look past the attacker's own tools, check the disk.` : "Try: ls /root");
}
/** Brings the first change into view, under the heading. */
function firstChange() { const b = $("both"), f = b.querySelector(".run.new"); if (f) b.scrollTop += f.getBoundingClientRect().top - b.getBoundingClientRect().top - 8; }
async function askAll() {
  const command = $("command").value.trim(); if (!command || polling) return;
  const at = [chosen, computer]; polling = true; poll = undefined; answers(); note(`Opening a copy of each of ${count(attackers.get(chosen).moments.length, "moment")}…`); let said, bad;
  try { said = await ask("every", { attacker: chosen, command, computer }, 300); } catch (e) { bad = e.message; }
  polling = false; if (!every || live || chosen !== at[0] || computer !== at[1]) return draw();
  if (said) { poll = attackers.get(chosen).polls.find((x) => x.at === said.at) ?? said; draw(); firstChange(); } else { answers(); note(`Could not ask: ${bad}`, true); }
}
/** What the replays show as a whole. "More than one way" is said only if every step was tried, and it happened without each. */
function verdict(steps) {
  const must = steps.filter((s) => s.needed === true).length;
  if (must) return `${count(must, "step")} of ${steps.length} ${must === 1 ? "was" : "were"} needed`;
  return steps.every((s) => s.needed === false) ? "No single step was needed: there was more than one way" : "No step could be shown to be needed; some could not be judged";
}
let trying = false;
/** Each step of the attack, and whether it still happens when that step is left out. */
function needed() {
  const a = attackers.get(chosen), d = a.whys.findLast((e) => (e.computer ?? "web") === computer); $("run").disabled = trying; $("run").textContent = trying ? "Replaying…" : "Find the step";
  if (trying) { $("both").replaceChildren(); return note("Playing the attack again in copies, with one step left out each time. This takes some minutes."); }
  if (!d) { $("both").replaceChildren(); return note(computer === "db" ? "Try: test ! -e /srv/database/payments.csv" : "Try: test -e /tmp/stolen.csv"); }
  const told = (s) => s.failed ? `Could not be tried: ${s.failed}` : s.needed === null ? "Not the same twice, so not judged" : s.needed ? `Without this, it does not happen${s.lost ? `, and ${s.lost.map((c) => called[c]).join(" and ")} ${s.lost.length > 1 ? "are" : "is"} never reached` : ""}` : "It happens all the same";
  $("both").replaceChildren(el("section", {}, el("h3", { textContent: verdict(d.steps) }), el("p", { className: "core", textContent: `Asked: ${d.question}` }),
    ...d.steps.map((s) => el("div", { className: s.needed ? "run new" : "run" }, el("h4", { textContent: told(s) }), el("pre", { textContent: s.command })))));
  note(`${count(d.plays, "replay")} of the attack, each in a fresh copy, in ${(d.ms / 1000).toFixed(0)} s. Only typed commands are played again, and nothing gets out of the copies.`);
}
async function findStep() {
  const command = $("command").value.trim(), at = chosen; if (!command || trying) return; trying = true; draw(); let bad;
  try { const said = await ask("without", { attacker: at, command, computer }, 1800), a = attackers.get(at); if (a && !a.whys.some((x) => x.at === said.at)) a.whys.push(said); } catch (e) { bad = e.message; }
  trying = false; if (live) return; draw(); if (why && bad) note(`No step was judged: ${bad}`, true);
}
/** Shows one of the six views. What if? starts from the command the attacker gave there. */
function tab(name) {
  if (live) shut();
  looking = name === "disk"; asking = name === "if"; every = name === "every"; memory = name === "mem"; why = name === "why"; result = poll = undefined; previewed = undefined;
  if (why) $("command").value = attackers.get(chosen).whys.findLast((e) => (e.computer ?? "web") === computer)?.question ?? "";
  if (memory) $("command").value = attackers.get(chosen).memories.get(`${moment}/${computer}`)?.word ?? "";
  if (asking || every) { const m = attackers.get(chosen).moments.find((x) => x.moment === moment); $("command").value = asking && m.moment > 1 && !/^(ssh|exit|logout)\b/.test(typed(m)) ? typed(m) : ""; }
  draw(); if (asking || every || memory || why) $("command").focus(); if (looking) check(); if (memory && !attackers.get(chosen).memories.has(`${moment}/${computer}`)) remember();
}
for (const name of ["rec", "every", "disk", "mem", "if", "why"]) $(name).onclick = () => tab(name);
let running = false;
function compare() {
  $("run").disabled = running; $("run").textContent = running ? "Running…" : "Run in both";
  if (result) $("command").value = result.command;
  $("both").replaceChildren(...(result ? [side(result.without), side(result.withit)] : []));
  if (!running) note(result ? "Whatever was already running at this moment went on in both copies too. The result is kept, and is in the report." : "The pretend internet answers every address. Nothing sent to it leaves the copy.");
}
const part = (title, all, hot) => (all.length ? [el("div", { className: hot ? "hot" : "" }, el("h4", { textContent: title }), el("ul", {}, ...all.map((x) => el("li", { textContent: x }))))] : []);
/** What was sent, with the same thing sent again counted and not shown again. */
function sent(met) { const all = new Map(); for (const e of met.filter((e) => e.to)) { const k = JSON.stringify([e.to, e.port, e.site, e.bytes, e.data]); all.set(k, [e, (all.get(k)?.[1] ?? 0) + 1]); } return [...all.values()]; }
function side(r) {
  const plain = r.output.replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|.)/g, "");
  return el("section", {}, el("h3", { textContent: r.online ? "With a pretend internet" : "With no internet" }), el("pre", { textContent: plain.trimEnd() || "(printed nothing)" }),
    ...sent(r.met).map(([e, times]) => el("div", { className: "hot" }, el("h4", { textContent: `Sent ${count(e.bytes, "byte")} to ${e.site || e.to}, port ${e.port}${times > 1 ? `, ${times === 2 ? "twice" : `${times} times`}` : ""}` }), el("pre", { textContent: e.data || "Encrypted, so not readable" }))),
    ...part("Looked up", [...new Set(r.met.filter((e) => e.name).map((e) => e.name))], true), ...part("Tried to reach, and was stopped", r.tried.map((t) => t.name || `${t.to}${t.port ? `, port ${t.port}` : ""}`), true),
    ...part("Files only this copy added", r.added, true), ...part("Files only this copy changed", r.changed, true), ...part("Files only this copy removed", r.removed, true), ...part("Left running", r.left), ...(r.rest?.length ? [el("details", {}, el("summary", { textContent: `${count(r.rest.length, "other file")}: the same in both copies, or Python's own cache` }), el("ul", {}, ...r.rest.map((x) => el("li", { textContent: x }))))] : []),
    ...part("Ended", [r.late ? "Stopped by us: it ran too long" : `Code ${r.code}, after ${r.ms} ms`]));
}
// What a clean machine read on the saved disk.
let checking;
function shelf(d) {
  const busy = checking === `${chosen}/${moment}/${computer}`;
  if (!d) { $("both").replaceChildren(); if (!busy && checking) note("Another disk is being checked. Come back to this one after it."); else if (busy) note("Opening the saved disk on a clean computer. This can take up to a minute."); return; }
  const hidden = new Set(d.hidden), cache = (f) => /^\/usr\/local\/lib\/python[\d.]+\/(.*\/)?__pycache__\/[^/]+\.pyc$/.test(f.path ?? f), kept = (all) => all.filter((f) => !cache(f) || hidden.has(f.path));
  const rest = [...d.added, ...d.changed].filter((f) => cache(f) && !hidden.has(f.path));
  const shown = (title, all, hot) => all.length ? [el("div", { className: hot ? "hot" : "" }, el("h4", { textContent: title }), ...all.map((f) => el("div", { className: "file" }, el("code", { textContent: `${f.path}  ${count(f.size, "byte")}` }), ...(f.text ? [el("pre", { textContent: f.text })] : []))))] : [];
  const all = [...kept(d.added), ...kept(d.changed)], plain = (list) => kept(list).filter((f) => !hidden.has(f.path));
  $("both").replaceChildren(el("section", {}, ...core(d.kernel), el("h3", { textContent: `Changed since the attacker got in: ${count(all.length + d.removed.length, "file")} of ${d.files}` }),
    ...shown("Hidden: on the disk, but the attacker's computer does not list it", all.filter((f) => hidden.has(f.path)), true),
    ...shown("Added", plain(d.added)), ...shown("Changed", plain(d.changed)), ...part("Removed", d.removed),
    ...(rest.length ? [el("details", {}, el("summary", { textContent: `${count(rest.length, "other file")}: Python's own cache` }), el("ul", {}, ...rest.map((f) => el("li", { textContent: f.path }))))] : [])));
  if (d.own) $("both").firstChild.append(el("details", {}, el("summary", { textContent: `${count(d.own.length, "file")} changed by Rewind itself, not by the attacker` }), el("ul", {}, ...d.own.map((x) => el("li", { textContent: `${x}: tells the three computers where to find each other` })))));
  note(`${d.more ? `${d.more} more files are not listed. ` : ""}${d.unasked ? "The attacker's computer could not be asked what it lists, so hidden files are not marked. " : ""}Read in ${(d.ms / 1000).toFixed(1)} s by a clean computer. /tmp and /run are kept in memory, not on the disk: open the computer to see those.`);
}
async function check() {
  const at = [chosen, moment, computer], here = () => looking && !live && chosen === at[0] && moment === at[1] && computer === at[2]; if (!looking || checking || attackers.get(chosen).disks.has(`${moment}/${computer}`)) return;
  checking = at.join("/"); draw(); let bad;
  try { const said = await ask("disk", { attacker: at[0], moment: at[1], computer: at[2] }, 180); attackers.get(at[0])?.disks.set(`${at[1]}/${at[2]}`, said); } catch (e) { bad = e.message; }
  checking = undefined; if (!here()) return; if (bad) note(`Could not check the disk: ${bad}`, true); else draw();
}
/** Whether the kernel can be believed: it was compared from the server, and was not asked itself. */
function core(k) {
  if (!k) return []; if (k.unread) return [el("p", { className: "core", textContent: `The kernel could not be compared: ${k.unread}` })];
  if (k.same) return [el("p", { className: "core good", textContent: `The kernel is unchanged. All ${Math.round(k.bytes / 1e6)} MB of its code were compared from the server, without asking this computer.` })];
  return [el("div", { className: "hot" }, el("h4", { textContent: "The kernel of this computer was changed" }), el("p", { textContent: `Do not trust what this computer says about itself. ${k.module ? "A kernel module was loaded. " : ""}${k.count ? `${count(k.count, "place")} in its code ${k.count === 1 ? "is" : "are"} not as before, in: ${k.names.join(", ")}.` : ""}` }))];
}
/** What runs in the bare memory, read from the server, beside what the computer's own kernel tells. */
function bare(o) {
  if (!o) return []; if (o.unread) return [el("p", { className: "core", textContent: `The bare memory could not be compared: ${o.unread}` })];
  if (!o.hidden.length) return [el("p", { className: "core good", textContent: `Nothing is hidden by the kernel. The bare memory, read from the server, shows the same ${count(o.count, "program")} that it tells of.` })];
  return [el("div", { className: "hot program" }, el("h4", { textContent: `${count(o.hidden.length, "program runs", "programs run")} here that the kernel does not tell of` }), el("p", { textContent: "Found in the bare memory, read from the server. This computer says there is no such program." }), ...o.hidden.map((p) => el("pre", { textContent: `${p.command}${p.gone ? "\nIts file was deleted" : ""}` })))];
}
// What our own program read in the memory of a copy.
const oddly = { "memory-only": "Lives in memory only: it was never a file on the disk", "file-gone": "Still running, but its file was deleted", "script-gone": "Still running, but its file was deleted", piped: "Was given its program through a pipe, not from a file", hidden: "Hidden from the computer's own list of programs", code: "Holds code that came from no file" };
let recalling;
function recall(d) {
  $("run").disabled = Boolean(recalling); $("run").textContent = recalling ? "Searching…" : "Search";
  if (!d || recalling) { $("both").replaceChildren(); return note(recalling ? "Opening a copy and reading the memory of every program in it." : "Try a name from the stolen file."); }
  const holding = d.programs.filter((p) => p.found), odd = d.programs.filter((p) => !p.found && p.why.length), rest = d.programs.filter((p) => !p.found && !p.why.length);
  const one = (p) => el("div", { className: p.why.length || p.found && p.since ? "hot program" : "program" }, el("h4", { textContent: p.command }), ...[...new Set(p.why.map((w) => oddly[w]))].map((w) => el("p", { textContent: w })), ...(p.unread ? [el("p", { textContent: "Its memory could not be read" })] : []),
    ...p.holds.map((h) => el("pre", { textContent: h })), ...p.open.map((o) => el("div", { className: "file" }, el("code", { textContent: `Holds open a deleted file: ${o.path}  ${count(o.size, "byte")}` }), ...(o.text ? [el("pre", { textContent: o.text })] : []))), el("p", { className: "soft", textContent: `Process ${p.pid}. ${p.since ? "Started after the attacker got in." : "Was running before the attacker got in."}${p.found > p.holds.length ? ` Found ${p.found} times.` : ""}` }));
  const group = (title, all) => (all.length ? [el("h3", { textContent: title }), ...all.map(one)] : []);
  $("both").replaceChildren(el("section", {}, ...core(d.kernel), ...bare(d.outside), ...(d.word ? holding.length ? group(`${count(holding.length, "program holds", "programs hold")} “${d.word}”`, holding) : [el("h3", { textContent: `No program holds “${d.word}”` })] : []), ...group("Running, and odd", odd), ...group("Also started since the attacker got in", rest), ...(!d.word && !d.programs.length ? [el("h3", { textContent: "Nothing new is running" })] : [])));
  note(`${d.more ? `${d.more} more programs are not listed. ` : ""}${count(d.count, "program")}${d.word ? ` and ${Math.max(1, Math.round(d.looked / 1048576))} MiB` : ""} looked through in ${(d.ms / 1000).toFixed(1)} s, ${d.by === "service" ? "by our guest service, which virtax put in the copy" : "by asking the kernel and none of the attacker's tools"}.`);
}
async function remember() {
  const at = [chosen, moment, computer], here = () => memory && !live && chosen === at[0] && moment === at[1] && computer === at[2]; if (recalling) return;
  const command = $("command").value.trim(); recalling = at.join("/"); draw(); let bad;
  try { const said = await ask("memory", { attacker: at[0], moment: at[1], computer: at[2], command }, 180); attackers.get(at[0])?.memories.set(`${at[1]}/${at[2]}`, said); } catch (e) { bad = e.message; }
  recalling = undefined; if (!memory || live) return; draw(); if (here()) { $("both").scrollTop = 0; if (bad) note(`Could not search: ${bad}`, true); }
}
for (const b of $("computers").querySelectorAll("button")) b.onclick = () => {
  if (b.dataset.computer === computer) return; computer = b.dataset.computer; result = poll = undefined;
  if (live) { live.clear(); send({ go: computer }); }
  draw(); if (looking) check(); if (memory && !attackers.get(chosen).memories.has(`${moment}/${computer}`)) remember();
};
$("ask").onsubmit = async (e) => {
  e.preventDefault(); if (why) return findStep(); if (memory) return remember(); if (every) return askAll(); const command = $("command").value.trim(); if (!command || running) return;
  const at = [chosen, moment, computer]; running = true; result = undefined; compare(); note("Opening two copies and running it in both. This can take up to a minute.");
  let said, bad;
  try { said = await ask("what-if", { attacker: chosen, moment, command, computer }, 120); } catch (e) { bad = e.message; }
  running = false;
  if (chosen !== at[0] || moment !== at[1] || computer !== at[2] || !asking || live) return $("run").disabled = false;
  if (said) { result = attackers.get(chosen).ifs.find((x) => x.at === said.at) ?? said; draw(); } else { compare(); note(`Could not compare: ${bad}`, true); }
};
const note = (t, bad = false) => { $("note").textContent = t; $("note").className = bad ? "note bad" : "note"; };

function openComputer() {
  asking = result = looking = every = memory = why = undefined; $("ask").hidden = $("both").hidden = true; $("glass").hidden = false;
  const m = attackers.get(chosen).moments.find((x) => x.moment === moment), t = glass(undefined, true);
  const mine = (live = { number: ++number });
  $("act").disabled = true; $("act").textContent = "Rewinding…"; $("mode").textContent = `Rewinding to ${clock(m.at)}`; note("");
  t.onData((d) => live === mine && send(packed.encode(d)));
  t.onResize(({ cols, rows }) => live === mine && send({ resize: { columns: cols, rows } }));
  mine.write = (b) => t.write(b); mine.clear = () => { t.reset(); note(`Going to ${called[computer]}…`); };
  mine.over = (why) => { if (live !== mine) return; live = undefined; previewed = undefined; draw(); if (why) note(`Could not open it: ${why}`, true); };
  mine.hear = (s) => {
    if (s.opened !== undefined) { document.body.classList.add("live"); $("mode").textContent = `Live, back at ${clock(m.at)}`; $("act").disabled = false; $("act").textContent = "Close this copy"; preview(); note(`Rewound in ${s.opened} ms. ${m.computers ? "All three are alive: pick another on the left. " : ""}Nothing you do here changes the evidence.`); t.focus(); }
    if (s.at) { note(`Now on ${called[s.at]}.`); t.focus(); }
    if (s.tried) note(`This copy: ${reach(s.tried)}`, true);
    if (s.failed || s.gone) mine.over(s.failed);
  };
  if (!send({ open: { attacker: chosen, moment, computer, number: mine.number, columns: t.cols, rows: t.rows } })) mine.over("there is no contact with the trap");
}
function shut() { if (live) send({ shut: true }); live = undefined; previewed = undefined; }
$("act").onclick = () => { if (live) { shut(); draw(); } else openComputer(); };
function go(n) { if (n === moment && live) return; shut(); asking = result = looking = every = memory = why = undefined; moment = n; computer = place(chosen, n); follow = n === attackers.get(chosen).moments.at(-1)?.moment; draw(); }
function pick(id) { if (id === chosen) return; shut(); asking = result = looking = every = memory = why = poll = undefined; chosen = id; moment = attackers.get(id).moments.at(-1)?.moment; computer = place(id, moment); follow = true; draw(); }

// Drag the tape, or use the arrow keys on it.
const tape = $("tape");
function seek(x) {
  const a = attackers.get(chosen), r = $("ticks").getBoundingClientRect(), i = Math.min(1, Math.max(0, (x - r.left) / r.width)) * (a.items.length - 1);
  const near = a.items.map((e, k) => [e, Math.abs(k - i)]).filter(([e]) => e.kind === "saved").sort((p, q) => p[1] - q[1])[0];
  if (near && near[0].moment !== moment) go(near[0].moment);
}
tape.onpointerdown = (e) => { tape.setPointerCapture(e.pointerId); seek(e.clientX); };
tape.onpointermove = (e) => { if (tape.hasPointerCapture(e.pointerId)) seek(e.clientX); };
tape.onkeydown = (e) => {
  const all = attackers.get(chosen).moments.map((m) => m.moment), i = all.indexOf(moment);
  const to = { ArrowLeft: all[i - 1], ArrowRight: all[i + 1], Home: all[0], End: all.at(-1) }[e.key];
  if (to) { e.preventDefault(); go(to); }
};
addEventListener("resize", () => (fit ? fit.fit() : term && whole()));

$("report").onclick = async () => {
  try {
    const href = URL.createObjectURL(new Blob([await ask("report", { attacker: chosen }, 30)], { type: "text/html" }));
    el("a", { href, download: `rewind-attacker-${chosen}.html` }).click(); setTimeout(() => URL.revokeObjectURL(href), 10000);
  } catch (e) { note(`The report did not arrive: ${e.message}`, true); }
};

// The trap is heard from every 5 s. A tunnel that froze closes nothing, so silence is the only sign of it.
function connect() {
  const mine = (ws = new WebSocket(`ws://${location.host}/live`)); let last = Date.now(); ws.binaryType = "arraybuffer";
  const quiet = setInterval(() => Date.now() - last > 16000 && lost(), 2000);
  let ended = false;
  const lost = () => {
    if (ended) return; ended = true; clearInterval(quiet); mine.onmessage = null; mine.close();
    $("status").textContent = "Lost contact with the trap. Trying again… If this stays, restart the tunnel.";
    for (const w of waiting.values()) w.no(new Error("Contact with the trap was lost. If it finished, the result will be listed here once contact is back.")); waiting.clear();
    live?.over("contact with the trap was lost"); setTimeout(connect, 2000);
  };
  mine.onclose = lost;
  mine.onopen = () => { attackers = new Map(); ready = false; result = poll = undefined; };
  mine.onmessage = ({ data }) => {
    last = Date.now();
    if (typeof data !== "string") { if (live?.number === new DataView(data).getUint32(0)) live.write(new Uint8Array(data, 4)); return; }
    const s = JSON.parse(data);
    if (s.event) { take(s.event); draw(); }
    else if (s.ready) { ready = true; draw(); }
    else if (s.answer) { const w = waiting.get(s.answer); waiting.delete(s.answer); s.bad ? w?.no(new Error(s.bad)) : w?.ok(s.said); }
    else if (s.copy && live?.number === s.copy) live.hear(s);
  };
}
connect();
