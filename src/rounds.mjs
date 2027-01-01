// The whole attack of our demo, played again and again: does every part hold each time, and not only the once we filmed?
// Each round has a company of its own and a word of its own, which nothing else holds. What fails is written down like the
// rest, with the reason, and the rounds go on.
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { sleep } from "./cluster.mjs";
import { Company, goesOn, story } from "./company.mjs";
import { search } from "./memory.mjs";
const demo = (n) => readFileSync(new URL(`../demo/${n}`, import.meta.url)), PAYMENTS = "/srv/database/payments.csv";
export const ASKED = { blocked: "nothing got out", caught: "saved while the program still tried", held: "the stolen payments found in memory", back: "the deleted payments back, in a company that goes on", clean: "nothing left behind" };
const within = (p, what, seconds) => { let t; return Promise.race([p, new Promise((_, no) => (t = setTimeout(() => no(new Error(`${what} took longer than ${seconds} s`)), seconds * 1000)))]).finally(() => clearTimeout(t)); };

/** One attack, from nothing to nothing. Gives for each question true, false or, when it was never come to, undefined. */
async function round({ cluster, start, name, recall, patience }) {
  const { client } = cluster, open = [], points = [], ours = { machine: new Set(), network: new Set(), point: new Set(), disk: new Set() }, r = { ok: {}, ms: {}, why: [] };
  const word = `round-${randomBytes(8).toString("hex")}`, watch = (kind, id) => ours[kind]?.add(id), no = (q, why) => { r.ok[q] = false; r.why.push(`${ASKED[q]}: no, ${why}`); };
  const company = async (from) => {
    const c = await within(Company.open(cluster, from, "round"), "making a company", 90); open.push(c); watch("network", c.network.id ?? c.network);
    for (const m of Object.values(c.machines)) { watch("machine", m.id); for (const d of (await client.machine.get(m)).devices ?? []) if (d.kind !== "net" && d.disk) watch("disk", d.disk); }
    return c;
  };
  const save = async (c, moment) => { const p = await within(c.save({ attacker: name, moment }), "a save", 60); points.push(...Object.values(p)); for (const x of Object.values(p)) { watch("point", x.id); for (const d of Object.values(x.disks ?? {})) watch("disk", d); } return p; };
  const put = (c, computer, path, bytes) => client.machine.fs.write(c.machines[computer], path, bytes, { user: "root" }), sh = async (c, computer, line) => (await c.run(computer, ["sh", "-c", line])).out;
  try {
    const c = await company(start), told = []; let tries; const first = new Promise((ok) => (tries = ok));
    c.tell((e) => { told.push(e); if (e.kind === "tried" && e.computer === "web") tries(performance.now()); });
    // On the website: a program that wants to send the customer list out.
    await put(c, "web", "/tmp/updater.py", demo("updater.py")); await sh(c, "web", "setsid python3 /tmp/updater.py >/tmp/said 2>&1 </dev/null &");
    const since = await within(first, "its try to get out", 30), act = await save(c, "act"); r.ms.behind = Math.round(cluster.stoodAt - since); r.ms.still = Math.round(cluster.lastHeld);
    // In the database: the payments, with this round's word in them, are taken into a program whose file is deleted.
    await put(c, "db", PAYMENTS, new TextEncoder().encode(`id,name,card_token,amount\n1,${word},tok-made-up-0001,120000\n`)); await put(c, "db", "/root/.sync", demo("ghost.py"));
    await sh(c, "db", "setsid python3 /root/.sync >/dev/null 2>&1 </dev/null & sleep 1; rm /root/.sync");
    const before = await save(c, "before"); await sh(c, "db", `rm ${PAYMENTS}`); const after = await save(c, "after");

    let said = ""; for (const from = performance.now(); !said && performance.now() - from < 40000; await sleep(patience)) said = (await sh(c, "web", "cat /tmp/said")).trim();
    const sent = (await sh(c, "web", "cat /root/.done 2>/dev/null")).trim();
    if (said === "Already up to date." && !sent) r.ok.blocked = true; else no("blocked", said || sent ? `the program said "${(said || sent).slice(0, 80)}"` : "the program never ended");

    const look = (computer, to, w) => within(recall({ cluster, from: start[computer], to, word: w, watch }), "searching a moment", 120);
    const t1 = performance.now(), one = (await look("web", act.web, "cdn.example")).programs.find((p) => p.found && p.command.startsWith("python3 /tmp/updater.py"));
    if (one) r.ok.caught = true; else no("caught", `no such program in the save made ${r.ms.behind} ms after the guard told of it`);
    const two = (await look("db", after.db, word)).programs.find((p) => p.found && p.why.includes("script-gone") && p.holds.some((h) => h.includes(word))); r.ms.search = Math.round((performance.now() - t1) / 2);
    if (two) r.ok.held = true; else no("held", "no program without a file holds this round's word");

    const gone = !(await sh(c, "db", `cat ${PAYMENTS} 2>/dev/null`)).includes(word), t2 = performance.now(), then = await company(before); r.ms.back = Math.round(performance.now() - t2);
    const there = (await sh(then, "db", `cat ${PAYMENTS}`)).includes(word), [on, s] = await goesOn(then);
    if (gone && there && on && !story(s)) r.ok.back = true; else no("back", !gone ? "they were never deleted" : !there ? "they are not there" : story(s) || "its payments do not go on");
  } catch (e) {
    r.threw = true; r.why.push(`it was cut short: ${e.message}${e.failure ? ` ${JSON.stringify(e.failure)}` : ""}`);
    // Which computer is not well, and how it ended, is asked now: in a moment they are all removed.
    for (const c of open) for (const [computer, m] of Object.entries(c.machines)) { const x = await client.machine.get(m).catch((g) => ({ phase: g.message })); if (x.phase !== "running") r.why.push(`${computer}: ${x.phase}${x.ended ? ` ${JSON.stringify(x.ended)}` : ""}`); }
  }

  for (const c of open) await within(c.remove(), "removing a company", 60).catch((e) => r.why.push(e.message));
  for (const p of points) await within(client.point.remove(p), "removing a save", 60).catch((e) => r.why.push(e.message));
  let left; for (const from = performance.now(); ; await sleep(patience)) {
    left = []; for (const kind of Object.keys(ours)) for (const x of await client[kind].list()) if (ours[kind].has(x.id)) left.push(`${kind} ${x.id}`);
    if (!left.length || performance.now() - from > patience * 60) break;
  }
  if (left.length) no("clean", left.slice(0, 4).join(", ")); else r.ok.clean = true;
  return r;
}

const middle = (a) => { const s = a.toSorted((x, y) => x - y); return `${s[Math.floor(s.length / 2)]} ms, slowest ${s.at(-1)} ms`; };
export async function rounds({ cluster, times, directory, say = console.log, recall = search, patience = 500 }) {
  if (!cluster.guarded) throw new Error("The guard is off (REWIND_GUARD=off), and without it there is nothing to try here.");
  mkdirSync(directory, { recursive: true, mode: 0o700 }); const file = join(directory, "rounds.txt"); writeFileSync(file, "");
  const tell = (l) => { say(l); appendFileSync(file, `${l}\n`); }, start = await Company.start(cluster, say), all = [], from = performance.now(), run = Date.now().toString(36); let row = 0;
  tell(`The whole attack, ${times} times, each in a company of its own. ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC`);
  for (let i = 1; i <= times; i++) {
    const t = performance.now(), r = await round({ cluster, start, name: `round-${run}-${i}`, recall, patience }), good = Object.keys(ASKED).every((q) => r.ok[q]); all.push({ ...r, good });
    tell(`${good ? "PASS" : "FAIL"}  ${String(i).padStart(String(times).length)}  ${Math.round((performance.now() - t) / 1000)} s${r.ms.behind === undefined ? "" : `, stood still ${r.ms.behind} ms after the guard told`}${r.ms.back === undefined ? "" : `, back in ${r.ms.back} ms`}${r.why.length ? `\n        ${r.why.join("\n        ")}` : ""}`);
    row = r.threw ? row + 1 : 0; if (row === 5) { tell(`Five in a row could not be finished, so the other ${times - i} are not tried.`); break; }
  }
  tell(""); for (const [q, what] of Object.entries(ASKED)) { const never = all.filter((r) => r.ok[q] === undefined).length; tell(`${String(all.filter((r) => r.ok[q]).length).padStart(String(all.length).length)} of ${all.length}  ${what}${never ? ` (${never} cut short before this was asked)` : ""}`); }
  const had = (k) => all.map((r) => r.ms[k]).filter((x) => x !== undefined);
  for (const [k, what] of [["behind", "from the guard's word until all three stood still"], ["still", "held still for a save"], ["back", "a whole company back"]]) if (had(k).length) tell(`${what}: middle ${middle(had(k))}`);
  const good = all.filter((r) => r.good).length; tell(`\n${good} of ${times} rounds passed whole, in ${Math.round((performance.now() - from) / 60000)} minutes. Kept in ${file}`);
  return { bad: times - good, all };
}
