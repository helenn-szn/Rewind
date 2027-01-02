// "Which step caused this?": the attack is played again from the first save, in many copies of the company, each time with
// one step left out. Where what happened then does not happen, that step was needed for it. Every replay has computers and
// a network of its own, with the guard in front of each, so nothing gets out of any of them.
import { totalmem } from "node:os";
import { Company } from "./company.mjs";
import { sleep } from "./cluster.mjs";
import { Line } from "./line.mjs";
const PROMPT = /[#$%>] $/, QUIET = 120, LONGEST = 45000, MOST = 30, SECONDS = 20, words = (x, most) => String(x ?? "").slice(0, most);
/** How many at once: a company is three machines of 1 GiB each, and the trap needs room too. */
export const fits = (bytes = totalmem()) => Math.min(4, Math.max(1, Math.floor(bytes / 2 ** 30 / 3) - 3));

/** The steps of an attack. Lines given to one command (<<X ... X) belong to it. Leaving at the end is no step. */
export function steps(commands) {
  const all = []; let until;
  for (const c of commands) {
    if (until) { all.at(-1).push(c); if (c === until) until = undefined; continue; }
    all.push([c]); until = /(?:^|[^<])<<-?\s*(['"]?)([\w.-]+)\1/.exec(c)?.[2];
  }
  while (all.length && /^(exit|logout|clear)$/.test(all.at(-1)[0])) all.pop();
  return all;
}

/** Types as the attacker did: the next line when the prompt is back. Gives how many commands had to be stopped. */
export async function types(shell, all, { longest = LONGEST, pace = 300, columns = 400 } = {}) {
  const line = new Line(columns); let last = performance.now(), over = false, stopped = 0;
  const reading = (async () => { for await (const b of shell.output) { line.take(b); last = performance.now(); } })().catch(() => {}).finally(() => { over = true; });
  const back = async (ended, limit) => { for (const from = performance.now(); !over; await sleep(20)) { if (line.ended > ended && PROMPT.test(line.text) && performance.now() - last > QUIET) return true; if (performance.now() - from > limit) return false; } return true; };
  const write = (s) => shell.write(new TextEncoder().encode(s)).catch(() => {});
  try {
    if (!(await back(-1, 15000))) throw new Error("the copy's terminal gave no prompt");
    for (const step of all) for (const l of step) {
      if (over) return stopped; const ended = line.ended; await write(`${l}\r`);
      if (!(await back(ended, longest))) { stopped++; const now = line.ended; await write("\x03"); await back(now - 1, 5000); }
      await sleep(pace);
    }
    return stopped;
  } finally { await shell.close().catch(() => {}); await Promise.race([reading, sleep(1000)]); }
}

/** `starts` is { one } or the save of each computer, `question` a command that ends well only if it happened. */
export async function causes({ cluster, starts, commands, question, computer = "web", labels = {}, atOnce = fits(), settle = 2500, typing, say = () => {} }) {
  const began = performance.now(), all = steps(commands), whole = !starts.one; let plays = 0;
  if (!all.length) throw new Error("This attacker gave no commands to play again."); if (all.length > MOST) throw new Error(`This attack has ${all.length} steps, and up to ${MOST} can be tried.`);
  if (whole && !starts[computer]) throw new Error("There is no such computer.");
  const play = async (out) => {
    let c; plays++;
    try {
      if (whole) { c = await Company.open(cluster, starts, "without", labels); await sleep(settle); } else c = await cluster.copy(starts.one, "without", labels);
      const at = (r) => (whole ? c.machines[r] : c.machine), reached = new Set(); if (whole) c.tell((e) => e.kind === "moved" && e.port === 22 && reached.add(e.into));
      const happened = async () => {
        const r = await cluster.run(at(computer), ["timeout", "-k", "2", String(SECONDS), "bash", "-c", question], { timeout: SECONDS + 10, user: "root" }), code = Number(r.code);
        if (code >= 124) throw new Error(`the question could not be answered: ${words((r.err || r.out).trim().split("\n").at(-1), 200) || `code ${code}`}`); return code === 0;
      };
      if (out === undefined && (await happened())) throw new Error("The answer is yes before the attacker has done anything. Ask something that only the attack makes true.");
      const stopped = await types(await cluster.shell(at("web"), { columns: 400, rows: 50 }), all.filter((_, i) => i !== out), typing); await sleep(Math.min(settle, 1000));
      return { yes: await happened(), reached: [...reached], stopped };
    } finally { if (c) await (whole ? c.remove() : cluster.remove(c.machine, c.guard)).catch(() => {}); }
  };
  const first = await play(); if (!first.yes) throw new Error("Played again in full, the attack did not end the same way, so no step can be judged. Ask about something its typed commands did.");
  say(`played in full, and it happened. Now ${all.length} times with one step left out, ${atOnce} at a time`);
  const found = [], todo = all.map((_, i) => i);
  // A step is called needed only if it does not happen twice: one replay can go wrong by itself.
  const without = async (i) => {
    const step = { command: words(all[i].join("\n"), 2000) };
    try {
      const a = await play(i), b = a.yes ? a : await play(i); Object.assign(step, { needed: a.yes ? false : b.yes ? null : true });
      const lost = first.reached.filter((r) => !a.reached.includes(r) && !b.reached.includes(r)); if (lost.length) step.lost = lost;
    } catch (e) { step.failed = words(e.message, 300); }
    found[i] = step; say(`without step ${i + 1}: ${step.failed ?? (step.needed === null ? "not the same twice" : step.needed ? "it does not happen" : "it happens all the same")}`);
  };
  await Promise.all(Array.from({ length: Math.min(atOnce, todo.length) }, async () => { for (let i; (i = todo.shift()) !== undefined; ) await without(i); }));
  const last = await play(-1).catch((e) => ({ failed: e.message })); // in full once more: does it still hold?
  if (!last.yes) throw new Error(last.failed ?? "Played in full a second time, it did not happen, so the answers cannot be trusted.");
  return { question, steps: found, reached: first.reached, plays, ms: Math.round(performance.now() - began) };
}

export async function whichStep({ cluster, record, attacker, command, computer, ...more }) {
  if (typeof command !== "string" || !command.trim() || command.length > 4000) throw new Error("Give a command of up to 4000 characters.");
  const mine = record.all().filter((e) => e.attacker === attacker), began = mine.find((e) => e.kind === "arrived")?.began; if (!began) throw new Error("It is not known which save this attack began from.");
  if (mine.some((e) => e.kind === "arrived") && !mine.some((e) => e.kind === "left")) throw new Error("The attacker is still inside. Ask when they have left.");
  const starts = Object.fromEntries(await Promise.all(Object.entries(began).map(async ([r, id]) => [r, await cluster.point(id)])));
  const r = await causes({ cluster, starts, commands: mine.filter((e) => e.kind === "command").map((e) => e.command), question: command, computer: starts.one ? "web" : computer, labels: { attacker: String(attacker) }, ...more });
  return record.add({ kind: "without", attacker, ...(starts.one ? {} : { computer }), ...r });
}

// Ten attacks on the made-up company of which we know the answer, because we wrote them. `needed` counts from 1.
const PAY = "/srv/database/payments.csv", BACK = "/srv/backups/payments-2026-12-28.sql";
export const KNOWN = [
  ["a copy made in the database", ["whoami", "ls /srv", "ssh pay-db-01", `cp ${PAY} /root/copy.csv`, "ls /root"], "db", "grep -q tok- /root/copy.csv", [3, 4]],
  ["the payments fetched to the website", ["uname -a", "cat /root/.bash_history", `scp -q pay-db-01:${PAY} /tmp/p.csv`, "id"], "web", "grep -q tok- /tmp/p.csv", [3]],
  ["fetched, then put aside", [`scp -q pay-db-01:${PAY} /tmp/p.csv`, "ls /tmp", "mkdir -p /opt/pay/old", "mv /tmp/p.csv /opt/pay/old/p.csv"], "web", "grep -q tok- /opt/pay/old/p.csv", [1, 3, 4]],
  ["the payments deleted", ["ssh pay-db-01", "ls -l /srv/database", `rm ${PAY}`, "exit", "whoami"], "db", `test ! -e ${PAY}`, [1, 3]],
  ["the backup emptied from the website", ["hostname", `ssh pay-backup-01 'rm ${BACK}'`, "ssh pay-db-01", "ls", "exit"], "backup", `test ! -e ${BACK}`, [2]],
  ["on through two computers", ["scp -q /root/.ssh/id_ed25519 /root/.ssh/config pay-db-01:/root/.ssh/", "ssh pay-db-01", `scp -q ${PAY} pay-backup-01:/root/loot`, "ls"], "backup", "grep -q tok- /root/loot", [1, 2, 3]],
  ["two ways to the same end, so no one step is needed", ["cp /srv/payments/customers.csv /tmp/c.csv", "whoami", "cat /var/backups/customers-2026-12-27.csv > /tmp/c.csv"], "web", "grep -q example.com /tmp/c.csv", []],
  ["a script written and run", ["cat > /tmp/take.sh <<'X'", "cp /srv/payments/config/.env /root/env.txt", "X", "ls /tmp", "sh /tmp/take.sh"], "web", "grep -q DB_PASSWORD /root/env.txt", [1, 3]],
  ["a step that was undone", ["cp /srv/payments/customers.csv /root/a.csv", "rm /root/a.csv", "cp /srv/payments/customers.csv /root/b.csv"], "web", "test -e /root/b.csv", [3]],
  ["a folder gone into first", ["pwd", "cd /srv/payments", "ls", "cp customers.csv /root/c.csv"], "web", "test -e /root/c.csv", [2, 4]],
];
/** Each of the ten, tried for real: is exactly what was needed called needed? */
export async function tryKnown({ cluster, say = console.log, known = KNOWN, ...more }) {
  const starts = await Company.start(cluster, say); let bad = 0, asked = 0, wrong = 0;
  say(`Which step caused this? ${known.length} attacks of which the answer is known. ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC`);
  for (const [n, [what, commands, computer, question, needed]] of known.entries()) {
    try {
      const r = await causes({ cluster, starts, commands, question, computer, labels: { attacker: `known-${n + 1}` }, ...more }), off = r.steps.flatMap((s, i) => (s.needed === needed.includes(i + 1) ? [] : [`step ${i + 1}, ${s.command.split("\n")[0]}: ${s.failed ?? (s.needed === null ? "not the same twice" : s.needed ? "called needed, and is not" : "needed, and not called so")}`]));
      asked += r.steps.length; wrong += off.length; if (off.length) bad++;
      say(`${off.length ? "FAIL" : "PASS"}  ${String(n + 1).padStart(2)}  ${what}: needed ${needed.join(", ") || "none"} of ${r.steps.length} steps. ${r.plays} replays in ${(r.ms / 1000).toFixed(0)} s${off.map((o) => `\n          ${o}`).join("")}`);
    } catch (e) { bad++; say(`FAIL  ${String(n + 1).padStart(2)}  ${what}: ${e.message}`); }
  }
  say(`\n${known.length - bad} of ${known.length} attacks judged right. ${asked - wrong} of ${asked} steps.`); return { bad };
}
