#!/usr/bin/env node
// rewind up [company] [guest] | prove [saves] | bench [copies] | list | open <attacker> <moment> [computer] | company [new [times]] | rounds [times] | causes | fresh | service [remove] | clean [--saves]
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { hostname, release } from "node:os";
import { randomBytes } from "node:crypto";
import { Cluster } from "./cluster.mjs";
import { Record } from "./record.mjs";
import { openDoor } from "./receptionist.mjs";
import { openScreen } from "./web.mjs";
import { prove } from "./prove.mjs";
import { Company, builds, tryCompany } from "./company.mjs";
import { rounds } from "./rounds.mjs";
import { alone } from "./alone.mjs";
import { tryKnown } from "./without.mjs";
const directory = process.env.REWIND_DATA ?? "data", [what, ...rest] = process.argv.slice(2);
const record = new Record(directory);

/** Whether a trap runs here already. This is asked first, because setting a trap clears away the machines of the last. */
const taken = (port) => new Promise((ok, no) => { const s = createServer(); s.once("error", (e) => (e.code === "EADDRINUSE" ? ok(true) : no(e))); s.listen(port, "127.0.0.1", () => s.close(() => ok(false))); });
async function up() {
  for (const p of [Number(process.env.REWIND_PORT ?? 2222), Number(process.env.REWIND_SCREEN ?? 7700)]) if (p && (await taken(p))) throw new Error(`A trap is already running here (port ${p} is taken). Stop it with Ctrl+C in its own window, or, if that window is gone, with:\n\n  pkill -INT -f '[r]ewind.mjs up'\n\nThen wait a few seconds and set the trap again.`);
  const cluster = await Cluster.open();
  for (const l of await cluster.clean({ say: console.log })) console.log(`Left over, and tried again next time: ${l}`);
  const room = await cluster.room().catch((e) => ({ words: `The room in virtax's pool is not known (${e.message})` })); console.log(`${room.words}.${room.low ? " THAT IS LOW: saves may soon wait for room. ./rewind fresh removes the saves of all attacks so far." : ""}`);
  const whole = rest.includes("company"), guests = rest.includes("guest") && { password: randomBytes(12).toString("base64url"), most: 2, minutes: 30 };
  if (guests && !cluster.guarded) throw new Error("The guard is off (REWIND_GUARD=off), so no guest from the internet is let in.");
  const made = whole ? { company: await Company.start(cluster, console.log) } : (console.log("Preparing the fake server..."), { start: await cluster.start() });
  const door = await openDoor({ cluster, record, directory, ...made, port: Number(process.env.REWIND_PORT ?? 2222), ...(guests ? { guests, address: "0.0.0.0" } : {}) });
  const screen = await openScreen({ cluster, record, port: Number(process.env.REWIND_SCREEN ?? 7700) });
  console.log(`The trap is set${whole ? ", a company of three computers for each attacker" : ""}${guests ? "" : ", on this server only"}${cluster.guarded ? ", with the guard on every copy" : ". THE GUARD IS OFF (REWIND_GUARD=off)"}.

${guests ? `Give it an address on the internet, in another window here:  boxd machine expose ${door.port}
Invite your guest:  ssh -p <the port it tells> root@<the name it tells>   (password: ${guests.password})
At most ${guests.most} are let in at once, and the door shuts by itself after ${guests.minutes} minutes. Take the address away after that:  boxd machine expose ${door.port} --remove` : `Be the attacker, on this server:  ssh -p ${door.port} root@127.0.0.1   (password: admin)`}
See the screen, from your laptop:  ssh -N -o ServerAliveInterval=10 -o ExitOnForwardFailure=yes -L ${screen.port}:127.0.0.1:${screen.port} ${release().includes("boxd") ? `${hostname()}.boxd` : "<this server>"}
                   and then open:  ${screen.link}
The link carries the key: keep it to yourself. Stop the trap with Ctrl+C.
`);
  await new Promise((r) => { process.once("SIGINT", r); process.once("SIGTERM", r); });
  console.log("\nClosing the trap; the saves stay."); await screen.close(); await door.close(); await cluster.clean(); await cluster.close(); process.exit(0);
}
function list() {
  const moments = record.moments();
  if (!moments.length) return console.log("Nothing saved yet.");
  let last; for (const m of moments) { if (m.attacker !== last) console.log(`\nAttacker ${(last = m.attacker)}`); console.log(`  moment ${String(m.moment).padStart(2)}  ${m.at.slice(11, 19)}  ${m.caught ? `caught in the act, ${m.why}` : m.why}`); }
  console.log(`\nOpen one:  ./rewind open <attacker> <moment>`);
}
async function open(attacker, moment, computer = "web") {
  const m = record.moment(Number(attacker), Number(moment));
  if (!m) throw new Error("no such moment; see ./rewind list");
  const cluster = await Cluster.open(), from = performance.now();
  const { machine, guard } = await cluster.copy(await cluster.point(m.points?.[computer] ?? m.point), "rewind", { attacker: String(m.attacker), moment: String(m.moment) });
  console.log(`This is attacker ${m.attacker}'s computer ${m.caught ? "while" : "just after:"} ${m.why}\n(rewound in ${Math.round(performance.now() - from)} ms; a copy, so nothing here changes the evidence. Type exit to leave.)\n`);
  const { stdin, stdout } = process, shell = await cluster.shell(machine, { columns: stdout.columns ?? 80, rows: stdout.rows ?? 24 });
  stdin.setRawMode?.(true); stdin.on("data", (b) => shell.write(b).catch(() => {}));
  stdout.on("resize", () => shell.resize({ columns: stdout.columns, rows: stdout.rows }).catch(() => {}));
  for await (const b of shell.output) stdout.write(b);
  stdin.setRawMode?.(false); stdin.pause(); await cluster.remove(machine, guard); await cluster.close(); process.exit(0);
}
/** Begins again with no attacks. Their saves are removed for good; what was written down is put aside and kept. */
async function fresh() {
  if (await taken(Number(process.env.REWIND_SCREEN ?? 7700))) throw new Error("A trap is running here. Stop it first, with Ctrl+C in its own window.");
  const c = await Cluster.open(); console.log(`Before: ${(await c.room()).words}.`);
  for (const l of await c.clean({ attacks: true, patience: 180000, say: console.log })) console.log(`Left over: ${l}`);
  const to = record.aside(); if (to) console.log(`What was written down is kept in ${to}`);
  const loose = (await c.client.disk.list({ unused: true }).catch(() => [])).filter((d) => !d.frozen); if (loose.length) console.log(`${loose.length} disks belong to no machine, and are not marked as ours, so they are left.`);
  await new Promise((r) => setTimeout(r, 5000)); console.log(`After:  ${(await c.room()).words}. The next attacker is attacker 1.`); await c.close();
}
/** Puts our memory and disk tools into virtax itself, as a guest service of it, or takes them back. */
async function service() {
  const { install, uninstall } = await import("./service.mjs");
  if (await taken(Number(process.env.REWIND_SCREEN ?? 7700))) throw new Error("A trap is running here. Stop it first, with Ctrl+C in its own window.");
  await (rest[0] === "remove" ? uninstall({}) : install({ open: () => Cluster.open() }));
}
async function clean() { const c = await Cluster.open(); const left = await c.clean({ saves: rest.includes("--saves") }); console.log(left.length ? left.join("\n") : "Clean."); await c.close(); }
/** How fast, and how many at once: real copies, guarded, all inside at the same time. */
async function bench(asked) {
  const n = Math.min(100, Math.max(1, Number(asked) || 20)), cluster = await Cluster.open(), start = await cluster.start(), all = [];
  const free = () => Number(/MemAvailable:\s+(\d+)/.exec(readFileSync("/proc/meminfo", "utf8"))[1]) / 1024;
  const timed = async (f) => { const t = performance.now(); await f(); return performance.now() - t; };
  const tell = (what, ms) => { const s = ms.toSorted((a, b) => a - b), at = (q) => Math.round(s[Math.min(s.length - 1, Math.floor(q * s.length))]); console.log(`${what.padEnd(46)} median ${at(0.5)} ms, 95th percentile ${at(0.95)} ms, slowest ${Math.round(s.at(-1))} ms`); };
  const before = free(); let ok = 0;
  try {
    const made = []; for (let i = 0; i < n; i++) made.push(await timed(async () => all.push(await cluster.copy(start, "bench"))));
    tell(`${n} private copies, each with its guard`, made);
    await Promise.all(all.map(async (c, i) => { await cluster.run(c.machine, ["sh", "-c", `echo ${i} > /root/mine`]); }));
    console.log(`${"memory all of them took".padEnd(46)} ${Math.round(before - free())} MiB, ${Math.round((before - free()) / n)} MiB each (each machine has 1024 MiB)`);
    const points = [], saved = []; for (const [i, c] of all.entries()) saved.push(await timed(async () => points.push(await cluster.save(c.machine, { attacker: "bench", moment: String(i) }))));
    tell("saving one, with all the others running", saved);
    const back = []; for (const [i, p] of points.slice(0, 10).entries()) { let c; // each is closed again, so that the first copies are all that fills the server
      try { back.push(await timed(async () => { c = await cluster.copy(p, "bench"); const r = await cluster.run(c.machine, ["cat", "/root/mine"]); if (r.out.trim() === String(i)) ok++; })); } finally { if (c) await cluster.remove(c.machine, c.guard); }
    }
    tell("rewinding, up to a first answer from inside", back);
    console.log(`${"rewound copies that held their own data".padEnd(46)} ${ok} of ${back.length}`);
    for (const p of points) await cluster.client.point.remove(p).catch(() => {});
  } finally { for (const c of all) await cluster.remove(c.machine, c.guard).catch((e) => console.log(e.message)); await cluster.clean(); await cluster.close(); }
  process.exit(0);
}
async function proof(asked) {
  const cluster = await Cluster.open(); let bad = 1;
  try { ({ bad } = await prove({ cluster, directory, saves: Math.min(500, Math.max(1, Number(asked) || 100)) })); } finally { await cluster.close(); }
  process.exit(bad ? 1 : 0);
}
async function company() { const cluster = await Cluster.open(); let bad = 1; try { ({ bad } = rest[0] === "new" ? await builds({ cluster, times: Math.min(20, Math.max(1, Number(rest[1]) || 5)) }) : await tryCompany({ cluster })); } finally { await cluster.close(); } process.exit(bad ? 1 : 0); }
/** The whole attack, again and again. */
async function again(asked) {
  const cluster = await Cluster.open(); let bad = 1;
  try { ({ bad } = await rounds({ cluster, directory, times: Math.min(500, Math.max(1, Number(asked) || 10)) })); } finally { await cluster.close(); }
  process.exit(bad ? 1 : 0);
}
/** Ten attacks with a known answer, each played again with one step left out. */
async function causes() { const cluster = await Cluster.open(); let bad = 1; try { ({ bad } = await tryKnown({ cluster })); } finally { await cluster.clean(); await cluster.close(); } process.exit(bad ? 1 : 0); }
const commands = { up, causes, company, rounds: () => again(rest[0]), prove: () => proof(rest[0]), bench: () => bench(rest[0]), list, open: () => open(...rest), fresh, service, clean };
if (!commands[what]) { console.log("usage: ./rewind up [company] [guest] | prove [saves] | bench [copies] | list | open <attacker> <moment> [computer] | company [new [times]] | rounds [times] | causes | fresh | service [remove] | clean [--saves]"); process.exit(2); }
try { if (!["list", "open"].includes(what)) await alone(); await commands[what](); } catch (e) { console.error(e.message, e.failure ? JSON.stringify(e.failure) : ""); process.exit(1); }
