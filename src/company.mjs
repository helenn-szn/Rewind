// A company of three computers on one network, saved together and copied together. `rewind company` tries on a real
// server whether three machines can be saved as they were at one instant, and go on together as a copy.
import { readFileSync } from "node:fs";
import { sleep } from "./cluster.mjs";
const read = (n) => readFileSync(new URL(`../inside/${n}`, import.meta.url), "utf8");
const PROGRAM = read("company.py"), PROVE = read("prove.py");
export const ROLES = { web: "pay-prod-01", db: "pay-db-01", backup: "pay-backup-01" };
const names = Object.keys(ROLES);

export class Company {
  /** Three machines on a network of their own, each from its own point (`points`: by role, or one for all). */
  static async open(cluster, points) {
    const c = new Company(); c.cluster = cluster; c.machines = {};
    c.network = await cluster.client.network.create({ name: "rewind-net", labels: { app: "rewind", role: "company" } });
    try {
      await Promise.all(names.map(async (r) => { c.machines[r] = await cluster.unguarded(points[r] ?? points, c.network, ROLES[r]); }));
      c.addresses = Object.fromEntries(await Promise.all(names.map(async (r) => [r, (await cluster.client.machine.net(c.machines[r], "main")).ip])));
      // A copy has addresses of its own, so its computers are told where the others are now.
      const hosts = `127.0.0.1 localhost\n${names.map((r) => `${c.addresses[r]} ${r} ${ROLES[r]}`).join("\n")}\n`;
      await Promise.all(names.map((r) => c.run(r, ["sh", "-c", "cat > /etc/hosts"], { input: hosts })));
      return c;
    } catch (e) { await c.remove(); throw e; }
  }
  run(role, command, options) { return this.cluster.run(this.machines[role], command, options); }
  /** All three as they were at one instant: none runs while any is saved. */
  async save(labels) {
    const { cluster } = this; let points;
    await cluster.held(Object.values(this.machines), async () => { points = await Promise.allSettled(names.map((r) => cluster.save(this.machines[r], { ...labels, computer: r }))); });
    const bad = points.find((p) => p.status === "rejected");
    if (bad) { for (const p of points) if (p.value) await cluster.client.point.remove(p.value).catch(() => {}); throw bad.reason; }
    return Object.fromEntries(names.map((r, i) => [r, points[i].value]));
  }
  async remove() { await Promise.all(Object.values(this.machines).map((m) => this.cluster.remove(m).catch(() => {}))); await this.cluster.client.network.remove(this.network).catch(() => {}); }
}

export async function tryCompany({ cluster, say = console.log, rounds = 5 }) {
  let bad = 0; const check = (what, ok, detail = "") => { if (!ok) bad++; say(`  ${ok ? "PASS" : "FAIL"}  ${what}${detail ? `: ${detail}` : ""}`); return ok; };
  const { client } = cluster, open = [], saved = [], run = String(Date.now());
  const company = async (points) => { const from = performance.now(), c = await Company.open(cluster, points); c.ms = Math.round(performance.now() - from); open.push(c); return c; };
  const drop = async (c) => { open.splice(open.indexOf(c), 1); await c.remove(); };
  const ask = async (c) => Object.fromEntries(await Promise.all(names.map(async (r) => { const a = await c.run(r, ["python3", "-c", PROGRAM, "ask", r]); try { return [r, JSON.parse(a.out)]; } catch { throw new Error(`${r} gave no answer: ${(a.err || a.out).trim().split("\n").at(-1)}`); } })));
  const story = (s) => names.map((r) => s[r].broken).filter(Boolean).join("; "), count = (s) => names.map((r) => `${r} ${s[r].have}`).join(", ");
  /** Whether payments come through to the last computer again. */
  const goesOn = async (c, seconds = 25) => { const first = await ask(c); let s = first; for (const from = performance.now(); performance.now() - from < seconds * 1000; ) { await sleep(300); s = await ask(c); if (s.backup.have > first.backup.have + 100 && s.web.acked > first.web.acked + 100) return [true, s]; } return [false, s]; };
  try {
    say("\n1. A company of three computers, taking payments");
    const real = await company(await cluster.start());
    for (const r of ["backup", "db", "web"]) { const p = await cluster.launch(real.machines[r], ["python3", "-u", "-c", PROGRAM, r], { keep: true, as: "company" }); p.exit?.catch(() => {}); }
    let ok; for (let i = 0; !ok && i < 40; i++) try { await ask(real); ok = true; } catch { await sleep(250); }
    let [on, s] = await goesOn(real); check("payments go from web to db to backup", on && !story(s), count(s));

    say(`\n2. Saved together, ${rounds} times, while payments go on`);
    const held = [];
    for (let i = 1; i <= rounds; i++) { saved.push(await real.save({ attacker: `company-${run}`, moment: String(i) })); held.push(Math.round(cluster.lastHeld)); await sleep(300); }
    [on, s] = await goesOn(real); check("the company itself goes on and lost no payment", on && !story(s), `held still for ${held.join(", ")} ms. ${story(s) || count(s)}`);

    say("\n3. Copies of the whole company");
    let whole = 0; const took = [], why = [];
    for (const points of saved) { const c = await company(points); took.push(c.ms); const [g, x] = await goesOn(c); if (g && !story(x)) whole++; else why.push(story(x) || `stuck at ${count(x)}`); await drop(c); }
    check("in every copy the three agree, and payments go on", whole === rounds, `${whole} of ${rounds}, a company in ${took.join(", ")} ms${why.length ? `. ${why[0]}` : ""}`);

    say("\n4. The same without holding them still, to see that the check can fail");
    const loose = {}; for (const r of ["backup", "db", "web"]) { loose[r] = await cluster.save(real.machines[r], { attacker: `company-${run}`, moment: "loose", computer: r }); await sleep(200); } saved.push(loose);
    const torn = await company(loose), [, y] = await goesOn(torn, 8); check("saved one after another, the three do not agree", story(y) !== "", story(y) || "they agreed, so step 3 proves less"); await drop(torn);

    say("\n5. One company cannot reach another");
    const other = await company(saved[0]), door = `${real.addresses.db}:5432`, own = `${other.addresses.db}:5432`;
    const r = JSON.parse((await other.run("web", ["python3", "-c", PROVE, "reach", own, door])).out);
    check("a copy reaches its own db, and not the first company's", r[own].startsWith("open") && r[door].startsWith("blocked"), `own ${r[own].split(" ")[0]}, the other ${r[door]}`);
  } catch (e) { check("all steps ran", false, `${e.message} ${e.failure ? JSON.stringify(e.failure) : ""}`); }
  for (const c of [...open]) await drop(c);
  for (const s of saved) for (const p of Object.values(s)) await client.point.remove(p).catch((e) => say(`  not removed: ${e.message}`));
  const left = [...await client.machine.list(), ...await client.network.list()].filter((x) => x.labels?.app === "rewind").length;
  say(`\n${bad ? `${bad} FAILED` : "All passed"}. ${left ? `${left} machines or networks are still there (a trap that is running has its own).` : "Nothing is left behind."}`);
  return { bad };
}
