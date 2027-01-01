// A made-up company of three computers on one network: a website, a database and a backup. An attacker gets into the
// first and can go on to the others. The three are saved at one instant and copied together, so a moment is a whole
// company as it was, still at work.
import { readFileSync } from "node:fs";
import { LOCK, MADE as ALL, sleep } from "./cluster.mjs";
const read = (n) => readFileSync(new URL(`../inside/${n}`, import.meta.url), "utf8");
const PROGRAM = read("company.py").replace(/^#.*\n/gm, ""), PROVE = read("prove.py");
export const ROLES = { web: "pay-prod-01", db: "pay-db-01", backup: "pay-backup-01" };
const names = Object.keys(ROLES), MADE = ALL["company-start"];

// All invented, like the rest. The key on the website is there to be found.
const TOOLS = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null; apt-get install -y -qq --no-install-recommends openssh-server openssh-client procps >/dev/null 2>&1
rm -rf /var/lib/apt/lists/*; mkdir -p /run/sshd /root/.ssh /opt/pay; chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -C deploy@pay-prod-01 -f /root/.ssh/id_ed25519
printf 'Host pay-*\\n  StrictHostKeyChecking accept-new\\n  ConnectTimeout 5\\n' > /root/.ssh/config
test -x /usr/sbin/sshd`;
const FILES = {
  web: `printf 'ssh pay-db-01\\nssh pay-backup-01\\n' > /root/.bash_history`,
  db: `mv /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys; rm -rf /root/.ssh/id_ed25519 /root/.ssh/config /srv/payments /var/backups/*; mkdir -p /srv/database
printf 'id,name,card_token,amount\\n1,Ada Example,tok-made-up-0001,120000\\n2,Bola Example,tok-made-up-0002,87500\\n' > /srv/database/payments.csv`,
  backup: `mv /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys; rm -rf /root/.ssh/id_ed25519 /root/.ssh/config /srv/payments /var/backups/*; mkdir -p /srv/backups
printf 'made-up backup of the payments database, 28 December 2026\\n' > /srv/backups/payments-2026-12-28.sql`,
};

/** The first save an attacker's computer goes on from: what is compared with it must be that very one. `sure` is false
 *  for an attack from before this was written down, which is then compared with the save in use now. */
export async function startOf({ cluster, record, attacker, computer, whole }) {
  const began = record.all().find((e) => e.kind === "arrived" && e.attacker === attacker)?.began, id = whole ? began?.[computer] : began?.one;
  if (id) return { from: await cluster.point(id), sure: true };
  return { from: whole ? (await Company.start(cluster))[computer] : await cluster.start(), sure: false };
}

// virtax itself reads and writes this file when a copy is given another name. So it is put in place whole: a file that is
// emptied first and filled a moment later could be read empty by virtax, and be put back without our addresses.
const TELL = "cat > /etc/.hosts && mv /etc/.hosts /etc/hosts";

export class Company {
  /** Three machines on a network of their own, each from its own point (`points`: by computer, or one for all). */
  static async open(cluster, points, role = "company", labels = {}) {
    const c = new Company(); c.cluster = cluster; c.machines = {}; c.guards = {};
    c.network = await cluster.client.network.create({ name: "rewind-net", labels: { app: "rewind", role } });
    try {
      const all = await Promise.allSettled(names.map(async (r) => { const { machine, guard } = await cluster.copy(points[r] ?? points, role, { ...labels, computer: r }, { network: c.network, name: ROLES[r] }); c.machines[r] = machine; if (guard) c.guards[r] = guard; }));
      const bad = all.find((x) => x.status === "rejected"); if (bad) throw bad.reason;
      c.addresses = Object.fromEntries(await Promise.all(names.map(async (r) => [r, (await cluster.client.machine.net(c.machines[r], "main")).ip])));
      await Promise.all(Object.entries(c.guards).map(([r, g]) => g.allow(names.filter((o) => o !== r).map((o) => c.addresses[o]))));
      // A copy has addresses of its own, so its computers are told where the others are now.
      const hosts = c.hosts = `127.0.0.1 localhost\n${names.map((r) => `${c.addresses[r]} ${ROLES[r]} ${r}`).join("\n")}\n`;
      await Promise.all(names.map(async (r) => { const x = await c.run(r, ["sh", "-c", TELL], { input: hosts }); if (x.code !== 0) throw new Error(`${r} was not told where the others are`); }));
      return c;
    } catch (e) { await c.remove(); throw e; }
  }

  /** The company as an attacker finds it, saved while at work: every attacker's copy starts from here. */
  static async start(cluster, say = () => {}, again = false) {
    const { client } = cluster, all = (await client.point.list()).filter((p) => p.ready && p.labels?.role === "company-start" && p.labels.made === MADE), kept = Object.fromEntries(all.map((p) => [p.labels.computer, p]));
    if (!again && names.every((r) => kept[r])) return kept;
    say("Making the company of three computers. This is done once and takes a minute or two...");
    const tools = await cluster.workshop(TOOLS);
    try { for (let tries = 1; ; tries++) { let c; const stopped = [];
     try {
      c = await Company.open(cluster, tools, "golden"); c.tell((e) => stopped.length < 50 && stopped.push(`${e.kind} ${e.computer ?? e.from} to ${e.to ?? e.into}:${e.port}`));
      for (const r of names) {
        const x = await c.run(r, ["sh", "-c", `set -e\n${FILES[r]}\necho ${ROLES[r]} > /etc/hostname; hostname ${ROLES[r]} 2>/dev/null || true; sed -i 's/${ROLES.web}/${ROLES[r]}/' /root/.bashrc\ncat > /opt/pay/ledger.py`], { input: PROGRAM });
        if (x.code !== 0) throw new Error(`${r} could not be made: ${x.err}`);
      }
      for (const r of names) { // still there, now that virtax has given each its name?
        const knows = async () => { const x = await c.run(r, ["cat", "/etc/hosts"]); return names.every((o) => x.out.includes(`${c.addresses[o]} ${ROLES[o]} ${o}\n`)); };
        if (await knows()) continue;
        say(`${r} had lost the addresses of the others, and is told again.`);
        await c.run(r, ["sh", "-c", TELL], { input: c.hosts }); if (!(await knows())) throw new Error(`${r} does not keep the addresses of the others`);
      }
      for (const r of ["backup", "db", "web"]) {
        if (r !== "web") (await cluster.launch(c.machines[r], ["/usr/sbin/sshd", "-D"], { keep: true, as: "sshd" })).exit?.catch(() => {});
        (await cluster.launch(c.machines[r], ["python3", "/opt/pay/ledger.py", r], { keep: true, as: "ledger" })).exit?.catch(() => {});
      }
      const [ok, s] = await goesOn(c); if (!ok || story(s)) throw new Error(`the company does not work: ${story(s) || count(s)}; links ${names.map((r) => `${r} ${s[r].links}`).join(", ")}; at ${names.map((r) => `${r} ${c.addresses[r]}`).join(", ")}; ${[...new Set(stopped)].slice(0, 6).join(", ") || "nothing was stopped"}; db says ${(await c.run("db", ["sh", "-c", "cat /etc/hosts; ip -4 -o addr show 2>&1; ip route get " + c.addresses.backup + " 2>&1"])).out.trim().replace(/\s*\n\s*/g, " | ")}`);
      for (const r of names) { const x = await c.run(r, ["sh", "-c", LOCK]); if (x.code !== 0) throw new Error(`the kernel of ${r} could not be locked: ${x.err}`); }
      return await c.save({ role: "company-start", attacker: "company", moment: "start", made: MADE });
     } catch (e) { if (tries >= 3) throw e; say(`That did not work (${e.message}). Once more...`); } finally { await c?.remove(); }
    } } finally { await client.point.remove(tools).catch(() => {}); }
  }

  run(computer, command, options) { return this.cluster.run(this.machines[computer], command, options); }
  /** What the guards stop, and which computer reached which, from now on. */
  tell(f) {
    const who = Object.fromEntries(Object.entries(this.addresses).map(([r, a]) => [a, r]));
    for (const [r, g] of Object.entries(this.guards)) { g.forget(); g.tell(({ reached, ...t }) => f(reached ? { kind: "moved", from: r, into: who[t.to], protocol: t.protocol, port: t.port } : { kind: "tried", computer: r, ...t })); }
  }
  /** All three as they were at one instant: none runs while any is saved. */
  async save(labels) {
    const { cluster } = this; let points;
    await cluster.held(Object.values(this.machines), async () => { points = await Promise.allSettled(names.map((r) => cluster.save(this.machines[r], { ...labels, computer: r }))); });
    const bad = points.find((p) => p.status === "rejected");
    if (bad) { for (const p of points) if (p.value) await cluster.client.point.remove(p.value).catch(() => {}); throw bad.reason; }
    return Object.fromEntries(names.map((r, i) => [r, points[i].value]));
  }
  async remove() {
    const failed = (await Promise.allSettled(names.filter((r) => this.machines[r]).map((r) => this.cluster.remove(this.machines[r], this.guards[r])))).find((x) => x.status === "rejected");
    await this.cluster.client.network.remove(this.network).catch(() => {}); if (failed) throw failed.reason;
  }
}

const ask = async (c) => Object.fromEntries(await Promise.all(names.map(async (r) => { const a = await c.run(r, ["python3", "-c", PROGRAM, "ask", r]); try { return [r, JSON.parse(a.out)]; } catch { throw new Error(`${r} gave no answer: ${(a.err || a.out).trim().split("\n").at(-1)}`); } })));
export const story = (s) => names.map((r) => s[r].broken).filter(Boolean).join("; "), count = (s) => names.map((r) => `${r} ${s[r].have}`).join(", ");
/** Whether payments come through to the last computer, and what the three say. */
export async function goesOn(c, seconds = 25) {
  const from = performance.now(), late = () => performance.now() - from > seconds * 1000; let first, s;
  while (!first) try { first = await ask(c); } catch (e) { if (late()) throw e; await sleep(250); }
  for (s = first; !late(); ) { await sleep(300); s = await ask(c); if (s.backup.have > first.backup.have + 100 && s.web.acked > first.web.acked + 100) return [true, s]; }
  return [false, s];
}

export async function tryCompany({ cluster, say = console.log, rounds = 5 }) {
  let bad = 0; const check = (what, ok, detail = "") => { if (!ok) bad++; say(`  ${ok ? "PASS" : "FAIL"}  ${what}${detail ? `: ${detail}` : ""}`); return ok; };
  const { client } = cluster, open = [], saved = [], run = String(Date.now());
  const company = async (points) => { const from = performance.now(), c = await Company.open(cluster, points); c.ms = Math.round(performance.now() - from); open.push(c); return c; };
  const drop = async (c) => { open.splice(open.indexOf(c), 1); await c.remove(); };
  try {
    say("\n1. A company of three computers, taking payments");
    const real = await company(await Company.start(cluster, say)), told = []; real.tell((e) => told.push(e));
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

    say("\n6. An attacker who goes from one computer to the next");
    told.length = 0;
    const ssh = (c, to, line) => c.run("web", ["ssh", "-o", "BatchMode=yes", `root@${ROLES[to]}`, line]), gone = await ssh(real, "db", "hostname; cat /srv/database/payments.csv; echo mine > /root/left-here");
    check("the key on the website opens the database", gone.out.includes(ROLES.db) && gone.out.includes("tok-made-up"), gone.out.split("\n")[0] || gone.err.trim());
    const out = JSON.parse((await real.run("db", ["python3", "-c", PROVE, "reach", "1.1.1.1:443", "example.com"])).out); await sleep(500);
    check("from the database there is still no way to the internet", Object.values(out).every((x) => x.startsWith("blocked")));
    if (cluster.guarded) {
      check("the guard told who went where", told.some((e) => e.kind === "moved" && e.from === "web" && e.into === "db" && e.port === 22), told.filter((e) => e.kind === "moved").map((e) => `${e.from} to ${e.into}, port ${e.port}`).join("; "));
      check("and stopped the database on its way out", told.some((e) => e.kind === "tried" && e.computer === "db" && (e.to === "1.1.1.1" || e.name === "example.com")));
    }
    const then = await real.save({ attacker: `company-${run}`, moment: "moved" }); saved.push(then); await ssh(real, "db", "rm /root/left-here");
    const back = await company(then), found = (await ssh(back, "db", "cat /root/left-here")).out.trim(), now = (await ssh(real, "db", "cat /root/left-here")).out.trim();
    check("in the rewound company, what they left on the database is there again", found === "mine" && now === "", `there: ${found || "nothing"}, in the first company: ${now || "deleted"}`);
  } catch (e) { check("all steps ran", false, `${e.message} ${e.failure ? JSON.stringify(e.failure) : ""}`); }
  for (const c of [...open]) await drop(c).catch((e) => say(`  not removed: ${e.message}`));
  for (const s of saved) for (const p of Object.values(s)) await client.point.remove(p).catch((e) => say(`  not removed: ${e.message}`));
  const left = [...await client.machine.list(), ...await client.network.list()].filter((x) => x.labels?.app === "rewind").length;
  say(`\n${bad ? `${bad} FAILED` : "All passed"}. ${left ? `${left} machines or networks are still there (a trap that is running has its own).` : "Nothing is left behind."}`);
  return { bad };
}

/** Makes the company anew, some times over, and lets go of what it made: the one in use, and every attack, stay as they are. */
export async function builds({ cluster, times, say = console.log }) {
  let bad = 0;
  try {
    for (let i = 1; i <= times; i++) {
      const from = performance.now(), slips = []; let made;
      try { made = await Company.start(cluster, (l) => { say(l); if (l.startsWith("That did not work")) slips.push(l); }, true); } catch (e) { slips.push(e.message); say(e.message); }
      if (made) for (const p of Object.values(made)) await cluster.client.point.remove(p);
      if (slips.length) bad++; say(`${slips.length ? "FAIL" : "PASS"}  company ${i} of ${times} made from nothing${slips.length ? "" : ", at the first try"}: ${Math.round((performance.now() - from) / 1000)} s`);
    }
  } finally { await cluster.clean(); }
  say(bad ? `${bad} of ${times} did not work at the first try.` : `All ${times} worked at the first try.`); return { bad };
}
