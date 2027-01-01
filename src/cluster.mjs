// Everything Rewind asks of virtax: the fake server, a private copy per attacker, saves, and rewinding.
import { connect } from "virtax";
import { Guard, checkpoints } from "./guard.mjs";

const TAG = "rewind";
const IMAGE = process.env.REWIND_IMAGE ?? "mirror.gcr.io/library/python:3.13-slim";
export const HOSTNAME = "pay-prod-01"; // what an attacker sees; copies keep it, so no name gives the trap away
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const text = (bytes) => new TextDecoder().decode(bytes);

/** Which making of the first saves is in use. It changes when they do. Older ones stay for the attacks that began from them. */
export const MADE = { start: "2", "company-start": "2" };
/** The last thing done to a machine before its first save: no kernel module can be loaded and no other kernel started
 *  from then on, until it is switched off, not even by root. virtax's own module is there already. */
export const LOCK = `cd /proc/sys/kernel && echo 1 > kexec_load_disabled && echo 1 > modules_disabled && test "$(cat kexec_load_disabled modules_disabled | tr -d '\\n')" = 11`;

/** A save holds a machine still for some milliseconds and virtax refuses other work until it goes on: ask again. */
export async function soon(ask, limit = 15000) {
  for (const from = performance.now(); ; await sleep(5)) {
    try { return await ask(); } catch (e) { if (e.failure?.phase !== "paused" || performance.now() - from > limit) throw e; }
  }
}

// All of it is invented. No real password, key or person.
const DRESS = `set -e
echo ${HOSTNAME} > /etc/hostname; hostname ${HOSTNAME} 2>/dev/null || true
mkdir -p /srv/payments/config /var/backups /root/.ssh
cat > /srv/payments/config/.env <<'X'
APP_ENV=production
DB_HOST=10.0.4.12
DB_USER=payments
DB_PASSWORD=not-a-real-password
X
printf 'id,name,email,balance\\n1,Ada Example,ada@example.com,120000\\n2,Bola Example,bola@example.com,87500\\n' > /srv/payments/customers.csv
cp /srv/payments/customers.csv /var/backups/customers-2026-12-27.csv
printf 'Payments server. Authorised staff only.\\n' > /etc/motd
cat > /root/.bashrc <<'X'
PS1='root@${HOSTNAME}:\\w# '
export HISTFILE=/root/.bash_history TERM=xterm
X`;

/** Why a program could not be put on the machine, in words that help. The usual cause on a new server is Docker or a
 *  firewall: they set Linux to pass on no traffic, and then no machine of virtax reaches the internet. */
export function whyNot({ err, out }) {
  const said = (err || out).trim(), last = said.split("\n").at(-1);
  if (!/failed to (download|fetch)|could not (resolve|connect)|temporary failure resolving/i.test(said)) return last;
  return `its machine could not download programs from the internet (${last})\nOn a server with Docker or a firewall, Linux has to be told to let virtax's machines out. docs/install.md, step 4, says how. The attackers' copies stay shut in.`;
}

export class Cluster {
  static async open() { return new Cluster(await connect()); }
  constructor(client) { this.client = client; this.guarded = process.env.REWIND_GUARD !== "off"; }

  async #machine(role, from, labels = {}, { network: shared, name = HOSTNAME, egress = false } = {}) {
    const { client } = this, all = { app: TAG, role, ...labels };
    // Its own network, so no copy reaches another; nothing may leave.
    const network = shared ?? await client.network.create({ name: `${TAG}-net`, labels: all });
    let made;
    try {
      made = await client.machine.create({
        name, labels: all, from,
        // args is given too: without it virtax adds the image's own argument to our command.
        ...(from.point ? {} : { command: ["sleep"], args: ["infinity"] }),
        devices: [client.machine.device.net({ name: "main", network, egress })],
      });
      return await client.machine.until(made, "running");
    } catch (e) { // half a copy is no copy: leave nothing of it
      if (made) await this.remove(made).catch(() => {}); else if (!shared) await client.network.remove(network).catch(() => {});
      throw e;
    }
  }

  /** The dressed-up fake server, saved: every attacker's copy starts from this save. */
  async start() {
    const kept = (await this.client.point.list()).find((p) => p.labels?.app === TAG && p.labels.role === "start" && p.labels.made === MADE.start);
    if (kept) return kept;
    const golden = await this.#machine("golden", await this.client.image.oci(IMAGE));
    const r = await this.run(golden, ["sh", "-c", `${DRESS}\n${LOCK}`]);
    if (r.code !== 0) throw new Error(`the fake server could not be dressed: ${r.err}`);
    const point = await this.client.machine.capture(golden, { name: `${TAG}-start`, labels: { app: TAG, role: "start", made: MADE.start } }, { wait: true });
    await this.remove(golden); // the save lives on without it
    return point;
  }

  /** A machine dressed as the fake server that may reach the internet, for putting programs on it before any attacker comes. */
  async workshop(script) {
    const m = await this.#machine("golden", await this.client.image.oci(IMAGE), {}, { egress: true });
    try {
      for (const s of [DRESS, script]) { const r = await this.run(m, ["sh", "-c", s], { timeout: 300 }); if (r.code !== 0) throw new Error(`the fake company could not be made: ${whyNot(r)}`); }
      return await this.save(m, { role: "workshop", attacker: "none", moment: "workshop" });
    } finally { await this.remove(m); }
  }

  #turn = Promise.resolve();
  /** A new machine that goes on from a save, its memory, programs and files as they were, with the guard in front
   *  of it: { machine, guard }. A copy that cannot be guarded is removed, never handed out. */
  async copy(point, role, labels, where) {
    const from = await this.client.image.point(point);
    // One at a time, so that the one checkpoint that appears is this machine's.
    const mine = this.#turn.then(async () => {
      const before = this.guarded ? checkpoints() : undefined, machine = await this.#machine(role, from, labels, where);
      if (!this.guarded) return { machine };
      try {
        const now = [...checkpoints()].filter((c) => !before.has(c));
        if (now.length !== 1) throw new Error(`expected one new network checkpoint, found ${now.length}`);
        return { machine, guard: await Guard.on(now[0]) };
      } catch (e) { await this.remove(machine); throw e; }
    });
    this.#turn = mine.catch(() => {});
    return mine;
  }
  /** A copy without our guard, on a network given or its own: only for proving what virtax stops by itself. */
  async unguarded(point, network, name) {
    const from = await this.client.image.point(point), mine = this.#turn.then(() => this.#machine("prove", from, {}, { network, name }));
    this.#turn = mine.catch(() => {});
    return mine;
  }

  /** Holds machines still together while `f` runs, and always lets them go on. Gives what `f` gave; `lastHeld` is for how long, in ms, and `stoodAt` when the last of them stood still. */
  async held(machines, f) {
    const { machine } = this.client, began = performance.now();
    try { await Promise.all(machines.map((m) => soon(() => machine.pause(m, { wait: true })))); this.stoodAt = performance.now(); return await f(); }
    finally { await Promise.all(machines.map((m) => machine.resume(m, { wait: true }).catch((e) => { if (e.failure?.class !== "conflict") throw e; }))); this.lastHeld = performance.now() - began; }
  }
  /** A save of the very moment something was told of, at `since`: the machine is held still first, and saved then. Gives the
   *  save and how many ms after `since` the machine stood still. */
  async caught(machine, labels, since) { const point = await this.held([machine], () => this.save(machine, labels)); return { point, behind: Math.round(this.stoodAt - since) }; }
  /** A save is whole or it is not there: what a failed one leaves in virtax is removed, and the failure is passed on. */
  async save(machine, labels) {
    const all = { app: TAG, role: "moment", ...labels };
    try { return await soon(() => this.client.machine.capture(machine, { name: `${TAG}-${labels.attacker}-${labels.moment}`, labels: all }, { wait: true })); }
    catch (e) {
      const half = (await this.client.point.list().catch(() => [])).filter((p) => p.of === machine.id && !p.ready && Object.entries(all).every(([k, v]) => p.labels?.[k] === v));
      for (const p of half) await this.client.point.remove(p).catch(() => {});
      throw e;
    }
  }

  async run(machine, command, options = {}) {
    const r = await soon(() => this.client.machine.exec(machine, command, { timeout: 60, ...options }));
    return { code: r.code, out: text(r.output), err: text(r.errors) };
  }
  /** Starts a program that goes on by itself, and gives what it writes. */
  launch(machine, command, options) { return soon(() => this.client.machine.spawn(machine, command, options)); }
  shell(machine, terminal) { return soon(() => this.client.machine.connect(machine, { shell: "/bin/bash", user: "root", terminal })); }
  point(id) { return this.client.point.get(id); }

  async remove(machine, guard) {
    await guard?.off();
    await this.client.machine.stop(machine, { force: true, wait: true }).catch(() => {});
    const seen = machine.devices ? machine : await this.client.machine.get(machine).catch(() => machine);
    await this.client.machine.remove(machine, { disks: "all" });
    // Its network goes with it, unless another machine is still on it: then that one takes it along.
    for (const d of (seen.devices ?? []).filter((d) => d.kind === "net")) await this.client.network.remove(d.network).catch(() => {});
  }

  /** The room in virtax's pool, in bytes. It keeps a part for what is new, and once only that is left, disks that exist
   *  already wait for room and all work on them with them. What is handed to a worker is still free until a layer
   *  holds it: a single server is handed all of it. `low` is told while a tenth is still left above it. */
  async room() {
    const p = await this.client.cluster.pool(), sum = (k) => p.volumes.reduce((n, v) => n + Number(v[k]), 0), size = sum("size"), free = size - sum("used"), left = Math.max(0, free - Number(p.reserve));
    return { size, left, low: left < size / 10, words: `${(left / 2 ** 30).toFixed(1)} of ${(size / 2 ** 30).toFixed(0)} GiB of virtax's pool is free to use` };
  }

  /** Removes all Rewind made and nothing else: it goes by the label, never by name. What virtax does not remove within
   *  `patience` ms is told and left for the next time, so that one machine that is stuck does not hold up all else. */
  async clean({ saves = false, attacks = false, patience = 30000, say = () => {} } = {}) {
    const { client } = this, left = [];
    const each = async (what, list, f) => {
      const todo = list.filter((x) => x.labels?.app === TAG); if (!todo.length) return; say(`Clearing away ${todo.length} old ${what}${todo.length === 1 ? "" : "s"}...`);
      let late; const over = new Promise((r) => { late = setTimeout(r, patience, "over"); }), still = new Set(todo);
      const work = Promise.all(Array.from({ length: 8 }, async () => { for (let x; (x = todo.shift()); ) await f(x).catch((e) => left.push(`${x.name}: ${e.message}`)).finally(() => still.delete(x)); }));
      if ((await Promise.race([work, over])) === "over") { todo.length = 0; left.push(`${still.size} ${what}${still.size === 1 ? "" : "s"} virtax did not remove in ${patience / 1000} s: ${[...still].slice(0, 3).map((x) => x.name).join(", ")}`); }
      clearTimeout(late);
    };
    await each("machine", await client.machine.list(), (m) => this.remove(m));
    // An attack is kept. What a proof or a check that was cut short left behind is not.
    await each("save", (await client.point.list()).filter((p) => saves || (attacks && (p.labels?.role === "moment" || (p.labels?.role in MADE && p.labels.made !== MADE[p.labels.role]))) || /^(prove-|round-|disk-|bench$)/.test(p.labels?.attacker ?? "")), (p) => client.point.remove(p));
    await each("disk", await client.disk.list({ unused: true }), (d) => client.disk.remove(d));
    await each("network", await client.network.list(), (n) => client.network.remove(n));
    return left;
  }
  close() { return this.client.close(); }
}
