// The front door. It speaks SSH, gives each visitor a private copy, of one computer or of a whole company, and saves
// that copy after every command.
import ssh2 from "ssh2";
import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sleep } from "./cluster.mjs";
import { Company } from "./company.mjs";

const PASSWORDS = new Set(["admin", "password", "123456", "root", "letmein"]); // weak on purpose
const CAUGHT = 12; // saves of one attacker made because a program tried to get out, at most
const QUIET = 250, LONGEST = 3000; // ms: a command is taken as done once its output rests, or after this long

function hostKey(directory) {
  const file = join(directory, "host_key");
  if (!existsSync(file)) writeFileSync(file, ssh2.utils.generateKeyPairSync("ed25519").private, { mode: 0o600 });
  return readFileSync(file);
}

/** Turns keystrokes into the command lines they make. */
export class Typed {
  #line = ""; #cut = ""; #letters = new TextDecoder();
  take(bytes) {
    // A key or the end of a paste is told by several bytes, which may come in two parts: the first waits for the rest.
    const all = this.#cut + this.#letters.decode(bytes, { stream: true }), done = []; this.#cut = /\x1b(\[[0-9;?]*[ -/]*|O)?$/.exec(all)?.[0] ?? "";
    for (const c of all.slice(0, all.length - this.#cut.length).replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|O.)/g, "")) {
      if (c === "\r" || c === "\n") { if (this.#line.trim()) done.push(this.#line.trim()); this.#line = ""; }
      else if (c === "\x7f" || c === "\b") this.#line = this.#line.slice(0, -1);
      else if (c === "\x03" || c === "\x15") this.#line = "";
      else if (c >= " ") this.#line += c;
    }
    return done;
  }
}

export class Visit {
  #moment = 0; #saving = Promise.resolve(); #lastOutput = 0; #during; #met = new Set(); #catches = 0;
  constructor({ cluster, record, say, attacker, machine, guard, company }) {
    Object.assign(this, { cluster, record, say, attacker, machine, guard, company });
    company?.tell((e) => { const since = performance.now(); record.add({ ...e, attacker }); if (e.kind === "tried") this.catch(e, since); say(e.kind === "moved" ? `attacker ${attacker}: went from ${e.from} to ${e.into}, port ${e.port}` : `attacker ${attacker}: STOPPED ${e.computer} to ${e.name || e.to}${e.port ? `, port ${e.port}` : ""}`); });
    guard?.tell((t) => {
      const since = performance.now(); record.add({ kind: "tried", attacker, ...t }); this.catch(t, since);
      say(`attacker ${attacker}: STOPPED ${t.protocol} to ${t.name || t.to}${t.port ? `, port ${t.port}` : ""}`);
    });
  }

  /** A program has just tried to get out, and waits for an answer that never comes. It is saved as it waits: after the
   *  command it may be gone, and with it what it was about to send. The same address is caught once for each command. */
  catch({ protocol, name, to, port, computer }, since) {
    const where = `${computer ?? ""}/${name || to}/${port ?? ""}`; if (!this.#moment || this.over || this.#met.has(where) || this.#catches >= CAUGHT) return;
    this.#met.add(where); this.#catches++; this.save(`trying to reach ${name || to}${port && !name ? `, port ${port}` : ""}`, { protocol, name, to, port, computer }, since);
  }

  /** Saves in turn, never two at once. A save that fails is told and does not end the visit. */
  save(why, caught, since) {
    const during = this.#during;
    return (this.#saving = this.#saving.then(async () => {
      const moment = ++this.#moment, from = performance.now();
      try {
        const labels = { attacker: String(this.attacker), moment: String(moment) }, all = this.company && (await this.company.save(labels)), one = !all && caught && (await this.cluster.caught(this.machine, labels, since));
        const point = all ? all.web : one ? one.point : await this.cluster.save(this.machine, labels), behind = caught && (all ? Math.round(this.cluster.stoodAt - since) : one.behind);
        const ms = Math.round(performance.now() - from);
        this.record.add({ kind: "saved", attacker: this.attacker, moment, why, point: point.id, ...(all ? { points: Object.fromEntries(Object.entries(all).map(([r, p]) => [r, p.id])) } : {}), ...(caught ? { caught, during, behind } : {}), ms });
        this.say(`attacker ${this.attacker}: saved moment ${moment} in ${ms} ms, ${caught ? `CAUGHT ${behind} ms after it was seen ${why}` : `after: ${why}`}`);
      } catch (e) {
        this.record.add({ kind: "not-saved", attacker: this.attacker, moment, why, error: e.message });
        this.say(`attacker ${this.attacker}: moment ${moment} NOT saved: ${e.message}`);
      }
    }));
  }
  wrote() { this.#lastOutput = performance.now(); }
  async ran(command) {
    this.record.add({ kind: "command", attacker: this.attacker, command }); this.#during = command; this.#met.clear();
    const from = performance.now(); this.wrote();
    while (performance.now() - this.#lastOutput < QUIET && performance.now() - from < LONGEST) await sleep(25);
    if (!this.over) await this.save(command); // after `exit` there is no computer left to save
  }
  settled() { return this.#saving; }
  end() { return this.company ? this.company.remove() : this.cluster.remove(this.machine, this.guard); }
}

export async function openDoor({ cluster, record, start, company, directory, port = 2222, address = "127.0.0.1", say = console.log, ready = 1, guests }) {
  let next = record.nextAttacker(), closing = false, inside = 0;
  const starts = company ? Object.fromEntries(Object.entries(company).map(([r, p]) => [r, p.id])) : { one: start.id };
  const visits = new Set(), peers = new Set(), key = guests && createHash("sha256").update(guests.password).digest();
  // For someone invited from the internet: only the password made for them opens, for a short while, and to few at once.
  const opens = (p) => (guests ? timingSafeEqual(createHash("sha256").update(p).digest(), key) : PASSWORDS.has(p));
  // One computer, or a company of three. A company is given a moment to find each other at their new addresses.
  const make = async () => { if (!company) return cluster.copy(start, "attacker"); const c = await Company.open(cluster, company, "attacker"); await sleep(2500); return { machine: c.machines.web, company: c }; };
  // Copies made ahead, so a visitor never waits for one.
  const pool = []; let filling = Promise.resolve();
  const fill = () => (filling = filling.then(async () => { while (!closing && pool.length < ready) pool.push(await make()); }).catch((e) => say(`no copy made ahead: ${e.message}`)));
  await fill();
  const take = async () => { const m = pool.shift(); if (m) { fill(); return m; } return make(); };

  const server = new ssh2.Server({ hostKeys: [hostKey(directory)], ident: "OpenSSH_9.2p1 Debian-2+deb12u3" }, (peer, info) => {
    let visit, wrong = 0;
    peer.on("error", () => {}); if (guests && peers.size >= 20) return peer.end(); peers.add(peer); peer.on("close", () => peers.delete(peer));
    const late = guests && setTimeout(() => !visit && peer.end(), 30000); if (late) peer.on("close", () => clearTimeout(late));
    peer.on("authentication", (a) => {
      if (a.method !== "password") return a.reject(["password"]);
      const right = opens(a.password); if (!guests) record.add({ kind: "login-tried", from: info.ip, user: a.username, password: a.password });
      if (right && !(guests && inside >= guests.most)) { inside++; peer.on("close", () => inside--); return a.accept(); }
      a.reject(["password"]); if (guests && (right || ++wrong >= 3)) peer.end();
    });
    const begin = () => (visit ??= (async () => {
      const attacker = next++, from = performance.now(), { machine, guard, company } = await take();
      const v = new Visit({ cluster, record, say, attacker, machine, guard, company });
      visits.add(v);
      const ms = Math.round(performance.now() - from);
      record.add({ kind: "arrived", attacker, from: info.ip, machine: machine.id, ms, began: starts, ...(company ? { hosts: company.hosts } : {}) });
      say(`attacker ${attacker}: in from ${info.ip}, given a private copy in ${ms} ms`);
      v.save("logged in");
      return v;
    })());
    peer.on("ready", () => peer.on("session", (accept) => {
      const session = accept();
      let size = { columns: 80, rows: 24 }, shell;
      session.on("pty", (ok, _no, i) => { size = { columns: i.cols || 80, rows: i.rows || 24 }; ok?.(); });
      session.on("window-change", (ok, _no, i) => { size = { columns: i.cols || 80, rows: i.rows || 24 }; shell?.resize(size).catch(() => {}); ok?.(); });
      session.on("shell", async (ok) => {
        const stream = ok();
        try {
          const v = await begin(), typed = new Typed();
          await v.settled(); // the first save is of an untouched copy
          record.add({ kind: "size", attacker: v.attacker, ...size });
          shell = await cluster.shell(v.machine, size);
          stream.on("data", (b) => { shell.write(b).catch(() => {}); for (const c of typed.take(b)) v.ran(c); });
          stream.on("close", () => shell.close().catch(() => {}));
          for await (const b of shell.output) { v.wrote(); record.add({ kind: "screen", attacker: v.attacker, data: Buffer.from(b).toString("base64") }); stream.write(b); }
        } catch (e) { say(`a visit broke: ${e.message}`); }
        stream.exit?.(0); stream.end();
      });
      session.on("exec", async (ok, _no, i) => {
        const stream = ok();
        try { const v = await begin(); await v.settled(); const r = await cluster.run(v.machine, ["bash", "-c", i.command]); stream.write(r.out); stream.stderr.write(r.err); await v.ran(i.command); stream.exit(r.code); }
        catch (e) { say(`a visit broke: ${e.message}`); stream.exit(1); }
        stream.end();
      });
    }));
    peer.on("close", async () => { const v = await visit?.catch(() => {}); if (!v) return; v.over = true; await v.settled(); record.add({ kind: "left", attacker: v.attacker }); say(`attacker ${v.attacker}: left; the saves are kept`); await v.end().catch((e) => say(`attacker ${v.attacker}: copy not removed: ${e.message}`)); visits.delete(v); });
  });
  await new Promise((ok, no) => server.once("error", no).listen(port, address, ok));
  const shut = guests && setTimeout(() => { say("The door to the internet is shut: its time is over."); server.close(); for (const p of peers) p.end(); }, guests.minutes * 60000);
  return { port: server.address().port, async close() { closing = true; clearTimeout(shut || undefined); server.close(); await filling; for (const v of visits) await v.settled(); for (const g of [...pool, ...visits]) { await g.guard?.off(); for (const o of Object.values(g.company?.guards ?? {})) await o.off(); } } };
}
