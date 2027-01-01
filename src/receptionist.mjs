// The front door. It speaks SSH, gives each visitor a private copy, of one computer or of a whole company, and saves
// that copy after every command.
import ssh2 from "ssh2";
import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sleep } from "./cluster.mjs";
import { Company } from "./company.mjs";
import { Line } from "./line.mjs";

const PASSWORDS = new Set(["admin", "password", "123456", "root", "letmein"]); // weak on purpose
const CAUGHT = 12; // saves of one attacker made because a program tried to get out, at most
// A command is done when the prompt is back. Where something else waits on the line, or there is no prompt, it is taken as
// done once its output rests. One that runs on for longer is saved as it runs, and again when it has ended.
const PROMPT = /[#$%>] $/, BACK = 60, QUIET = 250, LONGEST = 15000, AFTER = 3000; // ms. AFTER: how long a last command gets once they have left

function hostKey(directory) {
  const file = join(directory, "host_key");
  if (!existsSync(file)) writeFileSync(file, ssh2.utils.generateKeyPairSync("ed25519").private, { mode: 0o600 });
  return readFileSync(file);
}

/** Turns keystrokes into the command lines they make. One that was not simply typed comes as { typed }: the keys do not
 *  tell what ran, and the screen does. { end } is Ctrl-D on an empty line. */
export class Typed {
  #line = ""; #cut = ""; #keys = false; #letters = new TextDecoder();
  take(bytes) {
    // A key or the end of a paste is told by several bytes, which may come in two parts: the first waits for the rest.
    const all = this.#cut + this.#letters.decode(bytes, { stream: true }), done = []; this.#cut = /\x1b(\[[0-9;?]*[ -/]*|O)?$/.exec(all)?.[0] ?? "";
    for (const c of all.slice(0, all.length - this.#cut.length).replace(/\x1b\[20[01]~/g, "").replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|O.|[^[O])/g, "\x1b")) {
      if (c === "\r" || c === "\n") { const typed = this.#line.trim(); if (this.#keys) done.push({ typed }); else if (typed) done.push(typed); this.#line = ""; this.#keys = false; }
      else if (c === "\x7f" || c === "\b") this.#line = this.#line.slice(0, -1);
      else if (c === "\x03") { this.#line = ""; this.#keys = false; }
      else if (c === "\x15" && !this.#keys) this.#line = "";
      else if (c === "\x04" && !this.#line && !this.#keys) done.push({ end: true });
      else if (c >= " ") this.#line += c;
      else this.#keys = true; // the arrows, Tab, Ctrl-R and the rest: the line is no longer what was typed
    }
    return done;
  }
}

export class Visit {
  #moment = 0; #saving = Promise.resolve(); #lastOutput = 0; #during; #met = new Set(); #catches = 0;
  #prompt = ""; #seen = false; #entered = 0; #saved = 0; #waiting = []; #busy = new Set(); #rest; line = new Line(80, (text) => this.#waiting.shift()?.(text));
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
      const moment = ++this.#moment, from = performance.now(); this.#saved = from;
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
  wrote(bytes) { this.#lastOutput = performance.now(); if (bytes) { this.line.take(bytes); if (PROMPT.test(this.line.text)) this.#seen = true; } }
  /** Keys of the attacker, before they are passed on. */
  keys(bytes, typed) {
    const now = this.line.text, ended = this.line.ended; if (PROMPT.test(now)) this.#prompt = now;
    for (const c of typed.take(bytes)) {
      if (typeof c === "string") { this.#waiting.push(() => {}); this.#does(this.ran(c, ended)); }
      else if (c.end) { if (PROMPT.test(now)) { this.#waiting.push(() => {}); this.#does(this.ran("exit", ended)); } }
      else this.#does(this.#read(c.typed, ended));
    }
  }
  #does(p) { const q = p.catch((e) => this.say(`attacker ${this.attacker}: ${e.message}`)).finally(() => this.#busy.delete(q)); this.#busy.add(q); }
  /** A command that was not simply typed, read off the screen as its line ends. */
  async #read(typed, ended) {
    const shown = await Promise.race([new Promise((ok) => this.#waiting.push(ok)), sleep(1000)]), at = this.#prompt;
    const command = shown === undefined ? typed : at && shown.trimEnd() === at.trimEnd() ? "" : at && shown.startsWith(at) ? shown.slice(at.length).trim() : shown.replace(/^.*?[#$%>] /, "").trim();
    if (command || (shown === undefined && !at)) await this.ran(command || "a command that was not typed", ended); // an empty line runs nothing
  }
  async ran(command, ended = this.line.ended) {
    this.record.add({ kind: "command", attacker: this.attacker, command }); this.#during = command; this.#met.clear();
    const from = performance.now(), mine = ++this.#entered; this.wrote();
    const done = () => {
      const rested = performance.now() - this.#lastOutput, line = this.line.text; if (this.gone) return true; // `exit`: the shell has ended
      if (!this.#seen) return rested >= QUIET;
      if (this.line.ended === ended) return rested >= 1000; // the line has not even ended: a program that has the whole screen
      return PROMPT.test(line) ? rested >= BACK : line.trim() ? rested >= QUIET : false;
    };
    const until = async (longest) => { while (!done()) { if (this.over ? performance.now() - this.over > AFTER : performance.now() - from > longest) return false; await sleep(20); } return true; };
    const ended_ = await until(LONGEST); await this.save(command);
    if (!ended_ && !this.over) { while (!done() && !this.over && this.#entered === mine) await sleep(100); if (this.#entered === mine && !this.over) await this.save(command); }
  }
  /** When no command is waited for and no save is under way. */
  async idle() { while (this.#busy.size) await Promise.all(this.#busy); await this.#saving; }
  /** They have left, perhaps in the middle of something. What they set off gets a moment to end, and is saved. */
  leave() { return (this.#rest ??= (async () => { this.over ||= performance.now(); await this.idle(); if (this.#lastOutput > this.#saved) await this.save("left"); })()); }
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
      session.on("window-change", (ok, _no, i) => { size = { columns: i.cols || 80, rows: i.rows || 24 }; if (shell) visit?.then((v) => (v.line.columns = size.columns), () => {}); shell?.resize(size).catch(() => {}); ok?.(); });
      session.on("shell", async (ok) => {
        const stream = ok();
        try {
          const v = await begin(), typed = new Typed();
          await v.settled(); // the first save is of an untouched copy
          record.add({ kind: "size", attacker: v.attacker, ...size });
          v.line.columns = size.columns; shell = await cluster.shell(v.machine, size);
          stream.on("data", (b) => { v.keys(b, typed); shell.write(b).catch(() => {}); });
          stream.on("close", () => v.idle().then(() => shell.close()).catch(() => {})); // not before their last command is saved
          for await (const b of shell.output) { v.wrote(b); record.add({ kind: "screen", attacker: v.attacker, data: Buffer.from(b).toString("base64") }); if (stream.writable) stream.write(b); }
          v.gone = true; await v.idle(); // the shell has ended, the computer has not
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
    peer.on("close", async () => { const v = await visit?.catch(() => {}); if (!v) return; await v.leave(); record.add({ kind: "left", attacker: v.attacker }); say(`attacker ${v.attacker}: left; the saves are kept`); await v.end().catch((e) => say(`attacker ${v.attacker}: copy not removed: ${e.message}`)); visits.delete(v); });
  });
  await new Promise((ok, no) => server.once("error", no).listen(port, address, ok));
  const shut = guests && setTimeout(() => { say("The door to the internet is shut: its time is over."); server.close(); for (const p of peers) p.end(); }, guests.minutes * 60000);
  return { port: server.address().port, async close() { closing = true; clearTimeout(shut || undefined); server.close(); await filling; for (const v of visits) await v.idle(); for (const g of [...pool, ...visits]) { await g.guard?.off(); for (const o of Object.values(g.company?.guards ?? {})) await o.off(); } } };
}
