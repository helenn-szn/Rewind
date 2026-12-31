// What happened, kept on this server's own disk: outside the copies, where an attacker cannot change it.
import { EventEmitter } from "node:events";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync } from "node:fs";
import { join } from "node:path";

export class Record extends EventEmitter {
  #events;
  constructor(directory = process.env.REWIND_DATA ?? "data") {
    super(); this.setMaxListeners(0);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.file = join(directory, "events.jsonl");
    this.#events = existsSync(this.file) ? readFileSync(this.file, "utf8").split("\n").filter(Boolean).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } }) : [];
  }
  add(event) {
    const e = { at: new Date().toISOString(), ...event };
    appendFileSync(this.file, JSON.stringify(e) + "\n", { mode: 0o600 });
    this.#events.push(e); this.emit("event", e);
    return e;
  }
  /** Puts what happened so far aside, in a file of its own, and begins with nothing. */
  aside() {
    if (!existsSync(this.file)) return; const to = this.file.replace(/\.jsonl$/, `-${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
    renameSync(this.file, to); this.#events = []; return to;
  }
  all() { return this.#events; }
  nextAttacker() { return 1 + this.#events.reduce((most, e) => (e.kind === "arrived" ? Math.max(most, e.attacker) : most), 0); }
  moments(attacker) { return this.#events.filter((e) => e.kind === "saved" && (attacker === undefined || e.attacker === attacker)); }
  moment(attacker, moment) { return this.#events.findLast((e) => e.kind === "saved" && e.attacker === attacker && e.moment === moment); }

  /** What the attacker's screen had been sent by the time a moment was saved. */
  screen(attacker, moment) {
    const parts = []; let size = { columns: 80, rows: 24 };
    for (const e of this.#events) {
      if (e.attacker !== attacker) continue;
      if (e.kind === "size") size = { columns: e.columns, rows: e.rows };
      if (e.kind === "screen") parts.push(Buffer.from(e.data, "base64"));
      if (e.kind === "saved" && e.moment === moment) return { size, bytes: Buffer.concat(parts) };
    }
  }
}
