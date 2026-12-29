// Runs the eBPF guard on one machine's network checkpoint and passes on what it stops.
import { spawn } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
const PROGRAM = fileURLToPath(new URL("../guard/guard", import.meta.url)), NETS = "/sys/class/net";

export const checkpoints = () => new Set(readdirSync(NETS).filter((n) => existsSync(`${NETS}/${n}/tun_flags`)));

export class Guard {
  static async on(checkpoint) {
    const g = new Guard(), p = (g.program = spawn("sudo", ["-n", PROGRAM, checkpoint], { stdio: ["pipe", "pipe", "pipe"], detached: true }));
    let errors = ""; p.stderr.on("data", (d) => (errors = (errors + d).slice(-400))); p.stdin.on("error", () => {});
    g.gone = new Promise((r) => { p.on("close", r); p.on("error", (e) => { errors += e.message; r(); }); });
    const guarding = new Promise((ok) => createInterface({ input: p.stdout }).on("line", (l) => {
      const said = JSON.parse(l);
      if (said.guarding) ok(true); else if (said.tried) g.#tell(said.tried); else if (said.ended) g.ended = said.ended;
    }));
    if (!(await Promise.race([guarding, g.gone.then(() => false)]))) throw new Error(`the guard did not start: ${errors.trim().split("\n").at(-1)}`);
    return g;
  }
  #told; #early = []; #last = new Map();
  /** What is heard from now on, and what was heard before anyone listened. */
  tell(f) { this.#told = f; for (const t of this.#early.splice(0)) f(t); }
  #tell(t) {
    // A program that is refused asks again and again: the same try within 5 s is told once.
    const key = JSON.stringify(t), now = Date.now(); if (now - (this.#last.get(key) ?? 0) < 5000) return;
    if (this.#last.size > 1000) this.#last.clear(); this.#last.set(key, now);
    if (this.#told) this.#told(t); else if (this.#early.length < 100) this.#early.push(t);
  }
  async off() { this.program.stdin.end(); await this.gone; return this.ended; }
}
