// Which programs run in a copy, read from this server out of its bare memory. Neither the copy nor its kernel is asked:
// guard/programs.c finds every running program by its shape, and learns that shape from a copy of the first save, in which
// no attacker has been. What is found there and is not told by the copy's own kernel was hidden by that kernel.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { sleep } from "./cluster.mjs";
const PROGRAM = fileURLToPath(new URL("../guard/programs", import.meta.url));

function programs({ guard }, words, told = "") {
  if (!guard) return Promise.reject(new Error("the guard is off, so there is no telling which memory is this machine's"));
  return new Promise((ok, no) => {
    const p = spawn("sudo", ["-n", PROGRAM, guard.card, ...words]), out = []; let bad = "";
    p.stdout.on("data", (b) => out.push(b)); p.stderr.on("data", (b) => (bad += b)); p.stdin.on("error", () => {}); p.on("error", no);
    p.on("close", (code) => (code ? no(new Error(bad.trim() || `it ended with ${code}`)) : ok(Buffer.concat(out).toString()))); p.stdin.end(told);
  });
}
const still = (cluster, copy, f) => cluster.held([copy.machine], f);

/** Learns the shape of a running program. `said` is what the untouched copy tells of its kernel, `all` what runs in it. */
export async function learn(cluster, copy, said, all, read = programs) {
  const at = (name) => new RegExp(`^([0-9a-f]{16}) \\w ${name}$`, "m").exec(said)?.[1], code = /^\s*([0-9a-f]+)-[0-9a-f]+ : Kernel code$/m.exec(said)?.[1], roots = [code, ...["_text", "init_task", "page_offset_base"].map(at)];
  if (roots.some((r) => !r)) throw new Error("the machine does not tell where its kernel keeps its programs");
  const line = (p) => `${Number(p.pid)} ${p.gone ? 1 : 0} ${Buffer.from(Buffer.from(p.exe, "hex").toString("latin1").replace(/ \(deleted\)$/, ""), "latin1").toString("hex")} ${String(p.args).slice(0, 8192)}\n`;
  return (await still(cluster, copy, () => read(copy, ["learn", ...roots], all.filter((p) => /^([0-9a-f]{2})+$/.test(p.exe)).map(line).join("")))).trim().split(" ");
}
export const listed = async (cluster, copy, shape, read = programs) => JSON.parse(await still(cluster, copy, () => read(copy, ["list", ...shape])));
/** For the proof: the kernel of this copy forgets one program, which runs on. */
export const blind = (cluster, copy, shape, pid) => still(cluster, copy, () => programs(copy, ["blind", String(pid), ...shape]));

/** What runs in the copy's memory and is not in `all`, which its own kernel told. One that began or ended meanwhile is
 *  not taken for a hidden one: what is missing is looked for a second time, on both sides. */
export async function unlisted({ cluster, copy, shape, all, again, read = programs }) {
  const began = performance.now(), missing = async (told) => { const d = await listed(cluster, copy, shape, read), known = new Set(told.map((p) => Number(p.pid))); return { count: d.programs.filter((p) => p.pid).length, looked: d.looked, all: d.programs.filter((p) => p.pid && !known.has(p.pid)) }; };
  let now = await missing(all); const first = now.all;
  if (first.length) { await sleep(300); now = await missing(await again()); now.all = now.all.filter((p) => first.some((o) => o.world === p.world && o.args === p.args)); }
  const words = (h) => Buffer.from(String(h), "hex").toString().replace(/\0+$/, "").replace(/[\x00-\x1f\x7f-\x9f\ufffd]/g, (c) => (c === "\0" ? " " : "·")).slice(0, 1000);
  return { count: now.count, looked: now.looked, hidden: now.all.slice(0, 20).map((p) => ({ pid: p.pid, command: words(p.args) || words(p.exe) || words(p.name), file: words(p.exe), gone: p.gone === true })), ms: Math.round(performance.now() - began) };
}
