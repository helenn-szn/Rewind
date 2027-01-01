// Is the kernel of an attacker's computer still the one it had? The kernel itself is not asked: a changed one could lie.
// Every copy goes on from the same running kernel, so its code must be the same as in the first save, and both are read
// from this server, out of the memory virtax holds for the machines.
import { spawn } from "node:child_process";
import { tool } from "./service.mjs";
import { learn, unlisted } from "./shape.mjs";
import { fileURLToPath } from "node:url";
const PROGRAM = fileURLToPath(new URL("../guard/outside", import.meta.url));

/** Bytes of a machine's memory, read from this server: [from, size] stretches of its own addresses. */
export function outside({ guard }, stretches) {
  if (!guard) return Promise.reject(new Error("the guard is off, so there is no telling which memory is this machine's"));
  return new Promise((ok, no) => {
    const p = spawn("sudo", ["-n", PROGRAM, guard.card, ...stretches.flat().map((n) => n.toString(16))]), out = []; let bad = "";
    p.stdout.on("data", (b) => out.push(b)); p.stderr.on("data", (b) => (bad += b)); p.on("error", no);
    p.on("close", (code) => (code ? no(new Error(bad.trim() || `it ended with ${code}`)) : ok(Buffer.concat(out))));
  });
}
/** Where the kernel's code and fixed data lie, as a machine no attacker has been in tells it. */
export async function layout(cluster, machine) {
  const r = await cluster.run(machine, ["cat", "/proc/iomem", "/proc/kallsyms"], { timeout: 60 }); return { ...places(r.out), said: r.out };
}
export function places(said) {
  const stretch = (n) => { const m = new RegExp(`^\\s*([0-9a-f]+)-([0-9a-f]+) : Kernel ${n}$`, "m").exec(said); return m && [parseInt(m[1], 16), parseInt(m[2], 16) - parseInt(m[1], 16) + 1]; };
  const code = stretch("code"), fixed = stretch("rodata"); if (!code?.[0] || !fixed?.[0]) throw new Error("the machine does not tell where its kernel lies");
  const all = [...said.matchAll(/^([0-9a-f]{16}) (\w) (\S+)$/gm)].map((m) => [BigInt(`0x${m[1]}`), m[3], m[2]]), start = all.find((n) => n[1] === "_text" || n[1] === "_stext")?.[0]; if (!start) throw new Error("the machine does not tell the names in its kernel");
  // The kernel lies in one piece, so what is so far from its start by name is as far from it in memory. The list of
  // loaded modules begins at `modules`: loading one changes these 16 bytes.
  const list = all.find((n) => n[1] === "modules" && /[dDbB]/.test(n[2]));
  return { stretches: [code, fixed, ...(list ? [[code[0] + Number(list[0] - start), 16]] : [])], start, base: code[0], names: all.filter((n) => /[tTwWrR]/.test(n[2])).map((n) => [n[0], n[1]]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)) };
}
/** The places where two readings are not the same; those close together count as one. */
export function differs(a, b, gap = 8) {
  const all = []; if (a.equals(b)) return all;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) { const l = all.at(-1); if (l && i - l.to <= gap) l.to = i + 1; else all.push({ at: i, to: i + 1 }); }
  return all;
}
/** What was changed, by name: of each place, the function or table it is in. */
export function changes(l, first, now) {
  const [code, fixed, list] = l.stretches, named = new Set(); let count = 0, module = false;
  for (const d of differs(first, now)) {
    if (list && d.at >= code[1] + fixed[1]) { module = true; continue; }
    const at = l.start + BigInt((d.at < code[1] ? code[0] + d.at : fixed[0] + d.at - code[1]) - l.base); let low = 0, high = l.names.length;
    while (low < high) { const m = (low + high) >> 1; if (l.names[m][0] <= at) low = m + 1; else high = m; }
    count++; named.add(l.names[low - 1]?.[1] ?? "?");
  }
  return { count, names: [...named], module };
}

const before = new Map(); // the kernel as it was before any attacker came, by the save it was read from
/** Compares the kernel of a copy with the one it had in the first save. Gives { same, bytes, count, names, module }, or
 *  { unread } with the reason. `copy` is { machine, guard }, `from` the first save it goes on from. */
export async function checkKernel({ cluster, copy, from, labels, watch = () => {}, read = outside }) {
  if (!cluster.guarded) return undefined;
  try {
    if (!before.has(from.id)) before.set(from.id, (async () => {
      const c = await cluster.copy(from, "kernel", labels); watch("machine", c.machine.id); for (const d of (await cluster.client.machine.get(c.machine)).devices ?? []) d.kind === "net" ? watch("network", d.network) : watch("disk", d.disk);
      try { const { said, ...l } = await layout(cluster, c.machine), first = await read(c, l.stretches); let shape, unlearned;
        try { shape = await learn(cluster, c, said, JSON.parse((await tool(cluster, c.machine, "memory", "\n")).out).programs); } catch (e) { unlearned = e.message; }
        return { l, first, shape, unlearned }; } finally { await cluster.remove(c.machine, c.guard).catch(() => {}); }
    })().catch((e) => { before.delete(from.id); throw e; }));
    const { l, first } = await before.get(from.id), began = performance.now(), now = await read(copy, l.stretches); if (now.length !== first.length) throw new Error("not all of it could be read");
    const c = changes(l, first, now); return { same: !c.count && !c.module, bytes: now.length, count: c.count, names: c.names.slice(0, 12), module: c.module, ms: Math.round(performance.now() - began) };
  } catch (e) { return { unread: String(e.message).slice(0, 300) }; }
}
/** The shape of a running program in the memory of copies of this first save, once a kernel of it has been looked at. */
export async function shapeOf(from) { const b = await before.get(from.id); if (!b?.shape) throw new Error(b?.unlearned ?? "its kernel could not be read"); return b.shape; }
/** Programs that run in a copy and are not told by its own kernel. Gives { count, hidden, looked, ms }, or { unread }. */
export async function checkPrograms({ cluster, copy, from, all, again }) {
  if (!cluster.guarded) return undefined;
  try { return await unlisted({ cluster, copy, shape: await shapeOf(from), all, again }); } catch (e) { return { unread: String(e.message).slice(0, 300) }; }
}
