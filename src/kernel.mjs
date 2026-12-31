// Is the kernel of an attacker's computer still the one it had? The kernel itself is not asked: a changed one could lie.
// Every copy goes on from the same running kernel, so its code must be the same as in the first save, and both are read
// from this server, out of the memory virtax holds for the machines.
import { spawn } from "node:child_process";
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
  const r = await cluster.run(machine, ["cat", "/proc/iomem", "/proc/kallsyms"], { timeout: 60 }), stretch = (n) => { const m = new RegExp(`^\\s*([0-9a-f]+)-([0-9a-f]+) : Kernel ${n}$`, "m").exec(r.out); return m && [parseInt(m[1], 16), parseInt(m[2], 16) - parseInt(m[1], 16) + 1]; };
  const code = stretch("code"), fixed = stretch("rodata"); if (!code?.[0]) throw new Error("the machine does not tell where its kernel lies");
  const names = [...r.out.matchAll(/^([0-9a-f]{16}) (\w) (\S+)$/gm)].map((m) => [BigInt(`0x${m[1]}`), m[3]]).sort((a, b) => (a[0] < b[0] ? -1 : 1)), start = names.find((n) => n[1] === "_text" || n[1] === "_stext")?.[0];
  return { code, fixed, names, start };
}
export function differs(a, b, gap = 8) {
  const all = []; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) { const l = all.at(-1); if (l && i - l.to <= gap) l.to = i + 1; else all.push({ at: i, to: i + 1 }); } return all;
}

/** A first look, for us: can it be read, how long does it take, and what changes by itself. */
export async function probe({ cluster, start, points, say = console.log }) {
  const open = []; const copy = async (p) => { const c = await cluster.copy(p, "kernel"); open.push(c); return c; };
  try {
    const m = await copy(start), l = await layout(cluster, m.machine); say(`code at ${l.code[0].toString(16)}, ${l.code[1] >> 10} KiB; fixed data ${l.fixed ? `at ${l.fixed[0].toString(16)}, ${l.fixed[1] >> 10} KiB` : "not told"}; ${l.names.length} names, first ${l.start?.toString(16)}`);
    const parts = [l.code, l.fixed].filter(Boolean), from = performance.now(), first = await outside(m, parts); say(`read from outside: ${first.length} bytes in ${Math.round(performance.now() - from)} ms, begins ${first.subarray(0, 16).toString("hex")}, ${first.filter((x) => x === 0).length} zero`);
    const name = (at) => { const v = l.start + BigInt(at); let i = l.names.findIndex((n) => n[0] > v); i = i < 0 ? l.names.length - 1 : i - 1; return i < 0 ? "?" : `${l.names[i][1]}+${(v - l.names[i][0]).toString(16)}`; };
    const against = (what, b) => { const d = differs(first, b); say(`\n${what}: ${d.length} places differ`); for (const x of d.slice(0, 14)) say(`  ${x.at < l.code[1] ? "code" : "data"} ${x.at < l.code[1] ? name(x.at) : x.at.toString(16)}  ${first.subarray(x.at, Math.min(x.to, x.at + 12)).toString("hex")} -> ${b.subarray(x.at, Math.min(x.to, x.at + 12)).toString("hex")}${x.to - x.at > 12 ? ` (${x.to - x.at} bytes)` : ""}`); };
    against("The same machine, read again", await outside(m, parts));
    const other = await copy(start); against("Another copy of the first save", await outside(other, parts));
    const TRICK = "mkdir -p /run/t && mount -t tracefs t /run/t && echo 'p:rw/x vfs_read' >> /run/t/kprobe_events && echo 1 > /run/t/events/rw/x/enable && cat /run/t/kprobe_events";
    const t = await cluster.run(other.machine, ["sh", "-c", TRICK]); against(`That copy, after changing its kernel on purpose (${t.code ? `it did not work: ${t.err.trim()}` : t.out.trim()})`, await outside(other, parts));
    for (const [what, p] of points) against(what, await outside(await copy(p), parts));
  } finally { for (const c of open) await cluster.remove(c.machine, c.guard).catch(() => {}); }
}
