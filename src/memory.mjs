// "Search the memory": what runs at a saved moment and what its programs hold, asked by a program of ours in a copy of
// it. It finds what is on no disk: a program whose file was deleted, one that never had a file, stolen data kept in memory.
import { existsSync } from "node:fs";
import { startOf } from "./company.mjs";
import { checkKernel, checkPrograms } from "./kernel.mjs";
import { tool } from "./service.mjs";
const TOOL = new URL("../inside/memory", import.meta.url), MOST = 40;
const words = (x, most) => String(x ?? "").slice(0, most), bytes = (hex) => Buffer.from(String(hex ?? ""), "hex"), number = (x) => Number(x) || 0;
const clean = (b) => new TextDecoder().decode(b).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\ufffd]/g, "·");

/** The readable words round a find: from where it is, both ways, up to the first bytes that are no text. */
export function around(b, at, length, wide) {
  if (wide) { const odd = at % 2, n = []; for (let i = odd; i + 1 < b.length; i += 2) n.push(b[i + 1] ? 0 : b[i]); return around(Buffer.from(n), (at - odd) / 2, length, false); }
  const text = (c) => c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127), edge = (i) => !text(b[i]);
  let from = at, to = Math.min(b.length, at + length); while (from > 0 && !edge(from - 1)) from--; while (to < b.length && !edge(to)) to++;
  return clean(b.subarray(from, to)).replace(/^·+|·+$/g, "").trim();
}

/** What is odd about a program, seen beside how it was before the attacker came (`was`), if it ran then. */
export function odd(p, was) {
  const why = [], exe = clean(bytes(p.exe));
  if (p.gone && !was?.gone) why.push(exe.startsWith("/memfd:") ? "memory-only" : "file-gone");
  if (p.script === 1 && was?.script !== 1) why.push("script-gone"); if (p.script === 2 && was?.script !== 2) why.push("piped");
  if (p.hidden && !was?.hidden) why.push("hidden"); if (number(p.codeBytes) > number(was?.codeBytes)) why.push("code");
  return why;
}

const before = new Map(); // what ran before any attacker came, by the save it was asked of
async function ask({ cluster, point, labels, word = "", watch, from }) {
  const c = await cluster.copy(point, "memory", labels);
  try {
    watch("machine", c.machine.id); for (const d of (await cluster.client.machine.get(c.machine)).devices ?? []) d.kind === "net" ? watch("network", d.network) : watch("disk", d.disk);
    const [r, kernel] = await Promise.all([tool(cluster, c.machine, "memory", Buffer.from(word).toString("hex") + "\n"), from && checkKernel({ cluster, copy: c, from, labels, watch })]);
    let d; try { d = JSON.parse(r.out); if (!Array.isArray(d.programs)) throw 0; } catch { throw new Error(`the copy gave no usable answer: ${words((r.err || r.out).trim().split("\n").at(-1), 200)}`); }
    const again = async () => JSON.parse((await tool(cluster, c.machine, "memory", "\n")).out).programs;
    return { ...d, by: r.by, kernel, ...(from ? { outside: await checkPrograms({ cluster, copy: c, from, all: d.programs, again }) } : {}) };
  } finally { await cluster.remove(c.machine, c.guard).catch(() => {}); }
}

export async function search({ cluster, from, to, word = "", labels = {}, watch = () => {}, sure = true }) {
  if (!existsSync(TOOL)) throw new Error("inside/memory is not built: run guard/build.sh");
  const began = performance.now(), key = (p) => `${p.pid}/${p.began}/${p.exe}`;
  if (!before.has(from.id)) before.set(from.id, ask({ cluster, point: from, labels, watch }).then((d) => new Map(d.programs.map((p) => [key(p), p]))).catch((e) => { before.delete(from.id); throw e; }));
  const [now, was] = (await Promise.allSettled([ask({ cluster, point: to, word, labels, watch, from: sure && from }), before.get(from.id)])).map((x) => { if (x.status === "rejected") throw x.reason; return x.value; });
  const size = Buffer.byteLength(word), all = now.programs.map((p) => {
    const old = was.get(key(p)), args = bytes(p.args), why = odd(p, old);
    return { pid: number(p.pid), command: words(clean(args).replace(/·+$/, "").replaceAll("·", " "), 1000) || words(clean(bytes(p.exe)), 1000), exe: words(clean(bytes(p.exe)), 1000), since: !old, why, ...(why.includes("script-gone") ? { file: words(clean(bytes(p.file)), 1000) } : {}),
      open: (p.open ?? []).slice(0, 20).map((o) => ({ path: words(clean(bytes(o.path)).replace(/ \(deleted\)$/, ""), 1000), size: number(o.size), text: words(clean(bytes(o.text)), 1200) })), unread: p.read === false,
      found: number(p.found), holds: [...new Set((p.holds ?? []).slice(0, 6).map((h) => words(around(bytes(h.bytes), number(h.before), h.wide ? 2 * size : size, h.wide), 400)))] };
  });
  const told = all.filter((p) => p.since || p.found || p.why.length), rank = (p) => (p.found ? 0 : 4) + (p.why.length ? 0 : 2) + (p.since ? 0 : 1); told.sort((a, b) => rank(a) - rank(b) || a.pid - b.pid);
  return { word, count: all.length, looked: number(now.looked), private: now.private === true, by: now.by, ...(now.kernel ? { kernel: now.kernel } : {}), ...(now.outside ? { outside: now.outside } : {}), programs: told.slice(0, MOST), more: Math.max(0, told.length - MOST), ms: Math.round(performance.now() - began) };
}

export async function searchMemory({ cluster, record, attacker, moment, computer, command: word = "" }) {
  const m = record.moment(attacker, moment); if (!m) throw new Error("There is no such moment.");
  if (typeof word !== "string" || Buffer.byteLength(word) > 200 || /[\r\n]/.test(word)) throw new Error("Give a word or a line of up to 200 letters.");
  if (word && word.trim().length < 3) throw new Error("Give at least 3 letters, or it is found everywhere.");
  if (m.points && !m.points[computer]) throw new Error("There is no such computer.");
  const { from, sure } = await startOf({ cluster, record, attacker, computer, whole: Boolean(m.points) }), to = await cluster.point(m.points?.[computer] ?? m.point);
  return record.add({ kind: "memory", attacker, moment, ...(m.points ? { computer } : {}), ...(await search({ cluster, from, sure, to, word: word.trim(), labels: { attacker: String(attacker), moment: String(moment) } })) });
}
