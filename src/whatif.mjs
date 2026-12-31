// "What if?": two copies of one saved moment, the same command in both, and one thing different: whether the
// program finds an internet. Neither copy can reach the real one: the guard is in front of both.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { Readable } from "node:stream";
const inside = (n) => readFileSync(new URL(`../inside/${n}`, import.meta.url), "utf8");
const SECONDS = 45;
const words = (x, most) => String(x ?? "").slice(0, most), list = (x) => (Array.isArray(x) ? x.map((s) => words(s, 300)) : []);

async function one({ cluster, point, labels, command, online }) {
  const from = performance.now(), { machine, guard } = await cluster.copy(point, "what-if", labels);
  const tried = [], met = []; guard?.tell((t) => tried.length < 100 && tried.push(t));
  try {
    const opened = Math.round(performance.now() - from);
    if (online) {
      const net = await cluster.launch(machine, ["python3", "-u", "-c", inside("internet.py")]);
      net.exit?.catch(() => {});
      await new Promise((ok, no) => {
        const late = setTimeout(() => no(new Error("the pretend internet did not start")), 10000);
        createInterface({ input: Readable.from(net.output) }).on("line", (l) => {
          let e; try { e = JSON.parse(l); } catch { return; }
          if (e.what === "ready") { clearTimeout(late); ok(); } else if (e.what === "failed") { clearTimeout(late); no(new Error(words(e.why, 200))); }
          else if (met.length < 100) met.push(e.what === "name" ? { name: words(e.name, 255) } : { to: words(e.to, 40), port: Number(e.port), bytes: Number(e.bytes), site: words(e.site, 255), data: words(e.data, 2000) });
        }).on("error", no);
      });
    }
    const r = await cluster.run(machine, ["python3", "-c", inside("observe.py")], { input: JSON.stringify({ command, seconds: SECONDS }), timeout: SECONDS + 30 });
    let saw; try { saw = JSON.parse(r.out); } catch { throw new Error(`the copy gave no usable answer: ${words(r.err || r.out, 200)}`); }
    await new Promise((r) => setTimeout(r, 300)); // the last of what the guard and the pretend internet heard
    return { online, opened, code: Number(saw.code), late: Boolean(saw.late), ms: Number(saw.ms), output: words(saw.output, 60000), cut: Boolean(saw.cut), added: list(saw.added), changed: list(saw.changed), removed: list(saw.removed), left: list(saw.left), tried, met };
  } finally { await cluster.remove(machine, guard).catch(() => {}); }
}

/** Of one copy's files, those that tell something: only this copy did it, and it is not a cache Python writes when it
 *  first reads its own library. The rest is counted and kept, not dropped: a cache folder is a place to hide too. */
export function telling(mine, other) {
  const both = new Set(other), cache = /^\/usr\/local\/lib\/python[\d.]+\/(.*\/)?__pycache__\/[^/]+\.pyc$/;
  const only = mine.filter((f) => !both.has(f) && !cache.test(f)); return { only, rest: mine.filter((f) => !only.includes(f)) };
}
function sort(a, b) { for (const k of ["added", "changed", "removed"]) { const [x, y] = [telling(a[k], b[k]), telling(b[k], a[k])]; a[k] = x.only; b[k] = y.only; (a.rest ??= []).push(...x.rest); (b.rest ??= []).push(...y.rest); } }

/** A computer of a company goes on looking for the next one to pass payments to, at the address it had. That is the
 *  company's own work, in every copy, and not the program's that is being tried. Any other port or address is told. */
export function ownWork(hosts, computer) {
  const next = { web: ["db", 5432], db: ["backup", 8730] }[computer], at = next && String(hosts ?? "").split("\n").map((l) => l.split(" ")).find((w) => w[2] === next[0])?.[0];
  return (t) => Boolean(at) && t.to === at && t.port === next[1];
}

export async function whatIf({ cluster, record, attacker, moment, command, computer }) {
  const m = record.moment(attacker, moment); if (!m) throw new Error("There is no such moment.");
  if (typeof command !== "string" || !command.trim() || command.length > 4000) throw new Error("Give a command of up to 4000 characters.");
  if (m.points && !m.points[computer]) throw new Error("There is no such computer.");
  const point = await cluster.point(m.points?.[computer] ?? m.point), labels = { attacker: String(attacker), moment: String(moment) };
  const both = await Promise.allSettled([false, true].map((online) => one({ cluster, point, labels, command, online })));
  const bad = both.find((r) => r.status === "rejected"); if (bad) throw bad.reason;
  const own = ownWork(m.points && record.all().find((e) => e.kind === "arrived" && e.attacker === attacker)?.hosts, computer);
  for (const { value } of both) value.tried = value.tried.filter((t) => !own(t));
  sort(both[0].value, both[1].value);
  return record.add({ kind: "what-if", attacker, moment, ...(m.points ? { computer } : {}), command, without: both[0].value, withit: both[1].value });
}
