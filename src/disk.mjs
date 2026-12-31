// "Check the disk": what an attacker changed, read from the saved disk by a clean machine, never by the attacker's own.
// A save holds the disk as it was, and what the kernel had not written to it yet is in the save's memory. So a copy of
// the save writes that out first, by a program of ours that asks the kernel itself. Its disk is then opened elsewhere.
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { startOf } from "./company.mjs";
import { checkKernel } from "./kernel.mjs";
import { tool } from "./service.mjs";
const file = (n, as) => readFileSync(new URL(`../inside/${n}`, import.meta.url), as);
const words = (x, most) => String(x ?? "").slice(0, most);
const json = (r, who) => { try { return JSON.parse(r.out); } catch { throw new Error(`${who} gave no usable answer: ${words((r.err || r.out).trim().split("\n").at(-1), 200)}`); } };

/** Opens copies of two saved disks on a clean machine, which tells how the second differs from the first. */
export async function compare({ cluster, clean, disks, watch = () => {} }) {
  const { client } = cluster, run = randomBytes(6).toString("hex"), at = [`/run/rewind-${run}/first`, `/run/rewind-${run}/second`];
  for (const [i, saved] of disks.entries()) {
    const disk = await client.disk.copy(saved, { labels: { app: "rewind", role: "inspected" } }, { wait: true }); watch("disk", disk.id);
    try { await client.machine.addDevice(clean, client.machine.device.block({ name: `saved-${run}-${i}`, disk, mountAt: at[i] })); }
    catch (e) { await client.disk.remove(disk).catch(() => {}); throw e; }
  }
  return json(await cluster.run(clean, ["python3", "-I", "-c", file("disk.py", "utf8"), ...at, "20"], { timeout: 120 }), "the clean machine");
}

export async function look({ cluster, from, to, labels = {}, watch = () => {}, sure = true }) {
  if (!existsSync(new URL("../inside/settle", import.meta.url))) throw new Error("inside/settle is not built: run guard/build.sh");
  const { client } = cluster, began = performance.now(), copies = [], points = [], run = randomBytes(6).toString("hex"); let n = 0;
  const copy = async (point, role) => {
    const c = await cluster.copy(point, role, labels); copies.push(c); watch("machine", c.machine.id);
    for (const d of (await client.machine.get(c.machine)).devices ?? []) d.kind === "net" ? watch("network", d.network) : watch("disk", d.disk);
    return c;
  };
  const settled = async (point) => {
    const c = await copy(point, "settle"), r = await tool(cluster, c.machine, "settle"); if (r.code !== 42) throw new Error("the copy did not write out its disk");
    const p = await cluster.save(c.machine, { attacker: `disk-${run}`, moment: String(++n) }); points.push(p); watch("point", p.id);
    for (const d of Object.values(p.disks)) watch("disk", d);
    return { copy: c, disk: p.disks.boot };
  };
  try {
    const [a, b] = await Promise.all([settled(from), settled(to)]), kernel = sure && await checkKernel({ cluster, copy: b.copy, from, labels, watch });
    const clean = await copy(from, "inspector"), found = await compare({ cluster, clean: clean.machine, disks: [a.disk, b.disk], watch });
    // Now ask the attacker's own computer about the same files. What it does not own up to is hidden.
    const paths = [...found.added, ...found.changed].map((f) => f.path);
    let hidden = [], unasked;
    try { const shown = new Set(json(await cluster.run(b.copy.machine, ["python3", "-c", file("shown.py", "utf8")], { input: JSON.stringify(paths), timeout: 60 }), "the attacker's computer")); hidden = paths.filter((p) => !shown.has(p)); }
    catch (e) { unasked = words(e.message, 300); }
    const clip = (f) => ({ path: words(f.path, 1000), size: Number(f.size ?? 0), ...(f.text === undefined ? {} : { text: words(f.text, 1500) }) });
    return { ...(kernel ? { kernel } : {}), files: Number(found.files), added: found.added.map(clip), changed: found.changed.map(clip), removed: found.removed.map((p) => words(p, 1000)), more: Number(found.more), hidden: hidden.map((p) => words(p, 1000)), ...(unasked ? { unasked } : {}), ms: Math.round(performance.now() - began) };
  } finally {
    for (const c of copies) await cluster.remove(c.machine, c.guard).catch(() => {});
    for (const p of points) await client.point.remove(p).catch(() => {});
  }
}

/** Whether /etc/hosts is as Rewind left it, so that a company's computers find each other. virtax may add the machine's
 *  own name at the end. Anything else in it is the attacker's doing. */
export function ownHosts(f, hosts) { return Boolean(hosts) && f.path === "/etc/hosts" && f.text !== undefined && f.size === f.text.length && f.text.startsWith(hosts) && /^(127\.0\.0\.1\s+pay-[a-z]+-01\n?)*$/.test(f.text.slice(hosts.length)); }

export async function checkDisk({ cluster, record, attacker, moment, computer }) {
  const m = record.moment(attacker, moment); if (!m) throw new Error("There is no such moment.");
  if (m.points && !m.points[computer]) throw new Error("There is no such computer.");
  const { from, sure } = await startOf({ cluster, record, attacker, computer, whole: Boolean(m.points) }), to = await cluster.point(m.points?.[computer] ?? m.point);
  const found = await look({ cluster, from, sure, to, labels: { attacker: String(attacker), moment: String(moment) } }), hosts = record.all().find((e) => e.kind === "arrived" && e.attacker === attacker)?.hosts;
  const own = found.changed.filter((f) => ownHosts(f, hosts) && !found.hidden.includes(f.path)); found.changed = found.changed.filter((f) => !own.includes(f));
  return record.add({ kind: "disk", attacker, moment, ...(m.points ? { computer } : {}), ...found, ...(own.length ? { own: own.map((f) => f.path) } : {}) });
}
