// One attack as a page that stands alone. All that came from the attacker is escaped, and the page runs no script.
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const time = (at) => at.slice(11, 19), plain = (s) => s.replace(/\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(\x07|\x1b\\)|.)/g, "").replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "");
const reach = (t) => (t.name ? `Looked up ${t.name}` : `Tried ${t.protocol} to ${t.to}${t.port ? `, port ${t.port}` : ""}`);
const lines = (title, all) => (all.length ? `<dt>${title}</dt><dd>${all.map((x) => `<code>${esc(x)}</code>`).join("<br>")}</dd>` : "");
const side = (r) => `<section><h4>${r.online ? "With a pretend internet" : "With no internet"}</h4><pre>${esc(plain(r.output)) || "(printed nothing)"}</pre><dl>
<dt>Ended</dt><dd>${r.late ? "stopped by us: it ran too long" : `code ${r.code}`}, after ${r.ms} ms</dd>
${lines("Tried to reach, and was stopped", r.tried.map(reach))}${lines("Asked the pretend internet for", [...new Set(r.met.filter((e) => e.name).map((e) => e.name))])}
${r.met.filter((e) => e.to).map((e) => `<dt>Sent ${e.bytes} bytes to ${esc(e.site || e.to)}, port ${e.port}</dt><dd>${e.data ? `<pre>${esc(e.data)}</pre>` : "encrypted, so not readable"}</dd>`).join("")}
${lines("Files only this copy added", r.added)}${lines("Files only this copy changed", r.changed)}${lines("Files only this copy removed", r.removed)}${r.rest?.length ? `<dt>Other files</dt><dd><details><summary>${r.rest.length} changed in both copies alike, or are Python's own cache</summary>${r.rest.map((x) => `<code>${esc(x)}</code>`).join("<br>")}</details></dd>` : ""}${lines("Left running", r.left)}</dl></section>`;

const files = (title, all) => (all.length ? `<dt>${title}</dt><dd>${all.map((f) => `<code>${esc(f.path)}</code>, ${f.size} bytes${f.text ? `<pre>${esc(plain(f.text))}</pre>` : ""}`).join("<br>")}</dd>` : "");
const disk = (d) => { const hides = (f) => d.hidden.includes(f.path); return `<h3>At moment ${d.moment}</h3><dl>${files("Hidden: on the disk, but the attacker's computer did not list it", [...d.added, ...d.changed].filter(hides))}${files("Added", d.added.filter((f) => !hides(f)))}${files("Changed", d.changed.filter((f) => !hides(f)))}${lines("Removed", d.removed)}</dl>${d.more ? `<p>${d.more} more are not listed.</p>` : ""}${d.unasked ? "<p>The attacker's computer could not be asked what it lists, so hidden files are not marked.</p>" : ""}`; };

export function report(record, attacker) {
  const all = record.all().filter((e) => e.attacker === attacker), came = all.find((e) => e.kind === "arrived"); if (!came) return;
  const saved = all.filter((e) => e.kind === "saved"), tried = all.filter((e) => e.kind === "tried"), failed = all.filter((e) => e.kind === "not-saved"), asked = all.filter((e) => e.kind === "what-if"), disks = [...new Map(all.filter((e) => e.kind === "disk").map((e) => [e.moment, e])).values()], left = all.findLast((e) => e.kind === "left");
  const rows = all.filter((e) => ["saved", "tried", "not-saved"].includes(e.kind)).map((e) => `<tr class="${e.kind}"><td>${time(e.at)}</td><td>${e.kind === "tried" ? `${esc(reach(e))}. Stopped.` : `<code>${esc(e.why)}</code>`}</td><td>${e.kind === "saved" ? `moment ${e.moment}` : e.kind === "tried" ? "" : "not saved"}</td></tr>`).join("\n");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="content-security-policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Rewind report: attacker ${attacker}</title><style>
body{font:16px/1.5 "IBM Plex Sans",system-ui,sans-serif;color:#16211f;background:#fff;max-width:960px;margin:40px auto;padding:0 24px}h1{font-size:28px;line-height:1.2;margin:0 0 8px}h2{font-size:20px;margin:36px 0 10px}h3{font-size:16px;margin:24px 0 8px}h4{margin:0 0 8px}
code,pre{font:14px/1.5 "IBM Plex Mono",ui-monospace,Consolas,monospace;overflow-wrap:anywhere}pre{background:#eef2f2;padding:10px 12px;border-radius:6px;white-space:pre-wrap;margin:0}
table{border-collapse:collapse;width:100%}td,th{text-align:left;vertical-align:top;padding:7px 12px 7px 0;border-bottom:1px solid #d5dcdc}td:first-child,td:last-child{white-space:nowrap;color:#5a6967}.tried td:nth-child(2),.not-saved td{color:#c2361b}
.two{display:grid;grid-template-columns:1fr 1fr;gap:24px}.two>*{min-width:0}dt{font-weight:600;margin-top:12px}dd{margin:2px 0 0}@media(max-width:700px){.two{grid-template-columns:1fr}}</style>
<h1>Attacker ${attacker}</h1><p>Got in from ${esc(came.from)} on ${came.at.slice(0, 10)} at ${time(came.at)}${left ? ` and left at ${time(left.at)}` : ", and had not left when this was made"}. ${saved.length} moment${saved.length === 1 ? "" : "s"} saved, ${tried.length} attempt${tried.length === 1 ? "" : "s"} to reach out stopped${failed.length ? `, ${failed.length} save${failed.length === 1 ? "" : "s"} failed` : ""}. Times are UTC.</p>
<h2>What happened</h2><table><tr><th>Time</th><th>Step</th><th>Save</th></tr>${rows}</table>
${disks.length ? `<h2>What changed on the disk</h2><p>Since the attacker got in, read from the saved disk by a clean machine.</p>${disks.map(disk).join("")}` : ""}
${asked.length ? `<h2>What if?</h2>${asked.map((e) => `<h3>From moment ${e.moment}: <code>${esc(e.command)}</code></h3><div class="two">${side(e.without)}${side(e.withit)}</div>`).join("")}` : ""}
<h2>How far to trust this</h2><p>The steps, saves, stopped attempts and changes on the disk were read or written down outside the attacker's computer. The files and programs listed under "What if?" were read by a program inside a copy, so an attacker who prepared for that could mislead it. The pretend internet answers common ports only, and cannot read encrypted traffic. A program that did nothing here may still do something elsewhere.</p></html>`;
}
