// Rewind's part inside virtax: a guest service, which virtax itself puts into a copy, starts there and passes calls to.
// `rewind service` makes it known to the virtax on this server, and `rewind service remove` takes it back.
import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { sleep, text } from "./cluster.mjs";
export const NAME = "rewind"; const PORT = 5077, IMAGE = `127.0.0.1:${PORT}/rewind/guest:1`, FILES = ["rewind-guest", "memory", "settle"], CONFIGS = ["/etc/virtax/control.toml", "/etc/virtax/worker.toml"];
const FROM = "# Added by `rewind service`; `rewind service remove` takes it back.", TO = "# End of what `rewind service` added.", run = promisify(execFile);
const inside = (n) => readFileSync(new URL(`../inside/${n}`, import.meta.url));

/** A tar of files that is the same each time for the same files. */
export function tar(files) {
  const parts = [];
  for (const [name, mode, body] of files) {
    const h = Buffer.alloc(512), put = (s, at) => h.write(s, at, "latin1"), octal = (n, l) => n.toString(8).padStart(l - 1, "0") + "\0";
    put(name, 0); put(octal(mode, 8), 100); put(octal(0, 8), 108); put(octal(0, 8), 116); put(octal(body?.length ?? 0, 12), 124); put(octal(0, 12), 136); put("        ", 148); put(body ? "0" : "5", 156); put("ustar\x0000", 257);
    put(h.reduce((n, b) => n + b, 0).toString(8).padStart(6, "0") + "\0 ", 148); parts.push(h); if (body) parts.push(body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  return Buffer.concat([...parts, Buffer.alloc(1024)]);
}

/** The image of the service, as a registry gives it out: what each address answers. */
export function image(read = inside) {
  const sha = (b) => `sha256:${createHash("sha256").update(b).digest("hex")}`, layer = tar([["bin/", 0o755], ...FILES.map((f) => [`bin/${f}`, 0o755, read(f)])]), packed = gzipSync(layer, { level: 6 });
  const config = Buffer.from(JSON.stringify({ architecture: "amd64", os: "linux", config: { Entrypoint: ["/bin/rewind-guest"] }, rootfs: { type: "layers", diff_ids: [sha(layer)] } })), type = "application/vnd.oci.image.";
  const manifest = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: `${type}manifest.v1+json`, config: { mediaType: `${type}config.v1+json`, digest: sha(config), size: config.length }, layers: [{ mediaType: `${type}layer.v1.tar+gzip`, digest: sha(packed), size: packed.length }] }));
  const at = "/v2/rewind/guest", m = [`${type}manifest.v1+json`, manifest, sha(manifest)];
  return { digest: sha(manifest), answers: new Map([[`${at}/manifests/1`, m], [`${at}/manifests/${sha(manifest)}`, m], [`${at}/blobs/${sha(config)}`, ["application/octet-stream", config, sha(config)]], [`${at}/blobs/${sha(packed)}`, ["application/octet-stream", packed, sha(packed)]]]) };
}
/** Gives the image out on this server only, for as long as virtax fetches it. */
export async function registry(answers, port = PORT) {
  const server = createServer((q, a) => {
    if (/^\/v2\/?$/.test(q.url)) return a.writeHead(200, { "content-type": "application/json" }).end("{}");
    const [type, body, digest] = answers.get(q.url) ?? []; if (!body) return a.writeHead(404).end();
    a.writeHead(200, { "content-type": type, "content-length": body.length, "docker-content-digest": digest }).end(q.method === "HEAD" ? undefined : body);
  });
  await new Promise((ok, no) => server.once("error", no).listen(port, "127.0.0.1", ok)); return { port: server.address().port, close: () => { server.closeAllConnections(); server.close(); } };
}

export const without = (config) => { const from = config.indexOf(FROM), to = config.indexOf(TO); return from < 0 || to < from ? config : config.slice(0, from).replace(/\n+$/, "\n") + config.slice(to + TO.length).replace(/^\n/, ""); };
export const withService = (config) => `${without(config).replace(/\n*$/, "\n")}\n${FROM}\n[[common.guest_services]]\nname = "${NAME}"\nimage = "${IMAGE}"\ncommand = ["/bin/rewind-guest"]\nhooks = []\n${TO}\n`;
/** The two texts say the same but for our service: read by a real TOML reader, not by us. */
export async function onlyOurs(before, after) {
  const check = 'import json,sys,tomllib\na,b=(tomllib.loads(x) for x in json.load(sys.stdin))\ns=b["common"]["guest_services"]\nassert [x["name"] for x in s].count("rewind")==1\nb["common"]["guest_services"]=[x for x in s if x["name"]!="rewind"]\nif not b["common"]["guest_services"]: del b["common"]["guest_services"]\nassert a==b';
  const p = spawn("python3", ["-I", "-c", check], { stdio: ["pipe", "ignore", "pipe"] }); let bad = ""; p.stderr.on("data", (d) => (bad += d)); p.stdin.on("error", () => {}); p.stdin.end(JSON.stringify([before, after]));
  // What it could not read is not repeated: these files hold keys.
  if (await new Promise((r) => { p.on("close", r); p.on("error", () => r(1)); })) throw new Error(`virtax's settings are not of the kind expected, so they were left alone (${/(\w+Error)/.exec(bad)?.[1] ?? "no python3"})`);
}

const sudo = async (...c) => (await run("sudo", ["-n", ...c], { maxBuffer: 1 << 26 })).stdout;
const put = (path, body) => new Promise((ok, no) => { const p = spawn("sudo", ["-n", "tee", path], { stdio: ["pipe", "ignore", "inherit"] }); p.on("close", (c) => (c ? no(new Error(`${path} could not be written`)) : ok())); p.on("error", no); p.stdin.end(body); });
async function restart(say) {
  say("Starting virtax's control node and worker again. Machines that run go on..."); await sudo("systemctl", "restart", "virtax-control"); await sleep(3000); await sudo("systemctl", "restart", "virtax-worker");
  for (let i = 0; i < 60; i++) { const up = await Promise.all(["virtax-control", "virtax-worker"].map((u) => run("systemctl", ["is-active", u]).then(() => true, () => false))); if (up.every(Boolean)) return; await sleep(1000); }
  throw new Error("virtax did not come back");
}

/** Makes the service known to virtax and tries it on a real copy. If anything is wrong, all is put back as it was. */
export async function install({ open, say = console.log }) {
  const { answers, digest } = image(), giving = await registry(answers), was = new Map(); let changed = false;
  try {
    for (const c of CONFIGS) { const now = await sudo("cat", c); was.set(c, now); await onlyOurs(without(now), withService(now)); }
    for (const [c, now] of was) { if (!(await sudo("test", "-e", `${c}.before-rewind`).then(() => true, () => false))) await sudo("cp", "-p", c, `${c}.before-rewind`); changed = true; await put(c, withService(now)); }
    await restart(say); say(`virtax fetches the service, ${digest.slice(7, 19)}, and is asked to use it on a copy...`);
    const cluster = await answering(open);
    try {
      const { machine, guard } = await cluster.copy(await cluster.start(), "service"), from = performance.now();
      try { const r = await call(cluster, machine, "Memory", "\n", 60000), n = JSON.parse(r.out).count; say(`It answers: ${n} programs run in the copy, told by virtax's guest service "${NAME}" ${Math.round(performance.now() - from)} ms after it was asked for.`); }
      finally { await cluster.remove(machine, guard); }
    } finally { await cluster.close(); }
  } catch (e) {
    if (!changed) throw e; say(`This did not work: ${e.message}\nPutting virtax's settings back as they were...`);
    for (const [c, before] of was) await put(c, before); await restart(say); throw new Error("The service is not in use, and Rewind works as it did before.");
  } finally { giving.close(); }
}
export async function uninstall({ say = console.log }) {
  let any = false; for (const c of CONFIGS) { const now = await sudo("cat", c), clean = without(now); if (clean !== now) { any = true; await put(c, clean); } }
  if (any) await restart(say); say(any ? "Taken back. Rewind goes on without it." : "It was not there.");
}
async function answering(open) { for (let i = 0; ; i++) { let c; try { c = await open(); await c.client.machine.list(); return c; } catch (e) { await c?.close?.(); if (i > 40) throw e; await sleep(1000); } } }

/** Asks the service in a machine, giving it to the machine first. It takes a moment to be there, so ask until it is. */
export async function call(cluster, machine, method, input = "", patience = 10000) {
  const { client } = cluster, from = performance.now(); await client.machine.addService(machine, { service: NAME });
  for (;;) {
    try { return JSON.parse(text(await client.machine.service(machine, NAME).unary(`/rewind.Inside/${method}`, new TextEncoder().encode(input)))); }
    catch (e) { if (performance.now() - from > patience) throw e; await sleep(50); }
  }
}

/** Runs one of our small static programs in a copy: by virtax's guest service where virtax has it, or else as a file put
 *  there and removed with the copy. Gives what it wrote, and `by`, which of the two it was. */
export async function tool(cluster, machine, name, input = "") {
  cluster.serviced ??= cluster.client.guestService.list().then((all) => all.some((s) => s.name === NAME), () => false);
  if (await cluster.serviced) try { const r = await call(cluster, machine, { memory: "Memory", settle: "Settle" }[name], input); if (r.code !== { memory: 0, settle: 42 }[name]) throw new Error(r.err); return { ...r, by: "service" }; } catch { cluster.serviced = Promise.resolve(false); /* the other way is always there */ }
  const path = `/run/.${randomBytes(9).toString("hex")}`; await cluster.client.machine.fs.write(machine, path, new Uint8Array(inside(name)), { mode: 0o700, user: "root" });
  return { ...(await cluster.run(machine, [path], { ...(input ? { input } : {}), timeout: 120 })), by: "file" };
}
