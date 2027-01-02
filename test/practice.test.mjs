// The whole visit against the toolkit's pretend virtax: real SSH, real bash on this computer, no real machine.
import test from "node:test"; import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process"; import { readdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path"; import { createHash } from "node:crypto";
import ssh2 from "ssh2"; import { control } from "virtax/testing";
import { Cluster, sleep } from "../src/cluster.mjs"; import { Record } from "../src/record.mjs"; import { openDoor, Typed } from "../src/receptionist.mjs";

process.env.VIRTAX_API = "api.virtax.example"; process.env.VIRTAX_API_KEY = "k"; process.env.REWIND_GUARD = "off"; // no real network here

test("keystrokes become commands", () => {
  const t = new Typed(), b = (s) => new TextEncoder().encode(s);
  assert.deepEqual(t.take(b("ls -lx\x7fa\r")), ["ls -la"]);
  assert.deepEqual(t.take(b("wrong\x03")), []); assert.deepEqual(t.take(b("\x1b[Aid\n\n")), [{ typed: "id" }]); assert.deepEqual(t.take(b("\x1b[A\r")), [{ typed: "" }]); assert.deepEqual(t.take(b("ca\tx\rid\r")), [{ typed: "cax" }, "id"]); assert.deepEqual(t.take(b("\x04ab\x04\x03\r")), [{ end: true }]);
  const paste = b("\x1b[200~python3 /tmp/é.py\x1b[201~\r"); // however the bytes of a paste are cut up
  for (let i = 1; i < paste.length; i++) { const u = new Typed(); assert.deepEqual([...u.take(paste.slice(0, i)), ...u.take(paste.slice(i))], ["python3 /tmp/é.py"], `cut at ${i}`); }
  const one = new Typed(); assert.deepEqual([...paste].flatMap((x) => one.take(Uint8Array.of(x))), ["python3 /tmp/é.py"]);
});

test("two attackers, separate copies, a save per command, and a rewind", { timeout: 60000 }, async () => {
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) });
  const directory = mkdtempSync(join(tmpdir(), "rt-")), cluster = await Cluster.open(), record = new Record(directory);
  const given = [];
  cluster.shell = async (machine) => { if (!given.includes(machine.id)) given.push(machine.id); const p = spawn("bash", ["--norc", "-i"], { cwd: directory, stdio: ["pipe", "pipe", "pipe"] }); return { output: p.stdout, write: async (b) => void p.stdin.write(Buffer.from(b).toString().replace(/\r/g, "\n")), resize: async () => {}, close: async () => void p.kill("SIGKILL") }; };
  const door = await openDoor({ cluster, record, directory, start: await cluster.start(), port: 0, say: process.env.V ? console.log : () => {} });
  const visit = (password, act) => new Promise((ok, no) => { const c = new ssh2.Client(); c.on("ready", () => act(c).then(ok, no)).on("error", no).connect({ host: "127.0.0.1", port: door.port, username: "root", password }); });
  await assert.rejects(visit("a-strong-one", async () => {}));
  const attack = (words) => (c) => new Promise((ok, no) => c.shell(async (e, s) => { if (e) return no(e); let seen = ""; s.on("data", (d) => (seen += d)); await sleep(700); for (const w of words) { s.write(w + "\r"); await sleep(700); } c.end(); ok(seen); }));
  const [one] = await Promise.all([visit("admin", attack(["echo tool > tool.txt", "cat tool.txt", "rm tool.txt"])), visit("root", attack(["echo second"]))]);
  await sleep(800);
  assert.match(one, /tool/); assert.equal(new Set(given).size, 2);
  const whys = (n) => record.moments(n).map((m) => m.why);
  const m = record.moments(1).at(-1), shot = record.screen(1, m.moment); assert.ok(shot.bytes.length > 0); assert.equal(shot.size.columns, 80);
  const all = [whys(1), whys(2)].sort((a, b) => b.length - a.length);
  assert.deepEqual(all, [["logged in", "echo tool > tool.txt", "cat tool.txt", "rm tool.txt"], ["logged in", "echo second"]]);
  assert.equal(record.all().filter((e) => e.kind === "not-saved").length, 0);
  await cluster.copy(await cluster.point(record.moments(1)[1].point), "rewind");
  await door.close(); assert.deepEqual(await cluster.clean({ saves: true }), []);
  assert.equal((await cluster.client.machine.list()).length + (await cluster.client.point.list()).length + (await cluster.client.network.list()).length, 0);
  await cluster.close(); await pretend.close();
});

test("what was brought back, completed or edited is saved by its name, a slow command when it has ended, and the last one though they hang up", { timeout: 90000 }, async () => {
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), directory = mkdtempSync(join(tmpdir(), "rt-")), cluster = await Cluster.open(), record = new Record(directory), save = cluster.save.bind(cluster), had = [];
  // A real bash on a real terminal. Each save notes which files there are.
  cluster.shell = async () => { const p = spawn("script", ["-qfc", "stty cols 80 rows 24; exec bash --norc --noprofile -i", "/dev/null"], { cwd: directory, env: { PATH: process.env.PATH, TERM: "xterm", HISTFILE: "", PS1: "\\[\\e]0;x\\a\\]root@pay-prod-01:\\w# " } }); return { output: p.stdout, write: async (b) => void p.stdin.write(b), resize: async () => {}, close: async () => void p.kill("SIGKILL") }; };
  cluster.save = async (...a) => { had.push(readdirSync(directory).filter((f) => f.startsWith("t-")).join()); return save(...a); };
  const door = await openDoor({ cluster, record, directory, start: await cluster.start(), port: 0, say: process.env.V ? console.log : () => {} });
  const visit = (keys) => new Promise((ok, no) => { const c = new ssh2.Client(); c.on("ready", () => c.shell({ cols: 80, rows: 24, term: "xterm" }, async (e, s) => { if (e) return no(e); s.on("data", () => {}); await sleep(900); for (const [k, wait = 500] of keys) { s.write(k); await sleep(wait); } c.end(); ok(); })).on("error", no).connect({ host: "127.0.0.1", port: door.port, username: "root", password: "admin" }); });
  const long = `echo ${"abcdefghi ".repeat(12)}| wc -c > t-long`;
  await visit([["touch t-one\r"], ["\x1b[A"], ["\r"], ["\x1b[A\x7f\x7f\x7ftwo\r"], ["\x12one"], ["\r"], ["rm t-o\t"], ["\r"], ["sleep 1; touch t-slow\r", 1500], [long], ["\x1b[D\x1b[D\x1b[D"], ["\r"], ["\x1b[A"], ["\r"], ["\x1b[A\x15\r"], ["\r"], ["echo last > t-last\r", 0]]);
  for (let i = 0; i < 200 && !record.all().some((e) => e.kind === "left"); i++) await sleep(50);
  const all = record.moments(1); assert.deepEqual(all.map((m) => m.why), ["logged in", "touch t-one", "touch t-one", "touch t-two", "touch t-one", "rm t-one", "sleep 1; touch t-slow", long, long, "echo last > t-last"]);
  assert.deepEqual([had[3], had[5], had[6], had[9]], ["t-one,t-two", "t-two", "t-slow,t-two", "t-last,t-long,t-slow,t-two"]);
  await door.close(); await cluster.clean({ saves: true }); await cluster.close(); await pretend.close();
});

test("a guest from the internet needs their own password, few get in, and the door shuts itself", { timeout: 30000 }, async () => {
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), directory = mkdtempSync(join(tmpdir(), "rt-")), cluster = await Cluster.open(), record = new Record(directory);
  cluster.shell = async () => { let end; const over = new Promise((r) => (end = r)); return { output: (async function* () { yield Buffer.from("$ "); await over; })(), write: async () => {}, resize: async () => {}, close: async () => end() }; };
  const door = await openDoor({ cluster, record, directory, start: await cluster.start(), port: 0, say: () => {}, guests: { password: "only-for-helen-91", most: 1, minutes: 0.08 } }), open = [];
  const come = (password) => new Promise((ok, no) => { const c = new ssh2.Client(); open.push(c); c.on("ready", () => c.shell(() => ok(c))).on("error", no).on("close", () => no(new Error("shut"))).connect({ host: "127.0.0.1", port: door.port, username: "root", password }); });
  await assert.rejects(come("admin")); const c = await come("only-for-helen-91"), left = new Promise((r) => c.on("close", r)); await sleep(500);
  await assert.rejects(come("only-for-helen-91")); assert.equal(record.all().filter((e) => e.kind === "arrived").length, 1); assert.ok(!JSON.stringify(record.all()).includes("only-for-helen"));
  await left; await assert.rejects(come("only-for-helen-91")); // its time is over
  for (const x of open) x.end(); await sleep(400); await door.close(); await cluster.clean({ saves: true }); await cluster.close(); await pretend.close();
});

test("a fresh start removes the saves of attacks, keeps what they start from, and puts the record aside", async () => {
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, start = await cluster.start(), m = (await cluster.copy(start, "attacker")).machine, dir = mkdtempSync(join(tmpdir(), "rt-")), record = new Record(dir);
  await cluster.save(m, { attacker: "1", moment: "1" }); record.add({ kind: "arrived", attacker: 1 }); assert.deepEqual(await cluster.clean({ attacks: true }), []);
  assert.deepEqual((await client.point.list()).map((p) => p.id), [start.id]); const to = record.aside(); assert.match(readFileSync(to, "utf8"), /arrived/); assert.equal(record.nextAttacker(), 1); assert.equal(new Record(dir).all().length, 0);
  const G = 2 ** 30, room = async (used) => { client.cluster.pool = async () => ({ reserve: 4 * G, volumes: [{ size: 40 * G, used, handed: 40 * G }] }); return cluster.room(); };
  assert.equal((await room(10 * G)).left, 26 * G); assert.ok(!(await room(10 * G)).low); assert.ok((await room(33 * G)).low); assert.equal((await room(39 * G)).left, 0);
  await cluster.close(); await pretend.close();
});

test("a machine virtax cannot remove holds up nothing else", async () => {
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, start = await cluster.start(), stuck = (await cluster.copy(start, "prove")).machine;
  for (let i = 0; i < 12; i++) await cluster.save(stuck, { attacker: "prove-1", moment: String(i) }); const kept = await cluster.save(stuck, { attacker: "3", moment: "1" }); await cluster.copy(start, "prove");
  const remove = cluster.remove.bind(cluster); cluster.remove = (m) => (m.id === stuck.id ? new Promise(() => {}) : remove(m));
  const left = await cluster.clean({ patience: 400 }); assert.match(left.join(), /1 machine virtax did not remove/); assert.deepEqual((await client.machine.list()).map((m) => m.id), [stuck.id]);
  assert.deepEqual((await client.point.list()).map((p) => p.id).sort(), [start.id, kept.id].sort()); await cluster.close(); await pretend.close();
});

test("the proof passes on machines that keep apart, and fails on ones that do not", { timeout: 60000 }, async () => {
  const { prove } = await import("../src/prove.mjs");
  for (const broken of [false, "memory shared", "network open", "network left"]) {
    const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster;
    // The pretend virtax keeps the books; what goes on inside a machine is played here.
    const inside = new Map(), saved = new Map(), blank = { pid: 7, secret: "s3", note: "as saved", file: "only an open file: s3", mine: "", customers: true };
    const go = (m, point) => { inside.set(m.id, broken === "memory shared" ? saved.get(point.id) ?? { ...blank } : { ...(saved.get(point.id) ?? blank) }); return m; };
    const copy = cluster.copy.bind(cluster), bare = cluster.unguarded.bind(cluster), save = cluster.save.bind(cluster);
    const start = await cluster.start();
    cluster.copy = async (point, ...r) => { const c = await copy(point, ...r); go(c.machine, point); return c; };
    cluster.unguarded = async (point, n) => go(await bare(point, n), point);
    cluster.save = async (m, l) => { const was = { ...inside.get(m.id) }, p = await save(m, l); saved.set(p.id, broken === "memory shared" ? inside.get(m.id) : was); return p; };
    cluster.launch = async () => ({ exit: Promise.resolve() });
    if (broken === "network left") client.network.remove = async () => {};
    cluster.run = async (m, [, , program, what, ...words]) => {
      const x = inside.get(m.id), nets = async (id) => (await client.machine.get(id)).devices.find((d) => d.kind === "net");
      if (what === "ask") { if (words[0] === "say") x.note = words.slice(1).join(" "); return { out: JSON.stringify(x) }; }
      if (what === "reach") {
        const mine = await nets(m.id), said = {};
        for (const t of words) { let to; for (const o of await client.machine.list()) if (`${(await nets(o)).ip}:7777` === t) to = await nets(o); said[t] = to && (to.network === mine.network || broken === "network open") ? `open ${x.secret}` : "blocked TimeoutError"; }
        return { out: JSON.stringify(said) };
      }
      if (program.includes("after-the-save")) { x.after = true; return { out: "" }; }
      if (program.includes("kept-secret")) { x.lied = true; return { out: "" }; } if (program === "ls -A /root") return { out: ".bashrc\nmine" };
      const put = /echo (\d+) > \/root\/mine/.exec(program); if (put) { x.mine = put[1]; if (program.includes("rm ")) x.customers = false; return { out: "" }; }
      return { out: [x.mine, x.customers ? "customers" : ""].filter(Boolean).join("\n") };
    };
    const disk = async ({ to }) => { const x = saved.get(to.id); return { files: 9, ms: 5, added: x.lied ? [{ path: "/root/kept-secret.txt", size: 7, text: "stolen\n" }] : [], changed: [{ path: "/usr/bin/ls", size: 60 }], removed: [], hidden: ["/root/kept-secret.txt"] }; };
    const compare = async ({ disks: [a, b] }) => { const last = (await client.point.list()).find((x) => x.disks.boot === (b.id ?? b)), wrote = saved.get(last?.id)?.after; return { files: 9, added: wrote ? [{ path: "/root/after-the-save", text: "later\n" }] : [], changed: [], removed: [] }; };
    const memory = async ({ to, word }) => { const x = saved.get(to.id), has = word === x.secret; return { looked: 1e6, ms: 5, programs: [{ pid: x.pid, since: true, found: has ? 1 : 0, holds: has ? [`k ${word}`] : [], open: [{ path: "/tmp/gone", text: x.file }] }] }; };
    const said = [], { bad, rows } = await prove({ cluster, disk, compare, memory, directory: mkdtempSync(join(tmpdir(), "rt-")), saves: 6, patience: 600, say: (l) => said.push(l) });
    if (process.env.V) console.log(broken, said.join("\n"));
    const wrong = rows.filter((r) => !r.ok).map((r) => r.what).join("; ");
    if (!broken) assert.equal(wrong, ""); else assert.match(wrong, { "memory shared": /memory: each copy/, "network open": /cannot reach them/, "network left": /nothing/ }[broken]);
    assert.ok(rows.length >= 20, `${rows.length} checks`); void bad;
    await cluster.close(); await pretend.close();
  }
});

test("the disk check opens both saves on a clean machine and marks what is hidden", async () => {
  if (process.arch !== "x64") return; const { look } = await import("../src/disk.mjs");
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, start = await cluster.start(), written = [], asked = [];
  client.machine.fs.write = async (m, path, data, o) => { written.push([m.id, path, data.length, o.mode]); };
  cluster.run = async (m, c, o) => { asked.push(m.id); if (c.length === 1) return { code: 42, out: "" };
    if (c[1] === "-I") { const d = (await client.machine.get(m)).devices.filter((d) => d.mountAt); assert.deepEqual(d.map((d) => d.mountAt), c.slice(4, 6)); return { out: JSON.stringify({ files: 3, added: [{ path: "/root/x", size: 2, text: "x\n" }, { path: "/root/y", size: 2 }], changed: [], removed: [], more: 0 }) }; }
    assert.deepEqual(JSON.parse(o.input), ["/root/x", "/root/y"]); return { out: JSON.stringify(["/root/y"]) }; };
  const had = (await client.disk.list()).length, m = (await cluster.copy(start, "attacker")).machine, to = await cluster.save(m, { attacker: "1", moment: "1" }); await cluster.remove(m);
  const before = (await client.point.list()).length, d = await look({ cluster, from: start, to });
  assert.deepEqual(d.hidden, ["/root/x"]); assert.equal(d.added.length, 2); assert.equal(written.length, 2); assert.equal(new Set(asked).size, 3);
  assert.equal((await client.machine.list()).length, 0); assert.equal((await client.point.list()).length, before); assert.equal((await client.network.list()).length, 0); void had;
  await cluster.close(); await pretend.close();
});

test("the memory search tells what is odd, what is new and who holds a word", async () => {
  const { around, odd, searchMemory } = await import("../src/memory.mjs"), h = (s) => Buffer.from(s).toString("hex");
  assert.equal(around(Buffer.from("\0\x01junk\0\0id,Ada,1\n2,Bola\0\0tail"), 11, 3), "id,Ada,1\n2,Bola"); assert.equal(around(Buffer.from("\0\0the Ada x\0\0", "utf16le"), 12, 6, true), "the Ada x");
  const p = { exe: h("/usr/bin/x"), codeBytes: 0 }; assert.deepEqual(odd(p), []); assert.deepEqual(odd({ ...p, gone: true }), ["file-gone"]); assert.deepEqual(odd({ ...p, gone: true }, { gone: true }), []);
  assert.deepEqual(odd({ exe: h("/memfd:a (deleted)"), gone: true, script: 2, hidden: true, codeBytes: 4096 }, { codeBytes: 1 }), ["memory-only", "piped", "hidden", "code"]);
  if (process.arch !== "x64") return;
  // The real program, on this computer: a script that took a word into its memory and whose file is gone.
  const dir = mkdtempSync(join(tmpdir(), "rt-")), word = `stolen-${Math.random().toString(36).slice(2)}`; writeFileSync(join(dir, "loot"), `1,${word}\n`); writeFileSync(join(dir, "g.py"), "import time\nd = open('loot').read()\nprint('ok', flush=True)\ntime.sleep(60)\n");
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, start = await cluster.start(), record = new Record(dir); let ghost;
  const copied = cluster.copy.bind(cluster), of = new Map(); cluster.copy = async (q, ...r) => { const c = await copied(q, ...r); of.set(c.machine.id, q.id); return c; };
  client.machine.fs.write = async () => {}; const tool = (input) => { const r = spawnSync(new URL("../inside/memory", import.meta.url).pathname, { input, maxBuffer: 1 << 28 }); return { code: r.status, out: String(r.stdout), err: String(r.stderr) }; }, first = tool("\n");
  cluster.run = async (m, c, o) => { assert.ok(!o.input.includes(word)); return of.get(m.id) === start.id ? first : tool(o.input); };
  const m = (await cluster.copy(start, "attacker")).machine, point = (await cluster.save(m, { attacker: "1", moment: "1" })).id; await cluster.remove(m); record.add({ kind: "saved", attacker: 1, moment: 1, point });
  try {
    ghost = spawn("python3", ["g.py"], { cwd: dir }); await new Promise((r) => ghost.stdout.once("data", r)); rmSync(join(dir, "g.py")); rmSync(join(dir, "loot"));
    const d = await searchMemory({ cluster, record, attacker: 1, moment: 1, command: word }), g = d.programs.find((x) => x.pid === ghost.pid); assert.ok(g, JSON.stringify(d.programs.map((x) => x.command)));
    assert.ok(g.since && g.why.includes("script-gone") && g.file === "g.py" && g.command === "python3 g.py"); assert.ok(g.holds.some((x) => x === `1,${word}`), JSON.stringify(g.holds));
    const none = await searchMemory({ cluster, record, attacker: 1, moment: 1, command: "" }); assert.ok(none.programs.some((x) => x.pid === ghost.pid) && none.programs.every((x) => !x.found));
    for (const bad of ["ab", "x\ny", "y".repeat(201)]) await assert.rejects(searchMemory({ cluster, record, attacker: 1, moment: 1, command: bad }));
    assert.equal((await client.machine.list()).length + (await client.network.list()).length, 0);
  } finally { ghost?.kill(); await cluster.close(); await pretend.close(); }
});

test("the service is added to virtax's settings and taken back without a trace", async () => {
  const { withService, without, onlyOurs, image, registry } = await import("../src/service.mjs");
  const config = `[common]\nname = "one"\nranges = [{ block = "10.64.0.0/10", use = "machines" }]\n\n[[common.issuers]]\nkind = "ca"\nname = "default"\nkey = """-----BEGIN\nabc\n"""\n\n[own]\nname = "ctl-0"\nlisten = "10.255.255.250"\n\n[own.edge]\ncard = "eth0"\n`, now = withService(config);
  await onlyOurs(config, now); assert.equal(without(now), config); assert.equal(withService(now), now); assert.equal(without(config), config);
  const other = config + '\n[[common.guest_services]]\nname = "agent"\nimage = "a:1"\ncommand = ["/a"]\nhooks = []\n'; await onlyOurs(other, withService(other)); assert.equal(without(withService(other)), other);
  await assert.rejects(onlyOurs(config, now.replace("ctl-0", "ctl-1")), /left alone/); const inline = 'common = { name = "x" }\n'; await assert.rejects(onlyOurs(inline, withService(inline)), (e) => /left alone/.test(e.message));
  const i = image((n) => Buffer.from(`the ${n} program`)), r = await registry(i.answers, 0), get = (p, o) => fetch(`http://127.0.0.1:${r.port}${p}`, o);
  assert.equal((await get("/v2/")).status, 200); const m = await get("/v2/rewind/guest/manifests/1"), body = Buffer.from(await m.arrayBuffer()), sha = (b) => `sha256:${createHash("sha256").update(b).digest("hex")}`; assert.equal(sha(body), i.digest); assert.equal(m.headers.get("docker-content-digest"), i.digest);
  for (const d of [JSON.parse(body).config, ...JSON.parse(body).layers]) { const b = Buffer.from(await (await get(`/v2/rewind/guest/blobs/${d.digest}`)).arrayBuffer()); assert.equal(sha(b), d.digest); assert.equal(b.length, d.size); }
  assert.equal((await get("/v2/other/manifests/1")).status, 404); r.close();
});

test("a tool runs in virtax's guest service where there is one, and as a file where there is none or it fails", async () => {
  const { tool } = await import("../src/service.mjs"); if (process.arch !== "x64") return;
  const made = (services, answer) => { const did = []; return { did, client: { guestService: { list: async () => services }, machine: { fs: { write: async (_m, p) => void did.push(`wrote ${p.slice(0, 6)}`) }, addService: async (_m, s) => void did.push(`gave ${s.service}`), service: () => ({ unary: async (path, b) => { did.push(path); return answer(b); } }) } }, run: async (_m, c, o) => { did.push(`ran ${o.input ?? ""}`); return { code: 0, out: "from the file", err: "" }; } }; };
  let n = 0; const a = made([{ name: "rewind" }], (b) => { if (n++ < 2) throw new Error("not yet"); return new TextEncoder().encode(JSON.stringify({ code: 0, out: `asked ${Buffer.from(b)}`, err: "" })); });
  assert.deepEqual(await tool(a, {}, "memory", "6162\n"), { code: 0, out: "asked 6162\n", err: "", by: "service" }); assert.deepEqual(a.did, ["gave rewind", ...Array(3).fill("/rewind.Inside/Memory")]);
  const b = made([], () => {}); assert.equal((await tool(b, {}, "settle")).by, "file"); assert.deepEqual(b.did, ["wrote /run/.", "ran "]);
  const c = made([{ name: "rewind" }], () => {}); c.client.machine.addService = async () => { throw new Error("no"); }; assert.equal((await tool(c, {}, "memory", "61\n")).by, "file"); assert.equal((await tool(c, {}, "memory", "61\n")).by, "file");
});

test("run from outside the machine's own namespaces, the memory tool goes in and tells what is seen there", async (t) => {
  if (process.arch !== "x64" || process.getuid?.() !== 0 || spawnSync("unshare", ["--pid", "--mount", "--fork", "--mount-proc", "true"]).status !== 0) return t.skip("needs root");
  const world = spawn("unshare", ["--pid", "--mount", "--fork", "--mount-proc", "bash", "-c", "mount -t tmpfs t /tmp; cd /tmp; echo guest-word-77 > w; tail -f w >/dev/null & A=$!; sleep 0.4; rm w; mkdir e; sleep 9 & mount --bind e /proc/$!; echo $A $!; wait $A"], { stdio: ["ignore", "pipe", "ignore"], detached: true });
  try {
    const [held, hid] = String(await new Promise((r) => world.stdout.once("data", r))).trim().split(" ").map(Number), r = spawnSync(new URL("../inside/memory", import.meta.url).pathname, ["in"], { input: "\n", maxBuffer: 1 << 28 }), all = JSON.parse(r.stdout).programs, hex = (s) => Buffer.from(s, "hex").toString();
    assert.equal(all.find((p) => p.pid === 1) && hex(all.find((p) => p.pid === 1).args).startsWith("bash"), true); const p = all.find((x) => x.pid === held); assert.match(hex(p.args), /^tail/); assert.equal(hex(p.open[0].path), "/tmp/w (deleted)"); assert.equal(hex(p.open[0].text), "guest-word-77\n"); assert.equal(all.find((x) => x.pid === hid).hidden, true);
    const here = JSON.parse(spawnSync(new URL("../inside/memory", import.meta.url).pathname, { input: "\n", maxBuffer: 1 << 28 }).stdout).programs; assert.ok(here.some((p) => p.pid === process.pid)); // not told to go in, it stays: a world below may be of the attacker's making
  } finally { try { process.kill(-world.pid, "SIGKILL"); } catch { /* it has ended */ } }
});

test("a changed kernel is told from an unchanged one, by the bytes read from outside, and the function is named", async () => {
  const { places, changes, checkKernel } = await import("../src/kernel.mjs"), said = `00100000-3fffffff : System RAM\n  0f000000-0f000fff : Kernel code\n  0f001000-0f0017ff : Kernel rodata\n  0f002000-0f002fff : Kernel data\n00000000000001f0 A fixed\nffffffff84800000 T _text\nffffffff84800100 T vfs_read\nffffffff84800200 t __schedule\nffffffff84801000 R sys_call_table\nffffffff84802040 d modules\nffffffffc0000000 t vfs_read\t[other]\n`;
  const l = places(said); assert.deepEqual(l.stretches, [[0xf000000, 0x1000], [0xf001000, 0x800], [0xf002040, 16]]); assert.throws(() => places("00000000-00000000 : Kernel code\n"), /does not tell/);
  const was = Buffer.alloc(0x1810, 7), now = (...at) => { const b = Buffer.from(was); for (const a of at) b[a] = 0xcc; return b; };
  assert.deepEqual(changes(l, was, now()), { count: 0, names: [], module: false }); assert.deepEqual(changes(l, was, now(0x104)), { count: 1, names: ["vfs_read"], module: false });
  assert.deepEqual(changes(l, was, now(0x104, 0x106, 0x2f0, 0x1010, 0x1805)), { count: 3, names: ["vfs_read", "__schedule", "sys_call_table"], module: true });
  const from = { id: "pnt_kernel_test" }; let made = 0, gone = 0, asked = 0; const cluster = { guarded: true, copy: async () => (made++, { machine: { id: "first" }, guard: {} }), remove: async () => void gone++, run: async () => (asked++, { out: said }), client: { machine: { get: async () => ({ devices: [] }) } } };
  const read = async (c) => { if (c.no) throw new Error("no such card"); return c.machine.id === "first" ? was : c.bytes; }, look = (copy) => checkKernel({ cluster, copy: { machine: { id: "x" }, ...copy }, from, read });
  assert.equal((await look({ bytes: now() })).same, true); const k = await look({ bytes: now(0x104) }); assert.equal(k.same, false); assert.deepEqual(k.names, ["vfs_read"]); assert.deepEqual([made, gone, asked], [1, 1, 1]); // the attacker's machine itself is never asked
  assert.match((await look({ no: true })).unread, /no such card/); assert.match((await look({ bytes: Buffer.alloc(3) })).unread, /not all/); assert.equal(await checkKernel({ cluster: { guarded: false }, copy: {}, from }), undefined);
});

test("a program that the kernel does not tell of is found in the bare memory, and one that has just begun or ended is not taken for it", async () => {
  const { learn, unlisted } = await import("../src/shape.mjs"), hex = (s) => Buffer.from(s).toString("hex"), cluster = { held: async (_m, f) => f() }, copy = { machine: {}, guard: {} }, seen = (pid, args, more = {}) => ({ pid, world: pid + 100, args: hex(args), exe: hex("/x"), name: hex("x"), gone: false, ...more });
  const init = seen(0, "init"), web = seen(7, "web\0on"), ghost = seen(9, "ghost\0now", { gone: true }), brief = seen(11, "brief"); let asked = 0;
  const look = (rounds, told) => { let n = 0; asked = 0; return unlisted({ cluster, copy, shape: ["1"], all: told, again: async () => (asked++, told), read: async (_c, w) => { assert.deepEqual(w, ["list", "1"]); return JSON.stringify({ programs: rounds[Math.min(n++, rounds.length - 1)], looked: 5 }); } }); };
  const good = await look([[init, web]], [{ pid: 7 }]); assert.deepEqual([good.count, good.hidden, asked], [1, [], 0]);
  const bad = await look([[init, web, ghost, brief], [init, web, ghost]], [{ pid: 7 }]); assert.deepEqual([bad.hidden, asked], [[{ pid: 9, command: "ghost now", file: "/x", gone: true }], 1]);
  const said = "  0f000000-0f000fff : Kernel code\nffffffff84800000 T _text\nffffffff84900000 D init_task\nffffffff84a00000 D page_offset_base\n"; let told;
  assert.deepEqual(await learn(cluster, copy, said, [{ pid: 7, gone: true, exe: hex("/x (deleted)"), args: hex("web") }], async (_c, w, t) => { told = [w, t]; return "1 2 3\n"; }), ["1", "2", "3"]);
  assert.deepEqual(told, [["learn", "0f000000", "ffffffff84800000", "ffffffff84900000", "ffffffff84a00000"], `7 1 ${hex("/x")} ${hex("web")}\n`]); await assert.rejects(learn(cluster, copy, "nothing", []), /does not tell/);
});

test("a program that tries to get out is saved as it tries: once for each address and command, and never without end", async () => {
  const { Visit } = await import("../src/receptionist.mjs"), record = new Record(mkdtempSync(join(tmpdir(), "rt-"))); let tell, n = 0;
  const cluster = { save: async () => ({ id: `p${++n}` }), caught: async (_m, _l, since) => (assert.ok(since > 0), { point: { id: `p${++n}` }, behind: 7 }) }, v = new Visit({ cluster, record, say: () => {}, attacker: 1, machine: {}, guard: { tell: (f) => (tell = f) } }), cdn = { protocol: "dns", name: "cdn.example", to: "10.0.0.1", port: 53 };
  tell(cdn); await v.settled(); assert.equal(record.moments(1).length, 0); // not before the first save, which is of an untouched copy
  await v.save("logged in"); const run = v.ran("python3 up.py"); tell(cdn); tell(cdn); tell({ protocol: "tcp", to: "203.0.113.80", port: 80 }); await run;
  const all = record.moments(1); assert.deepEqual(all.map((m) => m.why), ["logged in", "trying to reach cdn.example", "trying to reach 203.0.113.80, port 80", "python3 up.py"]); assert.deepEqual([all[1].caught.name, all[1].during, all[1].behind, all[3].caught], ["cdn.example", "python3 up.py", 7, undefined]);
  for (let i = 0; i < 40; i++) tell({ protocol: "tcp", to: "203.0.113.9", port: i }); await v.settled(); assert.equal(record.moments(1).filter((m) => m.caught).length, 12);
});

test("an attack is compared with the very save it began from, and an older one is not called tampered with", async () => {
  const { startOf } = await import("../src/company.mjs"), pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), start = await cluster.start(), record = new Record(mkdtempSync(join(tmpdir(), "rt-")));
  const m = (await cluster.copy(start, "attacker")).machine, other = await cluster.save(m, { attacker: "x", moment: "1" }); record.add({ kind: "arrived", attacker: 1, began: { one: other.id } }); record.add({ kind: "arrived", attacker: 2 });
  assert.deepEqual([(await startOf({ cluster, record, attacker: 1 })).from.id, (await startOf({ cluster, record, attacker: 1 })).sure], [other.id, true]); const two = await startOf({ cluster, record, attacker: 2 }); assert.deepEqual([two.from.id, two.sure], [start.id, false]);
  await cluster.clean({ saves: true }); await cluster.close(); await pretend.close();
});

test("a company is saved whole while held still, copied whole, and leaves nothing", { timeout: 60000 }, async () => {
  const { Company, ROLES } = await import("../src/company.mjs"), pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, hosts = []; let n = 0;
  const knows = new Map(); cluster.run = async (m, c, o) => { if (c[0] === "sh" && c[2].endsWith("mv /etc/.hosts /etc/hosts")) { hosts.push(o.input); knows.set(m.id, hosts.length === 2 ? "127.0.0.1 localhost\n" : o.input); } if (c[0] === "cat" && c[1] === "/etc/hosts") return { code: 0, err: "", out: knows.get(m.id) }; return { code: 0, err: "", out: c[3] === "ask" ? JSON.stringify({ have: (n += 60), sent: n, acked: n, links: 1, broken: "" }) : "" }; };
  cluster.launch = async () => ({ exit: Promise.resolve() });
  const save = cluster.save.bind(cluster), phases = []; cluster.save = async (m, l) => { if (l.computer) for (const x of await client.machine.list()) phases.push(x.phase); return save(m, l); };
  const launch = cluster.launch; let slips = 1; const said = []; cluster.launch = async (...a) => { if (slips-- > 0) throw new Error("a slip"); return launch(...a); }; // the first try goes wrong, the next one does not
  const start = await Company.start(cluster, (l) => said.push(l)); assert.ok(said.some((l) => /had lost the addresses/.test(l))); assert.match(said.at(-1), /a slip.*Once more/); assert.deepEqual(Object.keys(start), Object.keys(ROLES)); assert.ok(phases.length >= 9 && phases.every((p) => p === "paused"), phases.join());
  assert.equal((await client.point.list()).length, 3); assert.equal((await client.machine.list()).length, 0); assert.equal((await client.network.list()).length, 0);
  assert.deepEqual(await Company.start(cluster), start); // made once
  const { builds } = await import("../src/company.mjs"), lines = []; assert.deepEqual(await builds({ cluster, times: 2, say: (l) => lines.push(l) }), { bad: 0 }); // made anew, and only that let go
  assert.equal(lines.filter((l) => /^PASS .* at the first try/.test(l)).length, 2); assert.deepEqual((await client.point.list()).map((p) => p.id).sort(), Object.values(start).map((p) => p.id).sort());
  slips = 1; assert.deepEqual(await builds({ cluster, times: 1, say: () => {} }), { bad: 1 }); assert.deepEqual(await Company.start(cluster), start); // a try too many is told
  const c = await Company.open(cluster, start), nets = new Set((await client.machine.list()).map((m) => m.devices.find((d) => d.kind === "net").network));
  assert.equal(nets.size, 1); for (const [r, a] of Object.entries(c.addresses)) assert.ok(hosts.at(-1).includes(`${a} ${ROLES[r]} ${r}`)); assert.deepEqual((await client.machine.list()).map((m) => m.name).sort(), Object.values(ROLES).sort());
  cluster.save = async (m, l) => { if (l.computer === "db") throw new Error("no room"); return save(m, l); };
  await assert.rejects(c.save({ attacker: "1", moment: "1" }), /no room/); // a part of a company is no company
  assert.equal((await client.point.list()).length, 3); assert.ok((await client.machine.list()).every((m) => m.phase === "running"));
  await c.remove(); assert.equal((await client.machine.list()).length + (await client.network.list()).length, 0);
  await cluster.close(); await pretend.close();
});

test("only the hosts file as Rewind left it is taken for Rewind's own", async () => {
  const { ownHosts } = await import("../src/disk.mjs"), hosts = "127.0.0.1 localhost\n10.64.0.4 pay-db-01 db\n", f = (text, path = "/etc/hosts") => ({ path, text, size: text.length });
  assert.ok(ownHosts(f(hosts), hosts)); assert.ok(ownHosts(f(hosts + "127.0.0.1 pay-prod-01\n"), hosts));
  assert.ok(!ownHosts(f(hosts + "203.0.113.9 updates.example\n"), hosts)); assert.ok(!ownHosts(f(hosts.replace("0.4", "0.9")), hosts));
  assert.ok(!ownHosts(f(hosts, "/etc/passwd"), hosts)); assert.ok(!ownHosts({ ...f(hosts), size: 9000 }, hosts)); assert.ok(!ownHosts(f(hosts), undefined));
});

test("a company's own payments are not taken for the tried program's doing", async () => {
  const { ownWork } = await import("../src/whatif.mjs"), hosts = "127.0.0.1 localhost\n10.64.0.3 pay-prod-01 web\n10.64.0.4 pay-db-01 db\n10.64.0.2 pay-backup-01 backup\n";
  const web = ownWork(hosts, "web"); assert.ok(web({ to: "10.64.0.4", port: 5432 })); assert.ok(!web({ to: "10.64.0.4", port: 22 })); assert.ok(!web({ to: "203.0.113.9", port: 5432 }));
  assert.ok(ownWork(hosts, "db")({ to: "10.64.0.2", port: 8730 })); assert.ok(!ownWork(hosts, "backup")({ to: "10.64.0.4", port: 5432 })); assert.ok(!ownWork(undefined, "web")({ to: "10.64.0.4", port: 5432 }));
});

test("every moment is asked at once, in order, and the change is found", { timeout: 60000 }, async () => {
  const { askEvery, runs } = await import("../src/every.mjs"), pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, start = await cluster.start();
  const record = new Record(mkdtempSync(join(tmpdir(), "rt-"))), m = (await cluster.copy(start, "attacker")).machine; record.add({ kind: "arrived", attacker: 1 });
  for (let i = 1; i <= 12; i++) record.add({ kind: "saved", attacker: 1, moment: i, why: `step ${i}`, point: (await cluster.save(m, { attacker: "1", moment: String(i) })).id });
  await cluster.remove(m); let open = 0, most = 0; const copy = cluster.copy.bind(cluster), at = new Map();
  cluster.copy = async (p, r, l) => { const c = await copy(p, r, l); at.set(c.machine.id, Number(l.moment)); most = Math.max(most, ++open); return c; };
  cluster.run = async (x, c) => { const n = at.get(x.id); await new Promise((r) => setTimeout(r, (13 - n) * 8)); open--; if (n === 9) throw new Error("no answer"); assert.equal(c.at(-1), "ls /root"); return { code: 0, out: n < 5 ? "a\n" : "a\nloot\n", err: "" }; };
  const r = await askEvery({ cluster, record, attacker: 1, command: "ls /root" });
  assert.deepEqual(r.runs.map((x) => [x.from, x.to, x.count, x.failed ?? x.output]), [[1, 4, 4, "a\n"], [5, 8, 4, "a\nloot\n"], [9, 9, 1, "no answer"], [10, 12, 3, "a\nloot\n"]]);
  assert.ok(most > 1 && most <= 5, `${most} at once`); assert.equal((await client.machine.list()).length + (await client.network.list()).length, 0);
  await assert.rejects(askEvery({ cluster, record, attacker: 1, command: " " })); await assert.rejects(askEvery({ cluster, record, attacker: 7, command: "ls" }), /no moments/);
  assert.equal(runs([{ moment: 1, code: 0, output: "" }, { moment: 2, code: 1, output: "" }]).length, 2);
  await cluster.close(); await pretend.close();
});

test("a comparison puts what differs first and drops nothing", async () => {
  const { telling } = await import("../src/whatif.mjs"), py = "/usr/local/lib/python3.13/json/__pycache__/x.cpython-313.pyc";
  assert.deepEqual(telling(["/root/.done", "/tmp/a", py], ["/tmp/a"]), { only: ["/root/.done"], rest: ["/tmp/a", py] });
  assert.deepEqual(telling(["/root/__pycache__/x.pyc"], []).only, ["/root/__pycache__/x.pyc"]);
});

test("a report cannot be made to run what an attacker typed", async () => {
  const { report } = await import("../src/report.mjs"), record = new Record(mkdtempSync(join(tmpdir(), "rt-")));
  record.add({ kind: "arrived", attacker: 1, from: "127.0.0.1" }); record.add({ kind: "saved", attacker: 1, moment: 1, why: "<script>alert(1)</script>" });
  const page = report(record, 1); assert.ok(!page.includes("<script>")); assert.match(page, /&#60;script&#62;/); assert.equal(report(record, 2), undefined);
});

test("the whole attack is played in rounds, and what does not hold is told with its reason", { timeout: 60000 }, async () => {
  const { rounds } = await import("../src/rounds.mjs");
  for (const broken of ["", "it got out", "saved too late", "not in memory", "payments torn", "save left", "no answer"]) {
    const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster; cluster.guarded = true; cluster.launch = async () => ({ exit: Promise.resolve() });
    // The pretend virtax keeps the books; files and the guard's word are played here.
    const files = new Map(), saved = new Map(), heard = new Map(), save = cluster.save.bind(cluster), remove = cluster.remove.bind(cluster); let hosts = new Map();
    cluster.copy = async (p, _role, _labels, at = {}) => { const machine = await cluster.unguarded(p, at.network, at.name); files.set(machine.id, { ...(saved.get(p.id) ?? {}) }); return { machine, guard: { allow: async () => {}, forget() {}, tell: (f) => heard.set(machine.id, f) } }; };
    cluster.save = async (m, l) => { const was = { ...files.get(m.id) }, p = await save(m, l); saved.set(p.id, was); return p; }; cluster.remove = (m) => remove(m);
    client.machine.fs.write = async (m, path, b) => { files.get(m.id)[path] = new TextDecoder().decode(b); };
    cluster.run = async (m, c, o) => {
      const x = files.get(m.id), out = (t) => ({ code: 0, err: "", out: t ?? "" }), line = c[2] ?? "";
      if (line.endsWith("mv /etc/.hosts /etc/hosts")) { hosts.set(m.id, o.input); return out(); } if (c[0] === "cat") return out(hosts.get(m.id));
      if (c[3] === "ask") return out(JSON.stringify({ have: (x.n = (x.n ?? 0) + 90), sent: x.n, acked: x.n, links: 1, broken: broken === "payments torn" && x.past ? "payment 7 never came, 8 did" : "" }));
      if (line.startsWith("setsid python3 /tmp/updater.py")) { if (broken === "no answer") return out(); x.said = broken === "it got out" ? "Update complete.\n" : "Already up to date.\n"; setTimeout(() => heard.get(m.id)({ protocol: "dns", name: "cdn.example", to: "10.0.0.1", port: 53 }), 5); return out(); }
      if (line.startsWith("cat /tmp/said")) return out(x.said); if (line.startsWith("cat /root/.done")) return out(broken === "it got out" ? "sent" : "");
      if (line.startsWith("rm /srv/database/payments.csv")) { for (const p of saved.values()) if (p["/srv/database/payments.csv"]) p.past = true; delete x["/srv/database/payments.csv"]; return out(); }
      if (line.startsWith("cat /srv/database/payments.csv")) return out(x["/srv/database/payments.csv"]); return out();
    };
    const recall = async ({ to, word }) => ({ programs: word === "cdn.example" ? (broken === "saved too late" ? [] : [{ command: "python3 /tmp/updater.py", found: 1, why: [], holds: [word] }]) : broken === "not in memory" ? [{ command: "python3 /root/.sync", found: 0, why: ["script-gone"], holds: [] }] : [{ command: "python3 /root/.sync", found: 1, why: ["script-gone"], holds: [`1,${word}`] }] });
    if (broken === "save left") { const drop = client.point.remove.bind(client.point); client.point.remove = async (p) => (p.labels?.moment === "after" ? undefined : drop(p)); }
    const said = [], directory = mkdtempSync(join(tmpdir(), "rt-")), real = globalThis.setTimeout; if (broken === "no answer") globalThis.setTimeout = (f, ms, ...a) => real(f, ms === 30000 ? 20 : ms, ...a);
    let got; try { got = await rounds({ cluster, times: broken === "no answer" ? 7 : 2, directory, recall, patience: 5, say: (l) => { said.push(l); if (process.env.V) console.log(broken, l); } }); } finally { globalThis.setTimeout = real; }
    const text = said.join("\n"); assert.equal(readFileSync(join(directory, "rounds.txt"), "utf8").trim(), text.slice(text.indexOf("The whole attack")).trim());
    const q = { "it got out": ["blocked", /nothing got out: no, the program said "Update complete/], "saved too late": ["caught", /no such program in the save/], "not in memory": ["held", /holds this round's word/], "payments torn": ["back", /payment 7 never came/], "save left": ["clean", /nothing left behind: no, point/] }[broken];
    if (!broken) { assert.equal(got.bad, 0, text); assert.match(text, /2 of 2 rounds passed whole/); const left = await client.point.list(); assert.equal(left.length, 3); assert.equal((await client.machine.list()).length + (await client.network.list()).length, 0); }
    else if (broken === "no answer") { assert.equal(got.bad, 7); assert.equal(got.all.length, 5); assert.match(text, /it was cut short: its try to get out took longer/); assert.match(text, /the other 2 are not tried/); assert.match(text, /0 of 5  nothing got out \(5 cut short before this was asked\)/); }
    else { assert.equal(got.bad, 2, broken); assert.match(text, q[1]); for (const r of got.all) for (const [k, ok] of Object.entries(r.ok)) assert.equal(ok, k !== q[0], `${broken}: ${k}\n${text}`); }
    await cluster.close(); await pretend.close();
  }
});

test("only one command at a time works with the machines of a server, and the place is free again when it ends", async () => {
  const { alone } = await import("../src/alone.mjs"), { createServer } = await import("node:net"), free = await new Promise((ok) => { const s = createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => ok(port)); }); });
  const first = await alone(free); await assert.rejects(alone(free), /Another .\/rewind is at work/); await new Promise((r) => first.close(r)); (await alone(free)).close();
  const run = (what) => spawnSync(process.execPath, [new URL("../src/rewind.mjs", import.meta.url).pathname, what], { env: { ...process.env, REWIND_ALONE: String(free), REWIND_DATA: mkdtempSync(join(tmpdir(), "rt-")) }, encoding: "utf8", timeout: 20000 });
  const busy = spawn(process.execPath, ["-e", `require("net").createServer().listen(${free}, "127.0.0.1", () => console.log("held"))`], { stdio: ["ignore", "pipe", "ignore"] }); await new Promise((r) => busy.stdout.once("data", r));
  try { const clean = run("clean"); assert.equal(clean.status, 1); assert.match(clean.stderr, /Another .\/rewind is at work/); assert.match(run("list").stdout, /Nothing saved yet/); } finally { busy.kill(); }
});

test("a server that lets no machine out is told what to do", async () => {
  const { whyNot } = await import("../src/cluster.mjs");
  const shut = whyNot({ err: "W: Failed to fetch http://deb.debian.org/debian/dists/trixie/InRelease\nW: Some index files failed to download.", out: "" });
  assert.match(shut, /docs\/install\.md, step 4/);
  assert.equal(whyNot({ err: "first\nno space left on device", out: "" }), "no space left on device");
});

test("the step an attack could not do without is found, and one wrong replay is not taken for it", { timeout: 60000 }, async () => {
  const { steps, causes, fits, whichStep, types } = await import("../src/without.mjs");
  assert.deepEqual(steps(["id", "cat > a <<'X'", "one", "X", "ls", "exit"]), [["id"], ["cat > a <<'X'", "one", "X"], ["ls"]]); assert.equal(fits(32 * 2 ** 30), 4); assert.equal(fits(15 * 2 ** 30), 2);
  const pretend = await control({ exec: () => ({ output: "", code: 0 }) }), cluster = await Cluster.open(), { client } = cluster, one = await cluster.start(), at = new Map(), dir = (m) => { if (!at.has(m.id)) at.set(m.id, mkdtempSync(join(tmpdir(), "rw-"))); return at.get(m.id); };
  let most = 0, open = 0; const copy = cluster.copy.bind(cluster), remove = cluster.remove.bind(cluster); cluster.copy = async (...a) => { most = Math.max(most, ++open); return copy(...a); }; cluster.remove = async (...a) => { open--; return remove(...a); };
  cluster.shell = async (m) => { const p = spawn("bash", ["--norc", "-i"], { cwd: dir(m), env: { ...process.env, PS1: "x# " }, stdio: ["pipe", "pipe", "pipe"] }), out = (async function* () { const q = []; let wake, done; for (const s of [p.stdout, p.stderr]) s.on("data", (b) => { q.push(b); wake?.(); }); p.on("close", () => { done = true; wake?.(); }); while (!done || q.length) { if (q.length) yield q.shift(); else await new Promise((r) => (wake = r)); } })(); return { output: out, write: async (b) => void p.stdin.write(Buffer.from(b).toString().replace(/\r/g, "\n")), close: async () => void p.kill("SIGKILL") }; };
  let slip = 0; cluster.run = async (m, c) => { const r = spawnSync("bash", ["-c", c.at(-1)], { cwd: dir(m), encoding: "utf8" }); if (slip && !r.status) { slip--; return { code: 1, out: "", err: "" }; } return { code: r.status, out: r.stdout, err: r.stderr }; };
  const how = { cluster, starts: { one }, settle: 10, atOnce: 2, typing: { pace: 5 } }, commands = ["echo tok > a", "ls", "cat > s <<'X'", "cp a b", "X", "sh s", "exit"];
  const r = await causes({ ...how, commands, question: "grep -q tok b" }); assert.deepEqual(r.steps.map((s) => s.needed), [true, false, true, true]); assert.equal(r.plays, 2 + 4 + 3); assert.ok(most <= 2, `${most}`);
  await assert.rejects(causes({ ...how, commands, question: "true" }), /before the attacker/); await assert.rejects(causes({ ...how, commands, question: "test -e never" }), /did not end the same way/); await assert.rejects(causes({ ...how, commands: ["exit"], question: "false" }), /no commands/); await assert.rejects(causes({ ...how, commands, question: "no-such-tool" }), /could not be answered/);
  // One replay goes wrong by itself: asked again, it happens, and the step is not blamed.
  const run = cluster.run; let yes = 0; cluster.run = async (m, c) => { const x = await run(m, c); return !x.code && ++yes === 2 ? { code: 1, out: "", err: "" } : x; };
  const q = await causes({ ...how, atOnce: 1, commands: ["ls", "echo tok > b"], question: "grep -q tok b" }); assert.deepEqual(q.steps.map((s) => s.needed), [null, true]); cluster.run = run;
  const sh = await cluster.shell({ id: "slow" }); assert.equal(await types(sh, [["exec 2>&1; sleep 30"]], { longest: 200, pace: 1 }), 1);
  const record = new Record(mkdtempSync(join(tmpdir(), "rt-"))); record.add({ kind: "arrived", attacker: 1, from: "x", began: { one: one.id } }); for (const command of commands) record.add({ kind: "command", attacker: 1, command });
  await assert.rejects(whichStep({ ...how, record, attacker: 1, command: "grep -q tok b" }), /still inside/); record.add({ kind: "left", attacker: 1 });
  const e = await whichStep({ ...how, record, attacker: 1, command: "grep -q tok b" }); assert.equal(e.kind, "without"); const { report } = await import("../src/report.mjs"); assert.match(report(record, 1), /Which step caused this/);
  assert.equal((await client.machine.list()).length + (await client.network.list()).length, 0); for (const d of at.values()) rmSync(d, { recursive: true, force: true }); await cluster.close(); await pretend.close();
});

test("the screen says there was more than one way only if every step was judged", () => {
  const code = readFileSync(new URL("../web/app.js", import.meta.url), "utf8"), take = (from) => code.slice(code.indexOf(from)).split(/\n(?=\S)/)[0] + "\n}";
  const count = code.match(/^const count = .*$/m)[0], verdict = new Function(`${count}\n${take("function verdict(")}\nreturn verdict;`)();
  const no = { needed: false }, yes = { needed: true }, unsure = { needed: null }, failed = { failed: "no room" };
  assert.match(verdict([no, no]), /more than one way/);
  for (const steps of [[no, failed], [no, unsure], [failed, failed], [unsure]]) assert.equal(verdict(steps), "No step could be shown to be needed; some could not be judged");
  assert.equal(verdict([no, yes, failed]), "1 step of 3 was needed"); assert.equal(verdict([yes, yes, no]), "2 steps of 3 were needed");
  assert.match(code, /textContent: verdict\(d\.steps\)/); // and it is what the screen shows
});
