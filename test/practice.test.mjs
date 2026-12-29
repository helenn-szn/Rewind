// The whole visit against the toolkit's pretend virtax: real SSH, real bash on this computer, no real machine.
import test from "node:test"; import assert from "node:assert/strict";
import { spawn } from "node:child_process"; import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import ssh2 from "ssh2"; import { control } from "virtax/testing";
import { Cluster, sleep } from "../src/cluster.mjs"; import { Record } from "../src/record.mjs"; import { openDoor, Typed } from "../src/receptionist.mjs";

test("keystrokes become commands", () => {
  const t = new Typed(), b = (s) => new TextEncoder().encode(s);
  assert.deepEqual(t.take(b("ls -lx\x7fa\r")), ["ls -la"]);
  assert.deepEqual(t.take(b("wrong\x03")), []); assert.deepEqual(t.take(b("\x1b[Aid\n\n")), ["id"]);
});

test("two attackers, separate copies, a save per command, and a rewind", { timeout: 60000 }, async () => {
  process.env.VIRTAX_API = "api.virtax.example"; process.env.VIRTAX_API_KEY = "k"; process.env.REWIND_GUARD = "off"; // no real network here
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
      const put = /echo (\d+) > \/root\/mine/.exec(program); if (put) { x.mine = put[1]; if (program.includes("rm ")) x.customers = false; return { out: "" }; }
      return { out: [x.mine, x.customers ? "customers" : ""].filter(Boolean).join("\n") };
    };
    const said = [], { bad, rows } = await prove({ cluster, directory: mkdtempSync(join(tmpdir(), "rt-")), saves: 6, patience: 600, say: (l) => said.push(l) });
    if (process.env.V) console.log(broken, said.join("\n"));
    const wrong = rows.filter((r) => !r.ok).map((r) => r.what).join("; ");
    if (!broken) assert.equal(wrong, ""); else assert.match(wrong, { "memory shared": /memory: each copy/, "network open": /cannot reach them/, "network left": /nothing/ }[broken]);
    assert.ok(rows.length >= 13, `${rows.length} checks`); void bad;
    await cluster.close(); await pretend.close();
  }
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
