// Shows the screen with a pretend virtax and real SSH visits, for looking at and for a browser test.
import { spawn, spawnSync } from "node:child_process"; import { mkdtempSync, rmSync, writeFileSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import ssh2 from "ssh2"; import { control } from "virtax/testing";
import { Cluster, sleep } from "../src/cluster.mjs"; import { Record } from "../src/record.mjs"; import { openDoor } from "../src/receptionist.mjs"; import { openScreen } from "../src/web.mjs";
process.env.VIRTAX_API = "api.virtax.example"; process.env.VIRTAX_API_KEY = "k"; process.env.REWIND_GUARD = "off";
await control({ exec: () => ({ output: "", code: 0 }) });
const directory = mkdtempSync(join(tmpdir(), "rt-")), cluster = await Cluster.open(), record = new Record(directory);
cluster.shell = async () => { const p = spawn("script", ["-qfc", "env PS1='root@pay-prod-01:~# ' bash --norc -i", "/dev/null"], { cwd: directory }); return { output: p.stdout, write: async (b) => void p.stdin.write(b), resize: async () => {}, close: async () => void p.kill("SIGKILL") }; };
// "What if?" runs its two inside programs on this computer, each time in an empty network of its own.
const LO = "import fcntl,socket,struct\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); fcntl.ioctl(s,0x8914,struct.pack('16sh',b'lo',0x41))";
const holders = new Map(), nets = (m) => { if (!holders.has(m.id)) holders.set(m.id, spawn("unshare", ["-n", "sleep", "600"])); return ["nsenter", ["-t", String(holders.get(m.id).pid), "-n"]]; };
const realRun = cluster.run.bind(cluster);
cluster.launch = async (m, c) => { const [n, a] = nets(m); await sleep(200); spawn(n, [...a, "python3", "-c", LO]); await sleep(200); const p = spawn(n, [...a, ...c]); return { output: p.stdout, exit: Promise.resolve({ code: 0 }) }; };
cluster.run = async (m, c, o) => { if (!o?.input) return realRun(m, c, o); const [n, a] = nets(m); await sleep(200); const p = spawn(n, [...a, ...c]); p.stdin.end(o.input); let out = "", err = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d)); return new Promise((r) => p.on("close", (code) => r({ code, out, err }))); };
process.on("exit", () => holders.forEach((h) => h.kill()));
// "Check the disk" gets an answer of the kind a server gives.
cluster.client.machine.fs.write = async () => {};
const before = cluster.run; cluster.run = async (m, c, o) => c.length === 1 ? { code: 42, out: "" } : c[1] === "-I" ? (await sleep(800), { out: JSON.stringify({ files: 6312, more: 0, removed: ["/var/backups/customers-2026-12-27.csv"], added: [{ path: "/root/kept-secret.txt", size: 7, text: "stolen\n" }, { path: "/srv/payments/loot.txt", size: 88, text: "id,name,balance\n<img src=x onerror=alert(1)>\n" }], changed: [{ path: "/usr/bin/ls", size: 71, text: "#!/bin/sh\n/usr/bin/ls.real \"$@\" | grep -v kept-secret\n" }] }) }) : c.at(-1).includes("admit to having") ? { out: JSON.stringify(["/srv/payments/loot.txt", "/usr/bin/ls"]) } : before(m, c, o);
const plainRun = cluster.run, copied = cluster.copy.bind(cluster), when = new Map();
cluster.copy = async (p, r, l, w) => { const c = await copied(p, r, l, w); when.set(c.machine.id, Number(l?.moment)); return c; };
cluster.run = async (m, c, o) => c[0] === "timeout" ? (await sleep(250), { code: 0, err: "", out: `customers.csv\n${when.get(m.id) >= 5 ? "loot.txt\n" : ""}` }) : plainRun(m, c, o);
// "Search the memory" is the real program on this computer, where a script of ours holds stolen words and has no file.
const memory = (input) => { const r = spawnSync(new URL("../inside/memory", import.meta.url).pathname, { input, maxBuffer: 1 << 28 }); return { code: r.status, out: String(r.stdout), err: String(r.stderr) }; }, first = memory("\n");
writeFileSync(join(directory, "p.csv"), "id,name,card_token,amount\n1,Ada Example,tok-made-up-0001,120000\n2,Bola Example,tok-made-up-0002,87500\n"); writeFileSync(join(directory, ".sync"), "import time\nstolen = open('p.csv').read()\ntime.sleep(900)\n");
const ghost = spawn("python3", [".sync"], { cwd: directory }); process.on("exit", () => ghost.kill()); await sleep(600); rmSync(join(directory, ".sync"));
const lastCopy = cluster.copy.bind(cluster), clean = new Set(), lastRun = cluster.run; cluster.copy = async (p, ...r) => { const c = await lastCopy(p, ...r); if (/start/.test(p.labels?.role)) clean.add(c.machine.id); return c; };
cluster.run = async (m, c, o) => c.length === 1 && o?.input ? (await sleep(500), clean.has(m.id) ? first : memory(o.input)) : lastRun(m, c, o);
// A kernel is compared on a server only. Here every other answer says that it was changed, to see both.
const adds = record.add.bind(record); let turn = 0; record.add = (e) => adds(e.kind === "memory" || e.kind === "disk" ? { ...e, kernel: turn++ % 2 ? { same: true, bytes: 31473432, count: 0, names: [], module: false, ms: 85 } : { same: false, bytes: 31473432, count: 12, names: ["wake_up_new_task", "ttwu_do_activate", "try_to_wake_up", "vfs_read", "__schedule"], module: false, ms: 85 } } : e);
const screen = await openScreen({ cluster, record, port: 7700 });
console.log(screen.link);
if (process.argv[2] !== "empty") {
  const whole = process.argv[2] === "company", { Company } = await import("../src/company.mjs"); let n = 0; const knows = new Map();
  if (whole) { const r = cluster.run; cluster.run = async (m, c, o) => c[3] === "ask" ? { code: 0, err: "", out: JSON.stringify({ have: (n += 60), sent: n, acked: n, links: 1, broken: "" }) } : c[2]?.includes("cat > ") ? (c[2].endsWith("/etc/hosts") && knows.set(m.id, o.input), { code: 0, out: "", err: "" }) : c[0] === "cat" && c[1] === "/etc/hosts" ? { code: 0, err: "", out: knows.get(m.id) } : r(m, c, o); const l = cluster.launch; cluster.launch = async (m, c, o) => o?.keep ? { exit: Promise.resolve() } : l(m, c, o); const sh = cluster.shell; cluster.shell = async (m, s) => { const x = await sh(m, s); void x.write(`PS1='root@${m.name}:~# '; clear\r`); return x; }; }
  const door = await openDoor({ cluster, record, directory, ...(whole ? { company: await Company.start(cluster) } : { start: await cluster.start() }), port: 0 });
  if (whole) { const add = record.add.bind(record); record.add = (e) => { if (e.kind === "saved" && e.attacker === 1 && e.why === "ssh pay-db-01") add({ kind: "moved", attacker: 1, from: "web", into: "db", protocol: "tcp", port: 22 }); const r = add(e); if (e.kind === "saved" && e.why === "rm loot.txt") add({ kind: "tried", attacker: 1, computer: "db", protocol: "tcp", to: "203.0.113.9", port: 443, name: "" }); return r; }; }
  const visit = (words, stay) => new Promise((ok) => { const c = new ssh2.Client(); c.on("ready", () => c.shell(async (_e, s) => { s.on("data", () => {}); await sleep(900); for (const w of words) { if (w.tried) { record.add({ kind: "tried", attacker: w.on, ...w.tried }); continue; } s.write(w + "\r"); await sleep(700); } if (!stay) c.end(); ok(); })).connect({ host: "127.0.0.1", port: door.port, username: "root", password: "admin" }); });
  await visit(["echo id,name,balance > customers.csv", "cat customers.csv", "ssh pay-db-01", "echo stolen > loot.txt", { on: 1, tried: { protocol: "udp", to: "10.64.0.1", port: 53, name: "evil.example" } }, { on: 1, tried: { protocol: "tcp", to: "203.0.113.9", port: 443, name: "" } }, "rm loot.txt", "ls loot.txt", "echo '<img src=x onerror=alert(1)>'"]);
  await visit(["whoami", "uname -a"], true);
  // "Which step?" needs real copies to play in: here it is an answer of the kind a server gives.
  record.add({ kind: "without", attacker: 1, ...(whole ? { computer: "db" } : {}), question: "test -e /root/loot.txt", reached: ["db"], plays: 11, ms: 94000, steps: [["cat customers.csv", false], ["ssh pay-db-01", true, ["db"]], ["echo stolen > loot.txt", true], ["ls loot.txt", false], ["echo '<img src=x onerror=alert(1)>'", null]].map(([command, needed, lost]) => ({ command, needed, ...(lost && whole ? { lost } : {}) })) });
}
console.log("SHOWN");
