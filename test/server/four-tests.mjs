// Rewind: the four tests that decide whether the idea can be built on this server.
import { connect } from "virtax";
import { readFileSync, readdirSync, existsSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const IMAGE = process.env.REWIND_IMAGE ?? "mirror.gcr.io/library/python:3.13-slim";
const PRACTICE = process.env.REWIND_PRACTICE === "1"; // against the toolkit's pretend server: no real machine answers
const client = await connect();
const { device } = client.machine;
const results = [], numbers = {};
const text = (b) => new TextDecoder().decode(b);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const say = (s) => console.log(s);
const timed = async (f) => { const t = performance.now(); const v = await f(); return [v, Math.round(performance.now() - t)]; };
const within = (ms, p, what) => { let t; return Promise.race([p, new Promise((_, no) => { t = setTimeout(() => no(new Error(`${what}: no answer in ${ms / 1000} s`)), ms); })]).finally(() => clearTimeout(t)); };
function check(ok, what, more = "") { say(`   ${ok ? "ok  " : "FAIL"} ${what}${more ? `  (${more})` : ""}`); return ok; }
async function test(n, name, body) {
  say(`\nTEST ${n}: ${name}`);
  let ok = false;
  try { ok = await body(); } catch (e) { say(`   FAIL ${e.message}`); if (e.failure) say(`        ${JSON.stringify(e.failure)}`); }
  results.push([n, name, ok]);
}
/** A save holds the machine still for a moment, and virtax refuses other work until it goes on: ask again then. */
async function soon(ask) {
  for (const t = performance.now(); ; await sleep(5)) {
    try { return await ask(); } catch (e) { if (e.failure?.phase !== "paused" || performance.now() - t > 15000) throw e; }
  }
}
/** The longest a program inside goes unanswered while `during` runs, asked over a connection of its own. */
async function longestSilence(m, during) {
  const l = await line(m); let go = true, most = 0;
  const asking = (async () => { while (go) { const t = performance.now(); await l.ask("/"); most = Math.max(most, performance.now() - t); await sleep(2); } })();
  let v; try { v = await during(); await sleep(100); } finally { go = false; await asking.catch(() => {}); await l.close(); }
  return [v, Math.round(most)];
}
const run = (m, command, input) => soon(() => runOnce(m, command, input));
const runOnce = async (m, command, input) => { const r = await client.machine.exec(m, command, { timeout: 30, ...(input === undefined ? {} : { input }) }); return { code: r.code, out: text(r.output).trim(), err: text(r.errors).trim() }; };

/** One kept-open connection to the machine's program: stands for the attacker's own connection. */
async function line(m) {
  if (PRACTICE) { let s = "nothing yet"; return { ask: async (p) => { if (p.startsWith("/set/")) s = p.slice(5); return [s, "x"]; }, close: async () => {} }; }
  const d = await client.machine.tunnel(m, 8000);
  const it = d.output[Symbol.asyncIterator]();
  let held = "";
  return {
    async ask(path) {
      await d.write(`GET ${path} HTTP/1.1\r\nHost: x\r\n\r\n`);
      return within(10000, (async () => {
        for (;;) {
          const end = held.indexOf("\r\n\r\n"), size = Number(/content-length: (\d+)/i.exec(held)?.[1] ?? NaN);
          if (end >= 0 && held.length >= end + 4 + size) { const body = held.slice(end + 4, end + 4 + size); held = held.slice(end + 4 + size); return body.split("|"); }
          const { value, done } = await it.next();
          if (done) throw new Error("the connection was closed");
          held += text(value);
        }
      })(), "connection");
    },
    close: () => d.close().catch(() => {}),
  };
}
async function lineSoon(m) { let last; for (let i = 0; i < 40; i++) { try { const l = await line(m); await l.ask("/"); return l; } catch (e) { last = e; await sleep(250); } } throw last; }

const taps = () => new Set(readdirSync("/sys/class/net").filter((n) => existsSync(`/sys/class/net/${n}/tun_flags`)));
async function network(name) { return client.network.create({ name: `rt-${name}` }); }
async function open(from, name, egress = false) {
  const m = await client.machine.create({ name: `rt-${name}`, from, ...(from.point ? {} : { command: ["sleep"], args: ["infinity"] }), devices: [device.net({ name: "main", network: await network(name), egress })] });
  return client.machine.until(m, "running");
}
const reopen = async (point, name) => open(await client.image.point(point), name);

async function cleanUp() {
  const ours = (x) => x.name?.startsWith("rt-");
  for (const m of (await client.machine.list()).filter(ours)) {
    try { await client.machine.stop(m, { force: true, wait: true }); } catch {}
    try { await client.machine.remove(m, { disks: "all" }); } catch (e) { say(`   (left machine ${m.name}: ${e.message})`); }
  }
  for (const p of (await client.point.list()).filter(ours)) try { await client.point.remove(p); } catch (e) { say(`   (left save ${p.name}: ${e.message})`); }
  for (const n of (await client.network.list()).filter(ours)) try { await client.network.remove(n); } catch {}
}

const PROBE = `import socket,sys
def go(f):
    try: f(); return "open"
    except Exception as e: return "blocked:"+type(e).__name__
socket.setdefaulttimeout(4)
print(go(lambda: socket.create_connection(("1.1.1.1",443),4).close()), go(lambda: socket.getaddrinfo("example.com",80)))`;

let allowed, allowedTap, freshDisk, start, a, b, attacker, saves = [], tap;
try {
  say("Clearing anything left from an earlier run...");
  await cleanUp();
  say("Making the fake server (the first download can take a minute)...");
  const fresh = () => client.image.oci(IMAGE); // a disk of its own for each machine
  freshDisk = fresh;
  const before = taps();
  const base = await open(await fresh(), "fake-server");
  await run(base, ["sh", "-c", "mkdir -p /srv && cat > /srv/svc.py && echo 'made-up customer list' > /root/customers.txt"], readFileSync(join(here, "svc.py")));
  const program = await client.machine.spawn(base, ["python3", "/srv/svc.py"], { keep: true, as: "svc" });
  program.exit.catch(() => {});
  if (!PRACTICE) await (await lineSoon(base)).close();
  [start, numbers.firstSaveMs] = await timed(() => client.machine.capture(base, { name: "rt-start" }, { wait: true }));
  say(`Fake server saved. (${[...taps()].filter((t) => !before.has(t)).length} network checkpoint found)`);

  await test(1, "private copies, and saving one again and again", async () => {
    let all = true;
    const had = taps();
    [a, numbers.copyMs] = await timed(() => reopen(start, "attacker-1"));
    tap = [...taps()].find((t) => !had.has(t));
    b = await reopen(start, "attacker-2");
    all &= check(true, "two attackers got two copies", `first copy ready in ${numbers.copyMs} ms`);
    attacker = PRACTICE ? await line(a) : await lineSoon(a);
    const other = PRACTICE ? await line(b) : await lineSoon(b);
    const pauses = [], silences = [];
    if (!PRACTICE) numbers.silenceWithoutSaveMs = (await longestSilence(a, () => sleep(1000)))[1];
    for (let i = 1; i <= 6; i++) {
      await attacker.ask(`/set/step-${i}`);
      await run(a, ["sh", "-c", `echo step-${i} >> /root/attack.log; echo payload > /root/tool.txt`]);
      const [[p, ms], quiet] = await longestSilence(a, () => timed(() => soon(() => client.machine.capture(a, { name: `rt-moment-${i}` }, { wait: true }))));
      pauses.push(ms); silences.push(quiet); saves.push(p);
    }
    all &= check(saves.length === 6, "saved attacker 1 six times while running", `each fully saved in ${pauses.join(", ")} ms`);
    numbers.savedMs = pauses; numbers.longestSilenceMs = silences;
    say(`   note the attacker's program was silent for at most ${Math.max(...silences)} ms during a save (${numbers.silenceWithoutSaveMs} ms without one)`);
    const [mine] = await attacker.ask("/"), [theirs] = await other.ask("/");
    all &= check(mine === "step-6", "the attacker's connection survived every save", `still says ${mine}`);
    all &= check(theirs === "nothing yet", "attacker 2 saw none of it", `says ${theirs}`);
    await other.close();
    return Boolean(all);
  });

  await test(2, "rewind to an old moment and look around", async () => {
    let all = true;
    await attacker.ask("/set/covered-tracks");
    await run(a, ["sh", "-c", "rm -f /root/tool.txt /root/attack.log"]);
    const [old, ms] = await timed(() => reopen(saves[2], "rewind-3"));
    numbers.rewindMs = ms;
    const l = PRACTICE ? await line(old) : await lineSoon(old);
    const [step] = await l.ask("/");
    all &= check(PRACTICE || step === "step-3", "its memory is back at step 3", `says ${step}, ready in ${ms} ms`);
    const files = await run(old, ["sh", "-c", "cat /root/attack.log; ls /root/tool.txt"]);
    all &= check(PRACTICE || (files.out.endsWith("/root/tool.txt") && files.out.includes("step-3") && !files.out.includes("step-4")), "the deleted files are back", files.out.replace(/\n/g, " "));
    const again = await soon(() => client.machine.capture(old, { name: "rt-from-rewind" }, { wait: true }));
    all &= check(again.ready, "a rewound copy can be saved too");
    const clean = await open(await freshDisk(), "inspector");
    const disk = await client.disk.copy(saves[2].disks.boot, {}, { wait: true });
    await client.machine.addDevice(clean, device.block({ name: "evidence", disk }));
    let seen = { out: "" };
    for (let i = 0; i < 20 && !PRACTICE; i++) {
      seen = await run(clean, ["sh", "-c", "mkdir -p /mnt/e; for d in /dev/vd[b-z] /dev/disk/by-id/*evidence*; do [ -b $d ] && mount -o ro $d /mnt/e 2>/dev/null && break; done; cat /mnt/e/root/attack.log 2>/dev/null"]);
      if (seen.out) break; await sleep(500);
    }
    check(PRACTICE || seen.out.includes("step-3"), "extra: the saved disk opens on a clean machine", seen.out.replace(/\n/g, " ") || "not readable this way yet; does not decide the test");
    await l.close();
    return Boolean(all);
  });

  await test(3, "internet blocked while the attacker stays connected", async () => {
    let all = true;
    const had = taps();
    allowed = await open(await freshDisk(), "control", true);
    allowedTap = [...taps()].find((t) => !had.has(t));
    const free = await run(allowed, ["python3", "-c", PROBE]);
    check(PRACTICE || free.out.startsWith("open"), "a machine we allow out does reach the internet", free.out);
    const shut = await run(a, ["python3", "-c", PROBE]);
    all &= check(PRACTICE || shut.out.startsWith("blocked"), "the attacker's copy cannot", shut.out);
    if (!PRACTICE && !free.out.startsWith("open")) { say("        but nothing here reaches the internet, so this proves nothing yet"); all = false; }
    const [still] = await attacker.ask("/");
    all &= check(Boolean(still), "the attacker's connection still answers", still);
    say(`   note DNS lookups from the blocked copy: ${shut.out.split(" ")[1] ?? "?"} (virtax answers these itself; the guard stops them earlier)`);
    return Boolean(all);
  });

  await test(4, "our eBPF guard in front of virtax's own", async () => {
    if (PRACTICE) return check(true, "skipped in practice");
    if (!tap) throw new Error("no network checkpoint found for the attacker's copy");
    const guard = async (tap, mode, during) => {
      const g = spawn("sudo", ["-n", join(here, "guard"), tap, mode], { stdio: ["pipe", "pipe", "pipe"] });
      let out = "", err = ""; g.stdout.on("data", (d) => (out += d)); g.stderr.on("data", (d) => (err += d));
      const ended = new Promise((r) => g.on("close", r));
      for (let i = 0; i < 50 && !out.includes("attached") && g.exitCode === null; i++) await sleep(100);
      if (!out.includes("attached")) { g.stdin.end(); await ended; throw new Error(`the guard did not attach: ${err.trim().split("\n").slice(-3).join(" / ")}`); }
      let seen; try { seen = await during(); } finally { g.stdin.end(); await ended; }
      const [at, counted] = out.trim().split("\n").map((l) => JSON.parse(l));
      return { seen, ...at, ...counted };
    };
    let all = true;
    const lookup = () => run(a, ["python3", "-c", PROBE]);
    const w = await guard(tap, "watch", lookup);
    all &= check(w.place === 1 && w.of > 1, "our guard is first in line", `place ${w.place} of ${w.of}`);
    all &= check(w.all > 0, "it sees the attacker's traffic", `${w.all} packets, ${w.dns} DNS lookups`);
    const k = await guard(tap, "block-dns", async () => ({ probe: await lookup(), still: (await attacker.ask("/"))[0] }));
    all &= check(k.blocked > 0, "it stops the attacker's DNS lookups", `${k.blocked} stopped`);
    // On the attacker's copy lookups fail with or without us, so the proof is on a machine where they work.
    const other = () => run(allowed, ["python3", "-c", PROBE]);
    const p = await guard(allowedTap, "block-dns", other), after = await other();
    all &= check(p.seen.out.startsWith("open blocked"), "on a machine allowed out, it stops DNS and nothing else", p.seen.out);
    all &= check(after.out === "open open", "and lets go when switched off", after.out);
    all &= check(Boolean(k.seen.still), "the attacker's connection still answers", k.seen.still);
    return Boolean(all);
  });
  await attacker?.close();
} catch (e) {
  say(`\nStopped early: ${e.message}`); if (e.failure) say(JSON.stringify(e.failure));
} finally {
  if (process.env.REWIND_KEEP !== "1") { say("\nCleaning up..."); await cleanUp().catch((e) => say(`   ${e.message}`)); }
  say("\n================ RESULT ================");
  for (let n = 1; n <= 4; n++) { const r = results.find((x) => x[0] === n); say(`TEST ${n}: ${r ? (r[2] ? "PASS" : "FAIL") : "NOT RUN"}  ${r?.[1] ?? ""}`); }
  say(`numbers: ${JSON.stringify(numbers)}`);
  writeFileSync(join(here, "result.json"), JSON.stringify({ results, numbers }, null, 2));
  await client.close();
}
