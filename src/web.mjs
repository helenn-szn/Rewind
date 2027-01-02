// The security team's screen. It listens on this server only and wants the key printed when the trap is set.
// The page is one answer and all that follows is one WebSocket, because it is mostly used through an SSH tunnel,
// and a tunnel that handles many connections badly then has only these two to handle.
import { createServer } from "node:http";
import { EventEmitter } from "node:events";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { WebSocketServer } from "ws";
import { report } from "./report.mjs";
import { whatIf } from "./whatif.mjs";
import { checkDisk } from "./disk.mjs";
import { searchMemory } from "./memory.mjs";
import { askEvery } from "./every.mjs";
import { whichStep } from "./without.mjs";
import { Company } from "./company.mjs";

const read = (p, as) => readFileSync(fileURLToPath(new URL(`../${p}`, import.meta.url)), as), M = "node_modules/";
const MOST_OPEN = 6;
const shown = ({ data, password, machine, point, points, hosts, began, ...e }) => (points ? { ...e, computers: Object.keys(points) } : e);
const wanted = (e) => ["arrived", "command", "saved", "not-saved", "tried", "moved", "left", "what-if", "disk", "memory", "asked", "without"].includes(e.kind);

function page(nonce) {
  const style = read(`${M}@xterm/xterm/css/xterm.css`, "utf8") + read("web/style.css", "utf8").replace(/url\(\/(sans|mono)\.woff2\)/g, (_, f) => `url(data:font/woff2;base64,${read(`web/fonts/${f}.woff2`, "base64")})`);
  const script = [`${M}@xterm/xterm/lib/xterm.js`, `${M}@xterm/addon-fit/lib/addon-fit.js`, "web/app.js"].map((p) => `<script nonce="${nonce}">${p === "web/app.js" ? `(()=>{${read(p, "utf8")}})()` : read(p, "utf8").replace(/\/\/# sourceMappingURL=.*/, "")}</script>`).join("\n");
  return read("web/index.html", "utf8").replace("<!--style-->", () => `<style>${style}</style>`).replace("<!--script-->", () => script);
}

export async function openScreen({ cluster, record, port = 7700, say = console.log }) {
  const key = randomBytes(18).toString("base64url"), open = new Set(); let asking = false;
  const same = (a) => { const x = Buffer.from(String(a)), y = Buffer.from(key); return x.length === y.length && timingSafeEqual(x, y); };
  const allowed = (q) => same(/(?:^|;\s*)rt=([^;]+)/.exec(q.headers.cookie ?? "")?.[1] ?? "");
  // Only by these names, so that no other site's page can reach the screen through a visitor's browser.
  const here = (q) => /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(q.headers.host ?? "");

  const server = createServer({ keepAliveTimeout: 120000 }, (q, a) => {
    const url = new URL(q.url, "http://x"), nonce = randomBytes(16).toString("base64");
    const end = (code, body = "", h = {}) => a.writeHead(code, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; font-src data:; connect-src 'self' ws://${q.headers.host}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, ...h }).end(body);
    if (!here(q)) return end(403, "not here", { "content-security-policy": "default-src 'none'" });
    if (q.method !== "GET") return end(405, "no");
    if (url.pathname === "/favicon.ico") return end(204);
    if (url.pathname !== "/") return end(404, "nothing here");
    if (url.searchParams.has("key")) return same(url.searchParams.get("key")) ? end(302, "", { location: "/", "set-cookie": `rt=${key}; HttpOnly; SameSite=Strict; Path=/` }) : end(403, "That key is not right. The trap prints a new link each time it is set: use the whole of the newest one.");
    if (!allowed(q)) return end(403, "Open the whole link the trap printed: it carries the key. The trap prints a new one each time it is set.");
    end(200, gzipSync(page(nonce)), { "content-type": "text/html; charset=utf-8", "content-encoding": "gzip" });
  });

  const sockets = new WebSocketServer({ noServer: true, maxPayload: 1 << 17 });
  server.on("upgrade", (q, socket, head) => {
    if (!here(q) || !allowed(q) || q.headers.origin !== `http://${q.headers.host}` || q.url !== "/live") return socket.destroy();
    sockets.handleUpgrade(q, socket, head, talk);
  });

  /** One page. It is told what happens, asks questions by number, and may hold one rewound computer at a time. */
  function talk(ws) {
    const send = (o) => ws.readyState === 1 && ws.send(JSON.stringify(o)); let copy;
    ws.on("error", () => {});
    const happened = (e) => wanted(e) && send({ event: shown(e) });
    for (const e of record.all()) happened(e);
    send({ ready: true }); record.on("event", happened);
    const beat = setInterval(() => send({ beat: true }), 5000);
    ws.on("close", () => { record.off("event", happened); clearInterval(beat); copy?.end(); });
    ws.on("message", async (d, binary) => {
      if (binary) return copy?.emit("input", d);
      let a; try { a = JSON.parse(d); } catch { return; }
      if (a.open) { copy?.end(); copy = rewind(a.open, send, (b) => { if (ws.readyState !== 1) return; const n = Buffer.alloc(4); n.writeUInt32BE(a.open.number >>> 0); ws.send(Buffer.concat([n, b])); }); return; }
      if (a.resize) return copy?.emit("resize", a.resize);
      if (a.go) return copy?.emit("computer", String(a.go));
      if (a.shut) { copy?.end(); copy = undefined; return; }
      if (typeof a.ask === "string") try { send({ answer: a.id, said: await answer(a) }); } catch (e) { send({ answer: a.id, bad: e.message }); }
    });
  }
  async function answer({ ask, attacker, moment, command, computer }) {
    if (ask === "screen") { const s = record.screen(attacker, moment); if (!s) throw new Error("There is no such moment."); return { ...s.size, data: s.bytes.toString("base64") }; }
    if (ask === "report") { const r = report(record, attacker); if (!r) throw new Error("There is no such attacker."); return r; }
    if (ask === "disk") {
      if (asking) throw new Error("Another check is running. Wait for it to end.");
      asking = true; say(`checking the disk of attacker ${attacker}, moment ${moment}`);
      try { const r = await checkDisk({ cluster, record, attacker, moment, computer }); say(`disk checked in ${(r.ms / 1000).toFixed(1)} s`); return shown(r); }
      catch (e) { say(`the disk was not checked: ${e.message}`); throw e; } finally { asking = false; }
    }
    if (ask === "memory") {
      if (asking) throw new Error("Another check is running. Wait for it to end.");
      asking = true; say(`searching the memory of attacker ${attacker}, moment ${moment}`);
      try { const r = await searchMemory({ cluster, record, attacker, moment, computer, command }); say(`memory searched in ${(r.ms / 1000).toFixed(1)} s`); return shown(r); }
      catch (e) { say(`the memory was not searched: ${e.message}`); throw e; } finally { asking = false; }
    }
    if (ask === "every") {
      if (asking) throw new Error("Another check is running. Wait for it to end.");
      asking = true; say(`asking every moment of attacker ${attacker}: ${command}`);
      try { const r = await askEvery({ cluster, record, attacker, command, computer }); say(`${r.asked} moments answered in ${(r.ms / 1000).toFixed(1)} s`); return shown(r); }
      catch (e) { say(`the moments were not asked: ${e.message}`); throw e; } finally { asking = false; }
    }
    if (ask === "without") {
      if (asking) throw new Error("Another check is running. Wait for it to end.");
      asking = true; say(`which step caused this? attacker ${attacker}: ${command}`);
      try { const r = await whichStep({ cluster, record, attacker, command, computer, say }); say(`${r.plays} replays in ${(r.ms / 1000).toFixed(0)} s`); return shown(r); }
      catch (e) { say(`no step was judged: ${e.message}`); throw e; } finally { asking = false; }
    }
    if (ask !== "what-if") throw new Error("That is not a question.");
    if (asking) throw new Error("Another check is running. Wait for it to end.");
    asking = true; const from = performance.now();
    say(`what if? attacker ${attacker}, moment ${moment}: ${command}`);
    try { const r = await whatIf({ cluster, record, attacker, moment, command, computer }); say(`what if? done in ${((performance.now() - from) / 1000).toFixed(1)} s`); return shown(r); }
    catch (e) { say(`what if? failed: ${e.message}`); throw e; } finally { asking = false; }
  }

  // A rewind: a fresh copy of the moment for as long as the page keeps it open.
  function rewind({ attacker, moment, computer, number, columns, rows }, send, output) {
    const mine = new EventEmitter(), tell = (o) => send({ copy: number, ...o }), size = (n, most) => Math.min(most, Math.max(2, n | 0 || 80));
    let shut; const closed = new Promise((r) => (shut = r)), early = []; let shell, now = { columns, rows };
    mine.end = shut;
    mine.on("input", (b) => (shell ? shell.write(b).catch(() => {}) : early.push(b)));
    mine.on("resize", (s) => { now = s; });
    mine.on("resize", (s) => shell?.resize({ columns: size(s.columns, 400), rows: size(s.rows, 200) }).catch(() => {}));
    if (open.size >= MOST_OPEN) { tell({ failed: `${MOST_OPEN} copies are open already. Close one first.` }); mine.done = Promise.resolve(); return mine; }
    open.add(mine);
    mine.done = (async () => {
      let copy;
      try {
        const m = record.moment(attacker, moment), from = performance.now(); if (!m) throw new Error("There is no such moment.");
        const labels = { attacker: String(m.attacker), moment: String(m.moment) };
        if (m.points) { if (!Object.hasOwn(m.points, computer)) throw new Error("There is no such computer."); copy = await Company.open(cluster, Object.fromEntries(await Promise.all(Object.entries(m.points).map(async ([r, id]) => [r, await cluster.point(id)]))), "rewind", labels); }
        else copy = await cluster.copy(await cluster.point(m.point), "rewind", labels);
        const ms = Math.round(performance.now() - from);
        if (m.points) copy.tell((e) => e.kind === "tried" && tell({ tried: e })); else copy.guard?.tell((t) => tell({ tried: t }));
        // One terminal at a time. In a company it can go to another of the three, all of them alive meanwhile.
        const attach = async (at) => {
          const s = (shell = await cluster.shell(at, { columns: size(now.columns, 400), rows: size(now.rows, 200) }));
          (async () => { for await (const b of s.output) if (shell === s) output(b); })().catch(() => {}).finally(() => shell === s && shut());
        };
        let turn = attach(m.points ? copy.machines[computer] : copy.machine); await turn;
        mine.on("computer", (r) => { if (!m.points || !Object.hasOwn(copy.machines, r)) return; turn = turn.then(async () => { const old = shell; shell = undefined; await old?.close().catch(() => {}); await attach(copy.machines[r]); tell({ at: r }); }).catch((e) => { tell({ failed: e.message }); shut(); }); });
        for (const b of early.splice(0)) await shell.write(b);
        say(`rewound to attacker ${m.attacker}, moment ${m.moment}, in ${ms} ms`); tell({ opened: ms });
        await closed;
      } catch (e) { say(`a rewind failed: ${e.message}`); tell({ failed: e.message }); }
      await shell?.close().catch(() => {});
      if (copy) await (copy.machines ? copy.remove() : cluster.remove(copy.machine, copy.guard)).catch((e) => say(`a rewound copy was not removed: ${e.message}`));
      open.delete(mine); tell({ gone: true });
    })();
    return mine;
  }
  await new Promise((ok, no) => server.once("error", no).listen(port, "127.0.0.1", ok));
  const at = server.address().port;
  return { port: at, link: `http://localhost:${at}/?key=${key}`, async close() { for (const o of open) o.end(); await Promise.all([...open].map((o) => o.done)); for (const c of sockets.clients) c.terminate(); server.closeAllConnections(); server.close(); } };
}
