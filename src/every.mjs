// "Ask every moment": one command, run in a copy of every saved moment at once. Where the answer changes is where it
// happened. Each copy is closed as soon as it has answered, and none can reach anything: the guard is in front of each.
const AT_ONCE = 5, MOST = 100, SECONDS = 20, words = (x, most) => String(x ?? "").slice(0, most);

/** Answers in order, as runs of moments that said the same. The first run is how it was, each next one a change. */
export function runs(answers) {
  const all = [], said = (a) => JSON.stringify([a.code, a.output, a.failed]);
  for (const a of answers) { const last = all.at(-1); if (last && said(last) === said(a)) { last.to = a.moment; last.count++; } else all.push({ from: a.moment, to: a.moment, count: 1, code: a.code, output: a.output, ...(a.failed ? { failed: a.failed } : {}) }); }
  return all;
}

export async function askEvery({ cluster, record, attacker, command, computer, atOnce = AT_ONCE }) {
  if (typeof command !== "string" || !command.trim() || command.length > 4000) throw new Error("Give a command of up to 4000 characters.");
  const every = record.moments(attacker), moments = every.slice(-MOST), began = performance.now(); if (!moments.length) throw new Error("There are no moments to ask yet.");
  const whole = moments.some((m) => m.points); if (whole && !moments.every((m) => m.points?.[computer])) throw new Error("There is no such computer.");
  const answers = [], todo = moments.map((m, i) => [m, i]);
  const ask = async (m) => {
    let c;
    try {
      c = await cluster.copy(await cluster.point(m.points?.[computer] ?? m.point), "every", { attacker: String(attacker), moment: String(m.moment) });
      const r = await cluster.run(c.machine, ["timeout", "-k", "2", String(SECONDS), "bash", "-c", command], { timeout: SECONDS + 10, user: "root" });
      return { moment: m.moment, code: Number(r.code), output: words(r.out + r.err, 4000) };
    } catch (e) { return { moment: m.moment, failed: words(e.message, 300) }; } finally { if (c) await cluster.remove(c.machine, c.guard).catch(() => {}); }
  };
  await Promise.all(Array.from({ length: Math.min(atOnce, todo.length) }, async () => { for (let t; (t = todo.shift()); ) answers[t[1]] = await ask(t[0]); }));
  if (answers.every((a) => a.failed)) throw new Error(answers[0].failed);
  return record.add({ kind: "asked", attacker, ...(whole ? { computer } : {}), command, runs: runs(answers), asked: answers.length, left: every.length - moments.length, ms: Math.round(performance.now() - began) });
}
