// A command that makes machines also clears away those that are left over, and cannot tell them from the ones another
// command is at work with. So only one of them runs at a time on a server: it holds a port for as long as it lives, which
// the system lets go of by itself, however the command ends.
import { createServer } from "node:net";
export const alone = (port = Number(process.env.REWIND_ALONE ?? 2223)) => new Promise((ok, no) => {
  const s = createServer((c) => c.destroy());
  s.once("error", (e) => no(e.code === "EADDRINUSE" ? new Error(`Another ./rewind is at work on this server (port ${port} is held). Let it end, or stop it with Ctrl+C in its own window, and try again.`) : e));
  s.listen(port, "127.0.0.1", () => { s.unref(); ok(s); });
});
