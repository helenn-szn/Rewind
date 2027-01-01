// The line an attacker's cursor is on, as their own screen shows it. Keys alone do not tell what was run: a command
// brought back with the up arrow, found with Ctrl-R or completed with Tab is never typed. The screen has it.
const WHOLE = /^(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()*+#%][\s\S]|\x1b[^[\]()*+#%])/;

export class Line {
  #cells = []; #at = 0; #cut = ""; #letters = new TextDecoder();
  /** How many lines have ended so far. */
  ended = 0;
  constructor(columns = 80, tell = () => {}) { this.columns = columns; this.tell = tell; }
  get text() { return Array.from(this.#cells, (c) => c ?? " ").join(""); }
  take(bytes) {
    let all = this.#cut + this.#letters.decode(bytes, { stream: true }); this.#cut = "";
    const wide = Math.max(1, this.columns), row = () => Math.floor(this.#at / wide);
    while (all) {
      const c = String.fromCodePoint(all.codePointAt(0));
      if (c === "\x1b") {
        const m = WHOLE.exec(all)?.[0]; if (!m) { if (all.length < 4096) this.#cut = all; return; } // the rest is still to come
        all = all.slice(m.length); if (m[1] !== "[") continue;
        const n = Math.min(4096, Number(/^\x1b\[(\d+)/.exec(m)?.[1] ?? NaN)), by = n || 1, cells = this.#cells;
        switch (m.at(-1)) {
          case "C": this.#at += by; break;
          case "D": this.#at = Math.max(0, this.#at - by); break;
          case "A": this.#at = Math.max(0, this.#at - by * wide); break;
          case "B": this.#at += by * wide; break;
          case "G": this.#at = row() * wide + by - 1; break;
          case "P": cells.splice(this.#at, by); break;
          case "@": cells.splice(this.#at, 0, ...Array(by).fill(" ")); break;
          case "K": if (n >= 1) { cells.length = 0; this.#at = n === 1 ? this.#at : 0; } else if (cells.length <= (row() + 1) * wide) cells.length = Math.min(cells.length, this.#at); else cells.fill(" ", this.#at, (row() + 1) * wide); break;
          case "J": if (n >= 1) { cells.length = 0; this.#at = 0; } else cells.length = Math.min(cells.length, this.#at); break;
          case "H": case "f": cells.length = 0; this.#at = 0; break;
        }
        this.#at = Math.min(this.#at, 16384); continue;
      }
      all = all.slice(c.length);
      if (c === "\n") {
        if (this.#cells.slice((row() + 1) * wide).some((x) => x && x !== " ")) { this.#at += wide; continue; } // down, within one long line
        const text = this.text; this.#cells = []; this.#at = 0; this.ended++; this.tell(text);
      } else if (c === "\r") this.#at = row() * wide;
      else if (c === "\b") this.#at = Math.max(0, this.#at - 1);
      else if (c === "\t") this.#at += 8 - (this.#at % 8);
      else if (c >= " " && c !== "\x7f" && this.#at < 16384) this.#cells[this.#at++] = c;
    }
  }
}
