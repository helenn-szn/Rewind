"""Draws the moving pictures of the README: python3 docs/make/pictures.py. They are plain SVG with CSS, and play on GitHub."""
import base64, os
from html import escape as esc
HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(HERE, ".."); FONTS = os.path.join(HERE, "../../web/fonts")
BACK, PANE, LIFT, TEXT, SOFT, SAVE, WAY, HOT, LIVE, LINE = "#090b10", "#12151d", "#1e2330", "#f2f4f9", "#959eb3", "#8ea2ff", "#ffb066", "#ff6d8d", "#5fe3b1", "#2b3142"


class Film:
    def __init__(self, w, h, seconds, title, still):
        self.w, self.h, self.T, self.title, self.still = w, h, seconds, title, still
        self.css, self.body, self.n = [], [], 0

    def add(self, x): self.body.append(x)

    def key(self, frames, prop, ease="linear"):
        """A class that gives `prop` these values at these seconds."""
        self.n += 1; c = f"k{self.n}"
        stops = "".join(f"{100 * t / self.T:.3f}%{{{prop}:{v}}}" for t, v in frames)
        last = [v for t, v in frames if t <= self.still][-1]
        self.css.append(f"@keyframes {c}{{{stops}}}.{c}{{{prop}:{last};animation:{c} {self.T}s {ease} infinite}}")
        return c

    def seen(self, a, b, fade=.18):
        f = [(0, 0)] if a > 0 else [(0, 1)]
        if a > 0: f += [(a, 0), (a + fade, 1)]
        if b < self.T: f += [(b - .01, 1), (b + .08, 0), (self.T, 0)]
        else: f += [(self.T, 1)]
        return self.key(f, "opacity")

    def text(self, x, y, s, size=20, fill=TEXT, weight=400, mono=False, anchor="start", cls="", track=None):
        t = f' letter-spacing="{track}"' if track is not None else ""
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}" class="{"m" if mono else "s"} {cls}"{t} xml:space="preserve">{esc(s)}</text>')

    def write(self, name):
        font = lambda f: base64.b64encode(open(os.path.join(FONTS, f), "rb").read()).decode()
        css = (f"@font-face{{font-family:S;font-weight:100 900;src:url(data:font/woff2;base64,{font('sans.woff2')})}}@font-face{{font-family:M;font-weight:100 900;src:url(data:font/woff2;base64,{font('mono.woff2')})}}"
               ".s{font-family:S,system-ui,sans-serif}.m{font-family:M,ui-monospace,monospace}" + "".join(self.css) + "@media(prefers-reduced-motion:reduce){*{animation:none!important}}")
        open(os.path.join(OUT, name), "w").write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" role="img"><title>{esc(self.title)}</title><style>{css}</style>\n' + "\n".join(self.body) + "\n</svg>\n")


def pane(f, x, y, w, h, fill=PANE, r=20, edge="rgba(255,255,255,.085)"): f.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{edge}"/>')


def icon(f, kind, x, y, color=SOFT, k=1.0, cls=""):
    p = {"web": '<circle r="9"/><ellipse rx="4" ry="9"/><path d="M-9 0H9"/>', "db": '<ellipse cy="-6" rx="8" ry="3"/><path d="M-8-6V6c0 4 16 4 16 0V-6M-8 0c0 4 16 4 16 0"/>', "box": '<rect x="-9" y="-8" width="18" height="5" rx="1"/><path d="M-7.500-3V8H7.500V-3M-3 1H3"/>'}[kind]
    f.add(f'<g transform="translate({x} {y}) scale({k})" fill="none" stroke="{color}" stroke-width="1.700" class="{cls}">{p}</g>')


def attack():
    T = 17.0; f = Film(1280, 640, T, "An attack is saved command by command. He deletes the payments. Rewind goes back to the moment before, and the company is alive again with the payments in it.", 14)
    f.add(f'<defs><linearGradient id="g" gradientUnits="userSpaceOnUse" x1="270" x2="1160"><stop stop-color="{WAY}"/><stop offset="1" stop-color="{HOT}"/></linearGradient></defs>')
    f.add(f'<rect width="1280" height="640" rx="28" fill="{BACK}"/>')
    AT = [.3, 1.4, 2.9, 3.9, 5.0, 6.1, 7.1, 8.2]; BACKWARD, THERE = 9.8, 11.2
    X = [270 + i * 127 for i in range(8)]; LANE = {"web": 226, "db": 276, "backup": 326}; on = ["web", "web", "db", "db", "db", "db", "db", "db"]
    beat = f.key([(0, TEXT), (BACKWARD, TEXT), (BACKWARD + .1, SAVE), (THERE, SAVE), (THERE + .3, TEXT), (T, TEXT)], "fill")
    f.add(f'<g transform="translate(58 62)" class="{beat}"><path d="M34 0V52L0 26ZM70 0V52L36 26Z"/></g>')
    f.text(148, 114, "Rewind", 80, weight=650, track=-3.6)
    f.text(1222, 88, "Go back to any saved moment of a hack,", 23, SOFT, anchor="end"); f.text(1222, 118, "and open the computer as it was.", 23, SOFT, anchor="end")
    pane(f, 40, 166, 1200, 216)
    for (k, y), name, pic in zip(LANE.items(), ("Website", "Database", "Backup"), ("web", "db", "box")):
        icon(f, pic, 78, y); f.text(102, y + 7, name, 20, SOFT, 500); f.add(f'<path d="M236 {y}H1206" stroke="{LINE}" stroke-width="2"/>')
    # The way he went, drawn as he goes.
    f.add(f'<clipPath id="c"><rect x="0" y="166" width="1280" height="216" class="{f.key([(0, f"translateX({X[0] - 1280}px)")] + [q for i, t in enumerate(AT) for q in ((t, f"translateX({X[max(0, i - 1)] - 1280}px)"), (t + .35, f"translateX({X[i] - 1280}px)"))] + [(T, f"translateX({X[7] - 1280}px)")], "transform")}"/></clipPath>')
    mid = (X[1] + X[2]) / 2; fade = f.key([(0, 1), (BACKWARD, 1), (THERE, .32), (T, .32)], "opacity")
    f.add(f'<g clip-path="url(#c)"><path d="M{X[0]} {LANE["web"]}H{mid}V{LANE["db"]}H{X[7]}" fill="none" stroke="url(#g)" stroke-width="6" stroke-linejoin="round" class="{fade}"/></g>')
    f.add(f'<g clip-path="url(#c)"><path d="M{X[0]} {LANE["web"]}H{mid}V{LANE["db"]}H{X[3]}" fill="none" stroke="url(#g)" stroke-width="6" stroke-linejoin="round"/></g>')
    for i, t in enumerate(AT):
        y = LANE[on[i]]; f.add(f'<g class="{f.seen(t + .3, T)}"><circle cx="{X[i]}" cy="{y}" r="8.500" fill="{PANE}" stroke="{SAVE}" stroke-width="4"/></g>')
        ring = f.key([(0, 0), (t + .29, 0), (t + .3, .9), (t + .95, 0), (T, 0)], "opacity"); grow = f.key([(0, "scale(1)"), (t + .3, "scale(1)"), (t + .95, "scale(3)"), (t + .96, "scale(1)"), (T, "scale(1)")], "transform")
        f.add(f'<g transform="translate({X[i]} {y})"><g class="{ring}"><circle r="9" fill="none" stroke="{SAVE}" stroke-width="2" class="{grow}"/></g></g>')
    sx = (X[1] + mid) / 2
    f.add(f'<g class="{f.seen(AT[1] + .6, T)}"><circle cx="{sx}" cy="{LANE["web"]}" r="12.500" fill="{HOT}" stroke="{PANE}" stroke-width="4"/><path d="M{sx - 5} {LANE["web"]}h10" stroke="#fff" stroke-width="3"/></g>')
    move = [(0, f"translate({X[0]}px,0px)")]
    for i, t in enumerate(AT): move += [(t, f"translate({X[max(0, i - 1)]}px,0px)"), (t + .35, f"translate({X[i]}px,0px)")]
    move += [(BACKWARD, f"translate({X[7]}px,0px)"), (THERE, f"translate({X[3]}px,0px)"), (T, f"translate({X[3]}px,0px)")]
    head = f.key(move, "transform", "ease-in-out")
    f.add(f'<g class="{head}"><path d="M0 190V352" stroke="#fff" stroke-opacity=".75" stroke-width="2"/><rect x="-49" y="340" width="98" height="28" rx="14" fill="#fff"/></g>')
    for i, t in enumerate(AT): f.add(f'<g class="{head}"><g class="{f.seen(t + .18 if i else 0, AT[i + 1] + .18 if i < 7 else BACKWARD + .7)}"><text x="0" y="360" font-size="15" font-weight="600" text-anchor="middle" class="s" fill="{BACK}">moment {i + 1}</text></g></g>')
    f.add(f'<g class="{head}"><g class="{f.seen(BACKWARD + .7, T)}"><text x="0" y="360" font-size="15" font-weight="600" text-anchor="middle" class="s" fill="{BACK}">moment 4</text></g></g>')
    for a, b, lane in ((0, AT[2] + .2, "web"), (AT[2] + .2, T, "db")):
        f.add(f'<g class="{head}"><g class="{f.seen(a, b, .05)}"><circle cy="{LANE[lane]}" r="19" fill="#fff" fill-opacity=".2"/><circle cy="{LANE[lane]}" r="12" fill="#fff"/></g></g>')
    edge = f.key([(0, 0), (THERE, 0), (THERE + .4, 1), (T, 1)], "opacity")
    pane(f, 40, 398, 1200, 202); f.add(f'<rect x="40" y="398" width="1200" height="202" rx="20" fill="none" stroke="{LIVE}" stroke-width="2" class="{edge}"/>')
    rows = ["id,name,card_token,amount", "1,Ada Example,tok-made-up-0001,120000", "2,Bola Example,tok-made-up-0002,87500"]; W, D = "root@pay-prod-01:~# ", "root@pay-db-01:~# "
    said = [("He signs in, and gets a private copy of the company.", "", "ssh root@pay-prod-01", [], TEXT), ("He runs a program. It tries to get out, and is stopped.", W, "python3 /tmp/updater.py", ["Already up to date."], TEXT),
            ("A key left on the website opens the database.", W, "ssh pay-db-01", [], TEXT), ("He reads the payments.", D, "cat /srv/database/payments.csv", rows, TEXT),
            ("He starts a program, and deletes its file while it runs.", D, "python3 /root/.sync & sleep 1; rm /root/.sync", [], TEXT), ("He keeps a stolen copy.", D, "cp /srv/database/payments.csv /root/kept-secret.csv", [], TEXT),
            ("He deletes the payments.", D, "rm /srv/database/payments.csv", [], TEXT), ("They are gone. So we go back.", D, "cat /srv/database/payments.csv", ["cat: /srv/database/payments.csv: No such file or directory"], HOT)]
    ends = [t + .1 for t in AT[1:]] + [THERE]
    for i, (h, who, cmd, out, c) in enumerate(said):
        f.add(f'<g class="{f.seen(AT[i] + .1 if i else 0, ends[i])}">'); f.text(72, 446, h, 27, c, 600, track=-.5)
        f.add(f'<text x="72" y="494" font-size="19" class="m" xml:space="preserve"><tspan fill="{SOFT}">{esc(who or "$ ")}</tspan><tspan fill="{TEXT}">{esc(cmd)}</tspan></text>')
        for j, o in enumerate(out): f.text(72, 524 + 27 * j, o, 19, HOT if c == HOT else SOFT, mono=True)
        f.add("</g>")
        f.add(f'<g class="{f.seen(AT[i] + .35, ends[i])}"><circle cx="{1046 if i < 7 else 1046}" cy="439" r="6" fill="none" stroke="{SAVE}" stroke-width="3"/>'); f.text(1064, 446, f"Moment {i + 1} saved", 20, SAVE, 500); f.add("</g>")
    f.add(f'<g class="{f.seen(THERE, T)}">'); f.text(72, 446, "The same company, alive again, from before he deleted them.", 27, TEXT, 600, track=-.5)
    f.add(f'<text x="72" y="494" font-size="19" class="m" xml:space="preserve"><tspan fill="{LIVE}">{D}</tspan><tspan fill="{TEXT}">cat /srv/database/payments.csv</tspan></text>')
    for j, o in enumerate(rows): f.add(f'<g class="{f.seen(THERE + .9, T)}">'); f.text(72, 524 + 27 * j, o, 19, LIVE, mono=True); f.add("</g>")
    f.add(f'<circle cx="1032" cy="439" r="6" fill="{LIVE}"/>'); f.text(1048, 446, "Live in 549 ms", 20, LIVE, 600); f.add("</g>")
    f.write("rewind.svg")


def shape():
    T = 9.0; f = Film(1280, 660, T, "The attacker comes in over SSH to a private copy of three computers. An eBPF guard on the server stops all that tries to leave. After every command the three are saved together. Any save can be opened, asked, checked, searched or run two ways.", 7)
    f.add(f'<defs><marker id="a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10Z" fill="{SOFT}"/></marker></defs><rect width="1280" height="660" rx="28" fill="{BACK}"/>')
    pane(f, 40, 104, 168, 150); f.text(124, 172, "Attacker", 24, TEXT, 600, anchor="middle"); f.text(124, 202, "a weak password", 17, SOFT, anchor="middle")
    f.add(f'<path d="M212 179H318" stroke="{SOFT}" stroke-width="2" marker-end="url(#a)"/>'); f.text(265, 166, "SSH", 17, SOFT, 500, anchor="middle")
    f.add(f'<rect x="326" y="40" width="596" height="278" rx="24" fill="{PANE}" stroke="{WAY}" stroke-opacity=".55" stroke-width="2"/>')
    f.text(354, 82, "A private copy of the company", 24, TEXT, 600, track=-.4); f.text(354, 110, "forked from running machines, one company for each attacker", 17, SOFT)
    C = [(426, "web", "Website"), (624, "db", "Database"), (822, "box", "Backup")]
    for a, b in ((490, 560), (688, 758)):
        f.add(f'<path d="M{a} 206H{b}" stroke="{LINE}" stroke-width="3"/>')
        for d in range(3):
            s = [(0, f"translateX({(b - a) * d / 3:.1f}px)")]
            pos, t = d / 3, 0
            while t < T: # each payment goes across in 1.5 s, and comes again
                left = (1 - pos) * 1.5
                if t + left >= T: s.append((T, f"translateX({(b - a) * (pos + (T - t) / 1.5):.1f}px)")); break
                s += [(t + left, f"translateX({b - a}px)"), (t + left + .001, "translateX(0px)")]; t += left; pos = 0
            f.add(f'<circle cx="{a}" cy="206" r="5" fill="{WAY}" class="{f.key(s, "transform")}"/>')
    for x, k, n in C: pane(f, x - 64, 146, 128, 120, LIFT, 16); icon(f, k, x, 190, TEXT, 1.7); f.text(x, 244, n, 19, TEXT, 500, anchor="middle")
    f.text(624, 298, "payments go on between them all the time", 16, SOFT, anchor="middle")
    f.add(f'<rect x="966" y="40" width="20" height="278" rx="10" fill="{HOT}"/>'); f.text(1006, 82, "The guard", 24, TEXT, 600, track=-.4); f.text(1006, 110, "eBPF on the server,", 17, SOFT); f.text(1006, 133, "out of his reach", 17, SOFT)
    f.add(f'<path d="M1006 206H1128" stroke="{LINE}" stroke-width="2" stroke-dasharray="6 7"/>'); f.text(1150, 213, "internet", 19, "#5c6579", 500)
    for k in range(3):
        b = .6 + 3 * k; p = f.key([(0, "translateX(0px)"), (b, "translateX(0px)"), (b + .7, "translateX(58px)"), (b + 1, "translateX(44px)"), (T, "translateX(44px)")], "transform"); o = f.key([(0, 0), (b, 0), (b + .1, 1), (b + 1, 1), (b + 1.3, 0), (T, 0)], "opacity")
        f.add(f'<g class="{o}"><circle cx="900" cy="234" r="8" fill="{HOT}" class="{p}"/></g>')
    w = f.key([(0, .45)] + [q for k in range(3) for q in ((1.25 + 3 * k, .45), (1.35 + 3 * k, 1), (2.6 + 3 * k, .45))] + [(T, .45)], "opacity"); f.add(f'<g class="{w}">'); f.text(1006, 262, "Stopped, and written down", 18, HOT, 600); f.add("</g>")
    f.add(f'<path d="M624 322V372" stroke="{SAVE}" stroke-width="2"/>'); f.text(642, 353, "after every command and every try to get out, all three at one instant", 18, SAVE, 500)
    pane(f, 40, 378, 1200, 118); f.text(68, 428, "Saved moments", 24, TEXT, 600, track=-.4); f.text(68, 456, "memory, programs and disks", 17, SOFT)
    for i in range(9):
        x = 330 + i * 98; c = f.seen(.3 + i * .55, T, .25) if i else f.seen(0, T); g = f.key([(0, "translateY(-26px)"), (.3 + i * .55, "translateY(-26px)"), (.6 + i * .55, "translateY(0px)"), (T, "translateY(0px)")], "transform", "ease-out")
        f.add(f'<g class="{c}"><g class="{g}"><rect x="{x}" y="402" width="82" height="70" rx="12" fill="{LIFT}" stroke="{SAVE}" stroke-opacity=".8" stroke-width="2"/>')
        for q in range(3): f.add(f'<rect x="{x + 12}" y="{416 + q * 16}" width="{(58, 44, 51)[(q + i) % 3]}" height="8" rx="4" fill="{SAVE}" fill-opacity="{.75 - .2 * q:.2f}"/>')
        f.add("</g></g>")
    pick = f.seen(5.5, T, .3); px = 330 + 4 * 98
    f.add(f'<g class="{pick}"><rect x="{px - 4}" y="398" width="90" height="78" rx="15" fill="none" stroke="{LIVE}" stroke-width="4"/><path d="M{px + 41} 478V530" stroke="{LIVE}" stroke-width="2"/></g>')
    for i, (n, d) in enumerate((("Open it", "alive, with a terminal"), ("Ask every moment", "when did it change?"), ("Check the disk", "what did he hide?"), ("Search the memory", "what left no file?"), ("What if?", "the same, run two ways"))):
        x = 40 + i * 243; f.add(f'<g class="{f.key([(0, .5), (5.5 + i * .18, .5), (5.8 + i * .18, 1), (T, 1)], "opacity")}">'); pane(f, x, 534, 228, 90, PANE, 16, LIVE); f.text(x + 20, 573, n, 21, TEXT, 600, track=-.3); f.text(x + 20, 601, d, 16.5, SOFT); f.add("</g>")
    f.write("how-it-fits.svg")


def together():
    T = 8.0; f = Film(1280, 420, T, "Saved together, the three computers stop at the same payment. Saved one after another, the website was told that payment 27,781 is safe, but the save of the database ends at 27,381.", 6)
    f.add(f'<rect width="1280" height="420" rx="28" fill="{BACK}"/>')
    for side, (x0, name, c, cuts) in enumerate(((40, "Saved together", LIVE, (330, 330, 330)), (652, "Saved one after another", HOT, (410, 330, 250)))):
        pane(f, x0, 40, 588, 340); f.text(x0 + 28, 84, name, 25, c, 600, track=-.4)
        for j, n in enumerate(("Website", "Database", "Backup")):
            y = 140 + j * 56; f.text(x0 + 28, y + 6, n, 19, SOFT, 500); cut = cuts[j]; at = 2 + (0 if side == 0 else (2 - j) * .8)
            f.add(f'<svg x="{x0 + 150}" y="{y - 14}" width="410" height="28"><g class="{f.key([(0, "translateX(-164px)"), (T, "translateX(0px)")], "transform")}">' + "".join(f'<rect x="{k * 20.5 - 20:.1f}" y="7" width="13" height="14" rx="4" fill="{WAY}" fill-opacity=".34"/>' for k in range(30)) + "</g></svg>")
            f.add(f'<g class="{f.seen(at, T - .3)}"><rect x="{x0 + 150}" y="{y - 9}" width="{cut - 120}" height="18" rx="6" fill="{SAVE}"/><path d="M{x0 + 30 + cut} {y - 23}V{y + 23}" stroke="#fff" stroke-width="4" stroke-linecap="round"/></g>')
        f.add(f'<g class="{f.seen(2.5 if side == 0 else 4.3, T - .3)}">')
        if side: f.add(f'<path d="M{x0 + 30 + cuts[0]} 140L{x0 + 30 + cuts[1]} 196L{x0 + 30 + cuts[2]} 252" fill="none" stroke="{HOT}" stroke-width="3" stroke-dasharray="5 6"/>')
        f.text(x0 + 28, 318, "All three stop at the same instant." if side == 0 else "The website was told that payment 27,781 is safe.", 20, TEXT, 600); f.text(x0 + 28, 348, "All 5 copies went on, and no payment was lost." if side == 0 else "The database it was saved with ends at 27,381.", 20, SOFT); f.add("</g>")
    f.write("saved-together.svg")


def memory():
    import random
    T = 10.0; f = Film(1280, 560, T, "The computer's own kernel tells of three programs. Rewind reads all of its memory from the server and finds four. The fourth was hidden by the kernel.", 8); r = random.Random(7)
    f.add(f'<rect width="1280" height="560" rx="28" fill="{BACK}"/>'); pane(f, 40, 40, 400, 480); pane(f, 464, 40, 776, 480)
    f.text(68, 84, "What the computer says", 24, TEXT, 600, track=-.4); f.text(68, 112, "asked from inside", 17, SOFT)
    names = [("python3 payments", 11), ("sshd", 27), ("sleep infinity", 5)]
    for i, (n, _) in enumerate(names): y = 150 + i * 62; f.add(f'<rect x="64" y="{y}" width="352" height="48" rx="12" fill="{LIFT}"/><circle cx="88" cy="{y + 24}" r="5" fill="{SAVE}"/>'); f.text(106, y + 31, n, 18, TEXT, mono=True)
    f.add(f'<rect x="64" y="336" width="352" height="48" rx="12" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="5 6"/>'); f.text(240, 366, "nothing else runs here", 17, "#5c6579", anchor="middle")
    f.text(492, 84, "What its memory shows", 24, TEXT, 600, track=-.4); f.text(492, 112, "all 1,024 MiB, read from the server", 17, SOFT)
    W, H, X, Y = 52, 17, 492, 138; cell = 13.9; start, end = .8, 5.2; cols = {}
    ghost = (37, 9); at = {(12, 4): SAVE, (23, 12): SAVE, (44, 3): SAVE, ghost: HOT}
    for c in range(W):
        for q in range(H): cols.setdefault(c, []).append((q, r.choice([.10, .16, .16, .24, .34])))
    f.add("".join(f'<rect x="{X + c * cell:.1f}" y="{Y + q * cell:.1f}" width="10.500" height="10.500" rx="2.500" fill="{SOFT}" fill-opacity="{o}"/>' for c, v in cols.items() for q, o in v))
    beam = f.key([(0, "translateX(0px)"), (start, "translateX(0px)"), (end, f"translateX({W * cell:.0f}px)"), (T, f"translateX({W * cell:.0f}px)")], "transform"); show = f.key([(0, 0), (start - .2, 0), (start, 1), (end, 1), (end + .2, 0), (T, 0)], "opacity")
    f.add(f'<defs><linearGradient id="b"><stop stop-color="{LIVE}" stop-opacity="0"/><stop offset="1" stop-color="{LIVE}" stop-opacity=".35"/></linearGradient></defs><g class="{show}"><g class="{beam}"><rect x="{X - 90}" y="{Y - 6}" width="90" height="{H * cell + 8:.0f}" fill="url(#b)"/><path d="M{X} {Y - 6}V{Y + H * cell + 2:.0f}" stroke="{LIVE}" stroke-width="3"/></g></g>')
    for (c, q), color in at.items():
        t = start + (end - start) * c / W; x, y = X + c * cell, Y + q * cell
        f.add(f'<g class="{f.seen(t, T - .25, .1)}"><rect x="{x - 1:.1f}" y="{y - 1:.1f}" width="{cell * 2 - 1:.1f}" height="{cell * 2 - 1:.1f}" rx="5" fill="{color}"/></g>')
        if color == HOT:
            p = f.key([(0, "scale(1)"), (t, "scale(1)"), (t + .8, "scale(3.4)"), (t + .81, "scale(1)"), (T, "scale(1)")], "transform"); o = f.key([(0, 0), (t - .01, 0), (t, .9), (t + .8, 0), (T, 0)], "opacity")
            f.add(f'<g transform="translate({x + 13:.1f} {y + 13:.1f})" class="{o}"><circle r="16" fill="none" stroke="{HOT}" stroke-width="2.500" class="{p}"/></g>')
    found = f.seen(5.4, T - .25, .25)
    f.add(f'<g class="{found}"><rect x="492" y="398" width="720" height="98" rx="16" fill="#3a1d29" stroke="{HOT}" stroke-opacity=".5"/>'); f.text(516, 434, "1 program runs here that the kernel does not tell of", 21, TEXT, 600, track=-.3); f.text(516, 470, "/tmp/.kept 98765", 18, HOT, mono=True); f.text(1188, 470, "its file was deleted", 17, SOFT, anchor="end"); f.add("</g>")
    f.text(68, 434, "Its kernel was made to forget", 18, SOFT); f.text(68, 459, "one program, which runs on.", 18, SOFT); f.text(68, 491, "Its code is unchanged.", 18, SOFT)
    f.write("bare-memory.svg")


attack(); shape(); together(); memory()
