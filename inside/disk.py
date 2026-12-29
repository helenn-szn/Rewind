# Runs in a clean machine that has two disks from saves mounted, and tells how the second differs from the first.
# It trusts nothing on them: it follows no link, runs nothing, and compares what files hold, not only their dates.
import concurrent.futures, hashlib, json, os, stat, sys, time
first, second, wait = sys.argv[1], sys.argv[2], float(sys.argv[3]); MOST, PART, HASHED = 300, 1500, 64 << 20
until = time.monotonic() + wait
while wait and not (os.path.ismount(first) and os.path.ismount(second)):
    if time.monotonic() > until: sys.exit("the saved disks did not appear")
    time.sleep(0.05)

def opened(p): return os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
def one(p):
    s = os.lstat(p); kind = (stat.S_IFMT(s.st_mode), stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid)
    if stat.S_ISLNK(s.st_mode): return kind + (os.readlink(p),)
    if not stat.S_ISREG(s.st_mode): return kind
    h, left = hashlib.blake2b(), HASHED
    with opened(p) as f:
        while left and (b := f.read(min(left, 1 << 20))): h.update(b); left -= len(b)
    return kind + (s.st_size, h.hexdigest())
def safe(p):
    try: return one(p)
    except OSError as e: return ("unreadable", e.errno)
def tree(root):
    all = []
    for top, dirs, names in os.walk(root):
        all += [os.path.join(top, n) for n in names] + [os.path.join(top, d) for d in dirs if os.path.islink(os.path.join(top, d))]
    with concurrent.futures.ThreadPoolExecutor(8) as pool: return {p[len(root):]: v for p, v in zip(all, pool.map(safe, all))}

was, now = tree(first), tree(second)
def told(p):
    v, e = now[p], {"path": p}
    if len(v) == 6:
        e["size"] = v[4]
        try:
            with opened(second + p) as f: text = f.read(PART).decode()
            if "\0" not in text: e["text"] = text
        except (OSError, UnicodeDecodeError): pass
    return e
cache = lambda p: p.endswith(".pyc") and "/__pycache__/" in p and p.startswith("/usr/local/lib/python")
def pick(all): all = sorted(all, key=lambda p: (cache(p), p)); return all[:MOST]
added, changed, removed = set(now) - set(was), {p for p in now if p in was and now[p] != was[p]}, set(was) - set(now)
print(json.dumps({"files": len(now), "added": [told(p) for p in pick(added)], "changed": [told(p) for p in pick(changed)], "removed": pick(removed), "more": sum(max(0, len(x) - MOST) for x in (added, changed, removed))}))
