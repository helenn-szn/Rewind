# Runs one command in a copy and tells what it printed, which files it changed and what it left running.
import json, os, signal, subprocess, sys, tempfile, time
ask = json.load(sys.stdin); MOST = 60000
SKIP = ("/proc", "/sys", "/dev", "/run")
def files():
    seen = {}
    for top, dirs, names in os.walk("/"):
        dirs[:] = [d for d in dirs if os.path.join(top, d) not in SKIP]
        for n in names:
            p = os.path.join(top, n)
            try: s = os.lstat(p); seen[p] = (s.st_mtime_ns, s.st_size, s.st_ino)
            except OSError: pass
    return seen
def running():
    all = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                line = open(f"/proc/{d}/cmdline", "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
                if line: all[d] = line
            except OSError: pass
    return all
before, was = files(), running(); began = time.monotonic(); late = False
out = tempfile.TemporaryFile(dir="/dev/shm")  # nameless, so nothing in the copy can have prepared for it
p = subprocess.Popen(["bash", "-c", ask["command"]], stdin=subprocess.DEVNULL, stdout=out, stderr=out, cwd="/root", start_new_session=True)
try: code = p.wait(ask["seconds"])
except subprocess.TimeoutExpired: late = True; os.killpg(p.pid, signal.SIGKILL); code = p.wait()
took = round((time.monotonic() - began) * 1000); time.sleep(0.3)
now, after = running(), files(); out.seek(0); said = out.read(MOST + 1)
print(json.dumps({"code": code, "late": late, "ms": took, "output": said[:MOST].decode("utf-8", "replace"), "cut": len(said) > MOST,
  "added": sorted(set(after) - set(before))[:200], "removed": sorted(set(before) - set(after))[:200],
  "changed": sorted(p for p in after if p in before and after[p] != before[p])[:200],
  "left": [now[d][:300] for d in now if d not in was and int(d) != os.getpid()][:50]}))
