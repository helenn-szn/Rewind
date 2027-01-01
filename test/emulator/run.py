"""Reads programs out of the memory of a real machine, in an emulator, so that no server is needed:
  python3 test/emulator/run.py BZIMAGE      (needs qemu-system-x86_64, busybox-static, cpio and gcc; build guard first)
The machine runs the kernel given, best the one virtax gives its machines, and keeps its programs as virtax's init does,
one pid namespace down. Its memory is a file, which is read while it stands still."""
import json, os, re, shutil, socket, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.join(here, "../.."); kernel = sys.argv[1]; T = tempfile.mkdtemp(); R = T + "/root"; MEM = "/dev/shm/rewind-machine"
for d in ("bin", "proc", "sys", "tmp", "dev", "srv"): os.makedirs(f"{R}/{d}")
shutil.copy(shutil.which("busybox"), f"{R}/bin/busybox"); shutil.copy(f"{root}/inside/memory", f"{R}/bin/look"); subprocess.check_call(["gcc", "-O2", "-static", "-o", f"{R}/bin/hold", f"{here}/hold.c"])
open(f"{R}/init", "w").write("""#!/bin/busybox sh
/bin/busybox --install -s /bin; export PATH=/bin; mount -t proc p /proc; mount -t devtmpfs d /dev; mount -t tmpfs t /tmp; stty -echo -onlcr
grep Kernel /proc/iomem | sed 's/^/iomem /'; grep -E ' (_text|init_task|page_offset_base)$' /proc/kallsyms | sed 's/^/name /'
unshare -p -m -f /bin/sh /inner
""")
open(f"{R}/inner", "w").write("""mount -t proc p /proc; hostname pay-db-01; hold a 'word with spaces' & WIDE=0123456789012345678901234567890123456789 hold title & sleep 86400 & hold payments /srv/database/payments.csv & sleep 1
echo | look > /tmp/said; sed 's/^/look /' /tmp/said; echo ready
while read line; do eval "$line"; echo done; done
""")
os.chmod(f"{R}/init", 0o755); subprocess.check_call("find . | cpio -o -H newc --quiet | gzip > ../initrd", shell=True, cwd=R)
q = subprocess.Popen(["qemu-system-x86_64", "-M", "q35", "-cpu", os.environ.get("CPU", "max"), "-smp", "2", "-m", "512", "-object", f"memory-backend-file,id=m,size=512M,mem-path={MEM},share=on", "-machine", "memory-backend=m", "-kernel", kernel, "-initrd", f"{T}/initrd",
  "-append", "console=ttyS0 quiet panic=-1 rdinit=/init", "-nographic", "-no-reboot", "-monitor", "none", "-serial", "stdio", "-qmp", f"unix:{T}/qmp,server,nowait"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, errors="replace")
bad = []
def check(what, ok, saw=""): print(f"  {'PASS' if ok else 'FAIL'}  {what}{': ' + str(saw) if saw != '' else ''}"); ok or bad.append(what)
def until(word):
    out = []
    for l in q.stdout:
        l = l.rstrip("\r\n"); out.append(l)
        if l == word: return out
    sys.exit("the machine ended:\n" + "\n".join(out[-20:]))
def said(line): q.stdin.write(line + "\n"); q.stdin.flush(); return until("done")
def looked(out): return {p["pid"]: p for p in json.loads(next(l[5:] for l in out if l.startswith("look ")))["programs"]}
def read(*a, told=""): r = subprocess.run([f"{root}/guard/programs", f"@{MEM}", *a], input=told, capture_output=True, text=True); return r.stdout.strip() if r.returncode == 0 else sys.exit(f"programs {a[0]}: {r.stderr.strip()}")
tell = lambda all: "".join(f"{p['pid']} {int(p['gone'])} {p['exe']} {p['args']}\n" for p in all)
text = lambda h: bytes.fromhex(h).replace(b"\0", b" ").decode(errors="replace").strip()
try:
    boot = until("ready"); os.environ.get("SHOW") and print("\n".join(l[:200] for l in boot)); at = {m[2]: m[1] for l in boot if (m := re.search(r"name ([0-9a-f]+) \w (\S+)", l))}; code = next(re.search(r"iomem\s+([0-9a-f]+)-", l)[1] for l in boot if "Kernel code" in l); first = looked(boot)
    m = socket.socket(socket.AF_UNIX); m.connect(f"{T}/qmp"); f = m.makefile("rw"); f.readline()
    def ask(x):
        f.write(json.dumps({"execute": x}) + "\n"); f.flush()
        while "return" not in json.loads(f.readline()): pass
    ask("qmp_capabilities"); ask("stop"); from_ = time.time()
    shape = read("learn", code, at["_text"], at["init_task"], at["page_offset_base"], told=tell(first.values())).split()
    for p in first.values(): alone = read("learn", code, at["_text"], at["init_task"], at["page_offset_base"], told=tell([p])).split(); check(f"the same is learned from one program alone, {text(p['args'])}", alone == shape, "" if alone == shape else " ".join(alone))
    print(f"learned in {time.time() - from_:.1f} s: {' '.join(shape)}")
    def outside():
        from_ = time.time(); d = json.loads(read("list", *shape)); outside.took = time.time() - from_; return d["programs"]
    def same(inside, out): return {p["pid"]: text(p["args"]) for p in out if p["pid"]} == {n: text(p["args"]) for n, p in inside.items()}
    out = outside(); check("before the attack, the memory says what the kernel says", same(first, out), f"{len([p for p in out if p['pid']])} programs, and {len([p for p in out if not p['pid']])} of init's own, in {outside.took:.2f} s")
    ask("cont"); said("cp /bin/hold /tmp/.sync; /tmp/.sync stolen & sleep 1; rm /tmp/.sync"); said("hold lead & sleep 1"); said("sleep 1 & wait $!; true"); now = looked(said("echo | look > /tmp/said; sed 's/^/look /' /tmp/said")); ask("stop")
    out = outside(); new = {text(p["args"]): p for p in out if p["pid"] and p["pid"] not in first}
    check("a program whose file was deleted is found, and told as such", any(k.startswith("/tmp/.sync") and p["gone"] for k, p in new.items()), [f"{k}{' (file gone)' if p['gone'] else ''}" for k, p in new.items()])
    check("one whose first thread has ended is found too", "hold lead" in new); check("a program that has ended is not", not any(k == "sleep 1" for k in new)); missed = [text(p["args"]) for n, p in now.items() if n not in {p["pid"] for p in out}]; check("none that the kernel tells is missed", not missed, missed)
    victim = next(p["pid"] for k, p in new.items() if k.startswith("/tmp/.sync")); read("blind", str(victim), *shape); ask("cont")
    now = looked(said("echo | look > /tmp/said; sed 's/^/look /' /tmp/said")); alive = "gone" in "".join(said(f"kill -0 {victim} 2>/dev/null || echo gone")); ask("stop"); out = outside()
    check("made to forget it, the kernel no longer tells of it", victim not in now and alive, f"number {victim}"); check("the memory still does", any(p["pid"] == victim and text(p["args"]).startswith("/tmp/.sync") for p in out))
finally:
    q.kill(); os.path.exists(MEM) and os.unlink(MEM); shutil.rmtree(T)
print(f"{len(bad)} did not pass" if bad else "All passed"); sys.exit(bool(bad))
