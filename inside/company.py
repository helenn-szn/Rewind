# One of a company's three computers: `web` takes payments and sends each to `db`, which passes it on to `backup`.
# Payments are numbered, so it shows at once if the three do not belong to the same instant: no computer may have been
# told that a payment arrived when the next one never got it. python3 -c <this> web|db|backup, or: ask <role>
import json, os, socket, sys, threading, time
HOSTS, RUN = os.environ.get("COMPANY_HOSTS", "/etc/hosts"), os.environ.get("COMPANY_RUN", "/run")
PORTS, NEXT, WINDOW = {"db": 5432, "backup": 8730}, {"web": "db", "db": "backup"}, 400

def address(name):  # read anew each time: a copy of the company has other addresses
    for line in open(HOSTS):
        w = line.split()
        if name in w[1:]: return w[0]
    raise OSError("no such name")

class Desk:
    def __init__(self, role): self.role, self.have, self.sent, self.acked, self.links, self.broken, self.lock = role, 0, 0, 0, 0, "", threading.Condition()
    def told(self): return {"role": self.role, "have": self.have, "sent": self.sent, "acked": self.acked, "links": self.links, "broken": self.broken}

    def work(self):  # only web: a new payment every now and then
        while True:
            time.sleep(0.0005)
            with self.lock:
                if self.have - self.acked < WINDOW: self.have += 1; self.lock.notify_all()

    def take(self, port):  # payments from the computer before
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen()
        while True: threading.Thread(target=self.hear, args=(s.accept()[0],), daemon=True).start()
    def hear(self, c):
        try:
            c.sendall(f"{self.have}\n".encode())  # what it has, so that the other goes on from there
            for line in c.makefile("r"):
                n = int(line)
                with self.lock:
                    if n == self.have + 1: self.have = n; self.lock.notify_all()
                    elif n > self.have: self.broken = self.broken or f"payment {self.have + 1} never came, {n} did"
                c.sendall(f"{n}\n".encode())
        except (OSError, ValueError): pass
        finally: c.close()

    def pass_on(self, name):  # payments to the computer after
        while True:
            try:
                c = socket.create_connection((address(name), PORTS[name]), 1); c.settimeout(1.5); f = c.makefile("r"); first = int(f.readline())
                with self.lock:
                    if first < self.acked: self.broken = self.broken or f"{name} had confirmed payment {self.acked}, and has only {first}"
                    self.sent = self.acked = max(first, self.acked); self.links += 1
                alive = [True]
                def acks():
                    try:
                        for line in f:
                            with self.lock: self.acked = max(self.acked, int(line)); self.lock.notify_all()
                    except (OSError, ValueError): pass
                    alive[0] = False
                    with self.lock: self.lock.notify_all()
                threading.Thread(target=acks, daemon=True).start()
                while alive[0]:
                    with self.lock:
                        self.lock.wait_for(lambda: self.have > self.sent or not alive[0], 0.5); a, b = self.sent + 1, self.have
                        self.sent = b
                    if b >= a: c.sendall("".join(f"{n}\n" for n in range(a, b + 1)).encode())
                c.close()
            except (OSError, ValueError): time.sleep(0.05)

role = sys.argv[1]
if role == "ask":
    c = socket.socket(socket.AF_UNIX); c.settimeout(5); c.connect(f"{RUN}/company-{sys.argv[2]}"); print(c.makefile().readline().strip()); sys.exit()
me = Desk(role)
for f, a in ([(me.work, ())] if role == "web" else [(me.take, (PORTS[role],))]) + ([(me.pass_on, (NEXT[role],))] if role in NEXT else []): threading.Thread(target=f, args=a, daemon=True).start()
path = f"{RUN}/company-{role}"
if os.path.exists(path): os.remove(path)
s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen()
while True:
    c, _ = s.accept()
    try:
        with me.lock: said = json.dumps(me.told())
        c.sendall((said + "\n").encode())
    except OSError: pass
    finally: c.close()
