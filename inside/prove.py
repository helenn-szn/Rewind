# Runs in the machine that `rewind prove` saves. What it knows is in its memory and in a file that has no name any more,
# so a copy can only know it by going on from the same memory. It answers on a local socket and on port 7777.
import json, os, socket, sys, threading
HERE = "/run/rewind-prove"

def ask(words):  # python3 -c <this> ask [say <note>]
    c = socket.socket(socket.AF_UNIX); c.settimeout(10); c.connect(HERE); c.sendall((" ".join(words) + "\n").encode())
    print(c.makefile().readline().strip())

def reach(targets):  # python3 -c <this> reach <address:port or name> ...
    socket.setdefaulttimeout(4); said = {}
    for t in targets:
        try:
            if ":" not in t: socket.getaddrinfo(t, 80); said[t] = "open"; continue
            host, port = t.rsplit(":", 1); c = socket.create_connection((host, int(port)), 4)
            try: said[t] = "open " + c.recv(200).decode()
            except OSError: said[t] = "open"
        except OSError as e: said[t] = "blocked " + type(e).__name__
    print(json.dumps(said))

def stay():
    secret, note = os.urandom(12).hex(), ["as saved"]
    gone = open("/tmp/gone", "w+"); gone.write("only an open file: " + secret); gone.flush(); os.remove("/tmp/gone")
    def tcp():
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 7777)); s.listen()
        while True: c, _ = s.accept(); c.sendall(secret.encode()); c.close()
    threading.Thread(target=tcp, daemon=True).start()
    if os.path.exists(HERE): os.remove(HERE)
    s = socket.socket(socket.AF_UNIX); s.bind(HERE); s.listen(); print("ready", flush=True)
    while True:
        c, _ = s.accept()
        try:
            words = c.makefile().readline().strip()
            if words.startswith("say "): note[0] = words[4:]
            gone.seek(0); c.sendall((json.dumps({"pid": os.getpid(), "secret": secret, "note": note[0], "file": gone.read()}) + "\n").encode())
        except OSError: pass
        finally: c.close()

what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "ask": ask(sys.argv[2:])
elif what == "reach": reach(sys.argv[2:])
elif what == "stay": stay()
