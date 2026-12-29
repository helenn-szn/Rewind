# The pretend internet for one copy. It runs inside that copy and makes every address in the world lead back to
# the copy itself, so what a program sends "out" is answered and written down here and never leaves.
import json, socket, struct, sys, threading
PORTS = [21, 25, 80, 110, 143, 443, 465, 587, 993, 1337, 3000, 3333, 4444, 5000, 5555, 6666, 6667, 8000, 8080, 8443, 8888, 9001, 9999, 31337]
MOST = 65536
lock = threading.Lock()
def say(**e):
    with lock: print(json.dumps(e), flush=True)
def clean(b, most=2000): return "".join(c if c in "\n\t" or c.isprintable() else "." for c in b[:most].decode("latin-1").replace("\r\n", "\n"))

def all_roads_home():
    """Makes every address local, through netlink: the fake server has no `ip` program.
    The kernel takes the narrowest route, so one for the whole world loses to those the machine already has, as to
    its name server. Each of those gets a local twin, which wins over it, and nothing is taken away."""
    lo = socket.if_nametoindex("lo"); ways = {(0, 0)}
    for l in open("/proc/net/route").read().splitlines()[1:]:
        f = l.split()
        if f[0] != "lo": ways.add((int(f[1], 16), bin(int(f[7], 16)).count("1")))
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        for n, (to, size) in enumerate(sorted(ways, key=lambda w: w[1])):
            body = struct.pack("BBBBBBBBI", socket.AF_INET, size, 0, 0, 255, 4, 254, 2, 0)  # table local, static, scope host, type local
            if size: body += struct.pack("HHI", 8, 1, to)  # RTA_DST; both sides are in network order
            body += struct.pack("HHI", 8, 4, lo)  # RTA_OIF
            s.send(struct.pack("IHHII", 16 + len(body), 24, 0x1 | 0x4 | 0x400 | 0x100, n + 1, 0) + body)  # RTM_NEWROUTE
            code = -struct.unpack("i", s.recv(4096)[16:20])[0]
            if code: raise OSError(code, "a route of the pretend internet was refused")

def name_in(q):
    parts, at = [], 12
    while at < len(q) and q[at]: parts.append(q[at + 1:at + 1 + q[at]]); at += 1 + q[at]
    return clean(b".".join(parts), 255), at + 1
def dns(s):
    while True:
        q, who = s.recvfrom(4096)
        try:
            name, end = name_in(q); kind = struct.unpack("!H", q[end:end + 2])[0]
            answer = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton("203.0.113.80") if kind == 1 else b""
            s.sendto(q[:2] + b"\x81\x80\0\x01" + (b"\0\x01" if answer else b"\0\0") + b"\0\0\0\0" + q[12:end + 4] + answer, who)
            if kind == 1: say(what="name", name=name)
        except Exception: pass
def tls_name(b):
    """The site a TLS hello asks for. It is all of TLS that can be read: the pretend internet has no site's certificate."""
    try:
        at = 43; at += 1 + b[at]; at += 2 + int.from_bytes(b[at:at + 2], "big"); at += 1 + b[at]; at += 2
        while at + 4 <= len(b):
            kind, size = struct.unpack("!HH", b[at:at + 4])
            if kind == 0: return clean(b[at + 9:at + 4 + size], 255)
            at += 4 + size
    except Exception: pass
    return ""
def visitor(c, port):
    to = c.getsockname()[0]; got = b""; c.settimeout(3)
    try:
        while len(got) < MOST:
            b = c.recv(8192)
            if not b: break
            got += b
            if got[:3] == b"\x16\x03\x01": break
            if port not in (443, 8443) and b"\r\n\r\n" in got and got.split(b" ")[0].isalpha():
                head, body = got.split(b"\r\n\r\n", 1); size = 0
                for l in head.split(b"\r\n"):
                    if l.lower().startswith(b"content-length:"): size = min(MOST, int(l.split(b":")[1]))
                if b"100-continue" in head.lower() and not body: c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                if len(body) >= size: c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"); break
    except Exception: pass
    if got[:3] == b"\x16\x03\x01": say(what="sent", to=to, port=port, bytes=len(got), site=tls_name(got), data="")
    else: say(what="sent", to=to, port=port, bytes=len(got), site="", data=clean(got))
    try: c.close()
    except Exception: pass
def door(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(("0.0.0.0", port))
    except OSError: return
    s.listen(64)
    def serve():
        while True:
            c, _ = s.accept(); threading.Thread(target=visitor, args=(c, port), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
try:
    all_roads_home()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 53)); u.setsockopt(socket.IPPROTO_IP, 8, 1)  # IP_PKTINFO
    def dns_from_asked():
        # Answers must come from the address that was asked, or the asker throws them away.
        class S:
            def recvfrom(self, n):
                q, extra, _, who = u.recvmsg(n, 64); self.src = next((d[4:8] for l, t, d in extra if t == 8), b"\0" * 4); return q, who
            def sendto(self, b, who): u.sendmsg([b], [(socket.IPPROTO_IP, 8, struct.pack("i4s4s", 0, self.src, b"\0" * 4))], 0, who)
        dns(S())
    for p in PORTS: door(p)
    say(what="ready"); dns_from_asked()
except Exception as e: say(what="failed", why=str(e)); sys.exit(1)
