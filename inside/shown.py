# Runs in a copy of the attacker's computer: which of these files does that computer itself admit to having?
import json, os, subprocess, sys
paths, shown, seen = json.load(sys.stdin), [], {}
def names(d):
    if d not in seen:
        try: a = set(os.listdir(d))
        except OSError: a = set()
        try: b = set(subprocess.run(["ls", "-A1", "--", d], capture_output=True, timeout=10).stdout.decode("utf-8", "surrogateescape").split("\n"))
        except (OSError, subprocess.SubprocessError): b = set()
        seen[d] = a & b
    return seen[d]
for p in paths:
    if os.path.basename(p) in names(os.path.dirname(p) or "/"): shown.append(p)
print(json.dumps(shown))
