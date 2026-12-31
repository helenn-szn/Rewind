# Rewind

Go back to any moment of a hack.

Rewind is a fake server that lets attackers in, gives each one a private copy, and saves that copy after every command. The security team can then go back to any moment, open **the attacker's real computer as it was**, and ask "what if?".

Built for the virtax holiday hackathon. It runs on [virtax](https://github.com/boxd-sh/virtax) and could not work without forks of running machines.

![An attacker went from the website to the database, copied the payments and hid the copy. Rewind found it on the saved disk](docs/hidden-file.png)

## What it does

1. **An attacker signs in** over SSH with a weak password and lands on `pay-prod-01`, a made-up payments server.
2. **They get their own machine**, forked from a running one. They share nothing with any other attacker.
3. **An eBPF guard on the host** stops everything their machine sends, and tells what it was: names looked up, addresses, ports.
4. **After every command the whole machine is captured**, with its memory, programs and disk.
5. **The timeline** plays back what the attacker saw. *Open this computer* forks that moment into a live machine with a terminal.
6. **What if?** forks one moment twice and runs the same command in both: once with no internet, once with a pretend internet that answers every address from inside the copy. Then it compares.
7. **Check the disk** opens the saved disk on a clean machine and lists what the attacker added, changed or removed. It then asks the attacker's own computer about the same files. What that computer does not list is marked as hidden.
8. **Search the memory** finds what is on no disk: programs whose file was deleted or never existed, and which program holds a given word, such as a name from the stolen file.

Why *What if?* matters: in our demo the attacker leaves `updater.py`. Offline it prints `Already up to date.` and does nothing. Given a pretend internet it prints `Update complete.`, and the comparison shows it sent the customer list out.

## Run it

You need a Linux server with virtax 0.1.25 on it (x86-64, `/dev/kvm`, kernel 6.17 or later), Node.js 22 or later, and `sudo` without a password.

```sh
sudo apt install clang gcc libbpf-dev libelf-dev zlib1g-dev linux-tools-generic
export VIRTAX_API=<your control node> VIRTAX_API_KEY=<your key>
./rewind up
```

`rewind up` builds the guard and a small helper, prepares the fake server, and prints three things: how to be the attacker, how to reach the screen from your laptop, and the screen's link. If you keep the two variables in `~/virtax-env`, `rewind` reads them from there.

On a boxd machine, first run `sudo apt install linux-headers-$(uname -r)`, or virtax cannot build its kernel module.

### Try the demo

As the attacker (`ssh -p 2222 root@127.0.0.1`, password `admin`), paste the program in [`demo/updater.py`](demo/updater.py) into `/tmp/updater.py`. On the screen, pick that step, press *What if?*, and run `python3 /tmp/updater.py`. The program is harmless and only knows made-up addresses.

![The same program run in two copies of one moment. With no internet it says it is up to date. With a pretend internet it sends the customer list out](docs/what-if.png)

| Command | |
| --- | --- |
| `./rewind up` | Set the trap |
| `./rewind up company guest` | The same, for one invited over the internet: a strong password made for them, two at most at once, shut after 30 minutes |
| `./rewind service` | Make the memory and disk tools a guest service of virtax itself. `service remove` takes it back |
| `./rewind fresh` | Remove the saves of all attacks so far, and begin again with attacker 1 |
| `./rewind up company` | Set the trap with a company of three computers for each attacker |
| `./rewind company` | Prove that three computers can be saved at one instant and go on together |
| `./rewind list` | List the saved moments |
| `./rewind open 1 3` | Open attacker 1's computer at moment 3, in this terminal |
| `./rewind prove` | Prove that copies are the same, separate, shut in, and leave nothing behind |
| `./rewind bench 20` | Measure it with 20 guarded copies at once |
| `./rewind clean --saves` | Remove every machine and save Rewind made |

## Measured

On one boxd machine (16 vCPU, 32 GB, itself a virtual machine), virtax 0.1.25, 28 and 29 December 2026:

| | |
| --- | --- |
| A private copy, forked and running | 76 to 96 ms |
| The same, 20 of them, each with its guard | median 128 ms, slowest 168 ms |
| Saving a running machine | 43 to 97 ms |
| The same, while 19 others run | median 66 ms, slowest 231 ms |
| Memory 20 running copies really took | 445 MiB, about 22 MiB each, though each has 1 GiB |
| Longest silence a program inside noticed during a save | 60 to 83 ms, against 61 ms with no save |
| Going back to an old moment, ready to use | 104 to 149 ms |
| The same with 20 copies running, up to a first answer from inside | median 296 ms, slowest 320 ms. 10 of 10 held their own data |



## Ask every moment

![One question to six saved moments. The answer changed twice: a note appeared after one command and was gone after the next](docs/ask-every-moment.png)

One command is run in a copy of every saved moment of an attack, five copies at a time, each with its guard. Moments that say the same are put together, so what is left is where the answer changed: when a file first appeared, or when a setting was altered. On our server, six moments were asked in 1.7 s, and a file that was there for one step only was found. It is like searching a night of camera film by asking, not by watching. The copies answer with their own tools, so what an attacker hides from those stays hidden here: *Check the disk* is for that.

## Search the memory

![A program whose file was deleted is still running, and holds the stolen payments in its memory](docs/search-memory.png)

A save holds the memory as well as the disk. An attacker can start a program, delete its file and let it run on: the disk then shows nothing. [`demo/ghost.py`](demo/ghost.py) does that, with the stolen payments in its memory.

The search opens a guarded copy of the moment and puts one small static program of ours in it, [`inside/memory.c`](inside/memory.c). That asks the kernel, through a view of `/proc` of its own, so a changed `ps`, a preloaded library or something mounted over `/proc` does not stand in the way. It tells which programs run although their file is gone, came through a pipe, live in memory only, are hidden from the computer's own list, or hold code that came from no file. What already ran before the attacker came is known from the first save, and is not blamed on them. Give it a word and it reads the memory of every program for it, as plain text and as UTF-16. On our server, all 7 programs of the database computer, 62 MiB, were looked through in 0.7 s, and only that one held the name.

### Can the kernel be believed?

Both checks ask the kernel of a copy, and root can change a kernel. So it is not asked about itself. Every attacker's computer goes on from the same running kernel as the first save, so its code must still be the same, to the last byte. virtax holds a machine's memory on the server, and [`guard/outside.c`](guard/outside.c) reads it there: the kernel's code, its fixed data such as the table of system calls, and the head of its list of modules, 31 MB in about 80 ms. Nothing in the machine runs for it or can tell.

On our server, copies of the first save and copies after an attack had no byte that differed. After one function was hooked on purpose (`vfs_read`, with a kprobe, which needs no module), it was found and named. Then Rewind says so above all else it shows, because what that computer tells about itself is worth nothing. It is done with each disk check and each memory search ([`src/kernel.mjs`](src/kernel.mjs)).

And before the first save, the machine is locked: from then on not even root can load a kernel module or start another kernel in it.

### As a part of virtax

`./rewind service` makes these tools a guest service of virtax itself ([`service/main.go`](service/main.go), [`src/service.mjs`](src/service.mjs)). virtax then puts the program into a copy from outside and starts it beside the machine's init, and Rewind asks it over virtax's own channel. Nothing is written into the attacker's file system and no command is run in their machine. It is given to the copy only, never to the machine an attacker is in, so there is nothing for them to notice. virtax keeps a machine's programs in a pid and a mount namespace of their own, and its services outside: the tool goes in to look, so it sees what the machine sees, while its file stays where nothing inside can reach it.

The command builds a small image, gives it out from this server for as long as virtax fetches it, adds one entry to the settings of the control node and the worker, and tries it on a real copy. If any step fails, the settings are put back as they were. `./rewind service remove` takes it back. Without it, Rewind puts the same tools in the copy as files.

## A whole company

`./rewind up company` gives each attacker three computers on a network of their own: a website, a database and a backup, passing numbered payments on to each other all the time. A key left on the website opens the other two, so an attacker can go from one to the next (`ssh pay-db-01`). The guard lets them, tells of every move, and still stops everything else.

After every command all three are paused, saved and let go together, so a moment is the whole company at one instant. *Open the company* brings all three back alive, on a new network and at new addresses, still at work, and the terminal can go from one to another.

`./rewind company` tries it on real machines. On our boxd machine, 29 December 2026: **10 of 10 passed**.

| Check | What we saw |
| --- | --- |
| Five saves while payments went on | Held still for 65 to 74 ms. No payment lost |
| Five copies of the company | In each, the three agreed and payments went on. 502 to 600 ms for three machines |
| The same, saved one after another (the control) | Torn: the database had confirmed payment 28,445 and had only 28,025 |
| One company reaching another | Timed out |
| Going from the website to the database | Let through and told. From there the internet was still stopped, and told |
| A file left on the database, then deleted | There again in the rewound company |

Each attacker then takes three machines, so our server holds about nine at once.

## Who stops a packet

```mermaid
flowchart LR
  subgraph copy["The attacker's copy (a virtax machine)"]
    A[Attacker's program]
  end
  subgraph host["The host, out of the attacker's reach"]
    T[The machine's tap] --> G["1. Rewind's guard<br/>eBPF, tcx, attached first"]
    G -- "ARP, DHCP, and its own company" --> V["2. virtax's own program<br/>eBPF, tcx, last"]
    G -. "tells what was tried" .-> L[Timeline]
  end
  A --> T
  G -- "all else" --> X[Dropped]
  V -- "own network only, no egress" --> N[The machine's network]
```

## Attacked over the internet

On 31 December 2026 one of us attacked it from his own laptop, over the internet, with `./rewind up company guest` and a raw port of boxd in front of it. Twelve moments of the whole company were saved in eight minutes. His program's two tries to get out were stopped, though he himself was connected from outside all along. Afterwards, all 12 moments were asked in 2.8 s when the payments disappeared, the company was live again in 549 ms with the payments back, the file he hid was found on the saved disk in 7.9 s, and the program that had deleted its own file was found in memory in 0.7 s.

## Proof

`./rewind prove` runs on real machines and exits with an error if any check fails:

1. Five copies of one moment run at once. Each goes on with the same process, a secret that was only ever in memory, and an open file that was already deleted. A search of the save's memory must find that secret in that process, and what was in the deleted file.
2. Each copy changes its memory and disk. No other copy sees it, nor does the save. A copy of the save's disk made before the first machine wrote on, and one made after, must hold the same files, while the next save has the new one.
3. Two machines on one network reach each other, which shows the test works. A copy on its own network reaches neither them nor the internet, first with virtax alone and then with the guard, which must also have told of every try. All five copies also try each other, 20 ways.
4. A machine is told to switch off while a save of it is under way. The save must be whole or not there.
5. One machine is saved 100 times, past virtax's 64 layers, and an old, a middle and the newest save are opened again.
6. An attacker hides a file by swapping `ls` for one that leaves it out. On their computer it is not listed. A clean machine must find it on the saved disk, with what it says, and mark it as hidden.
7. A copy that no one touched must have the kernel of the first save, byte for byte. Root in it must fail to load a module, start another kernel, or undo either lock. After a function of its kernel is hooked and the machine saved, the save must be found out, with the function named.
8. Every machine, disk, network and save it made must be gone.

On our boxd machine, 31 December 2026: **27 of 27 passed**, with the guest service in use.

| Check | What we saw |
| --- | --- |
| Five copies, all running at once | Same process, same secret in memory, same deleted file still open |
| A search of the save's memory | The secret found in the right process by virtax's own guest service, with what was in its deleted file. In an earlier run without the service, 19 MiB took 723 ms. A word that is not there found in none |
| A change in one copy | In no other copy, and not in the save |
| A save's disk, copied before and after its machine wrote on | The same: 4,949 files compared |
| Five copies trying each other, 20 ways | None got through |
| Two machines on one network (the control) | Reach each other |
| A copy on its own network, virtax alone | Timed out. No internet, no name lookups |
| The same with the guard | Nothing got out, and all 9 tries were told |
| Switching off during a save | The save was cut short and refused, and no half save was left. In a run before it, the save finished first and was whole |
| 100 saves in a row | None refused. Median of the first ten 32 ms, of the last ten 40 ms, slowest 63 ms. The slowest in any of our runs was 168 ms |
| Moments 1, 51 and 100, opened again | Each as it was |
| A hidden file | Not listed on the attacker's computer. Found on the saved disk with its contents, and marked as hidden. 4,990 files compared, 6.1 s in all |
| Left behind | Nothing: 22 machines, 105 saves, 21 networks and 134 disks made and removed |

`npm test` runs the same checks against machines that are broken on purpose, to see them fail.

## How it is built

| | |
| --- | --- |
| [`src/cluster.mjs`](src/cluster.mjs) | All that is asked of virtax: fork, capture, separate networks, clean-up |
| [`src/company.mjs`](src/company.mjs), [`inside/company.py`](inside/company.py) | The company of three, and the payments that show whether a save is whole |
| [`src/receptionist.mjs`](src/receptionist.mjs) | The SSH front door. It turns keystrokes into commands and saves after each |
| [`guard/`](guard) | The eBPF program and its loader |
| [`src/web.mjs`](src/web.mjs), [`web/`](web) | The timeline, over one WebSocket |
| [`src/whatif.mjs`](src/whatif.mjs), [`inside/`](inside) | The two copies, the pretend internet and the comparison |
| [`src/every.mjs`](src/every.mjs) | Asking every moment |
| [`src/disk.mjs`](src/disk.mjs), [`inside/disk.py`](inside/disk.py) | Reading a saved disk from outside |
| [`src/memory.mjs`](src/memory.mjs), [`inside/memory.c`](inside/memory.c) | Searching the memory of a moment |
| [`src/kernel.mjs`](src/kernel.mjs), [`guard/outside.c`](guard/outside.c) | Comparing a kernel from outside |
| [`src/report.mjs`](src/report.mjs) | A report that stands alone and runs no script |
| [`src/prove.mjs`](src/prove.mjs) | The proof |

Some choices worth knowing:

- **The guard goes ahead of virtax's own program.** Both are tcx programs on the machine's tap. virtax puts its own last, so ours attaches first with `BPF_F_BEFORE` and needs no change to virtax. If a copy cannot be guarded it is destroyed, never handed out.
- **virtax blocks too.** Every machine has a network of its own and `egress: false`, so the guard is a second lock and the one that keeps the record.
- **The attacker's terminal does not use the network.** It goes through virtax's channel into the machine, so all packets can be stopped while the attacker stays connected.
- **The pretend internet never leaves the copy.** Local routes make every address lead back to the machine itself. The kernel takes the narrowest route, so each route the machine already has gets a local twin.
- **A saved disk is not whole by itself.** What the kernel had not written yet is in the save's memory. So a copy of the save writes it out first, by a tiny static program that asks the kernel directly and uses none of the attacker's tools. Then virtax attaches that disk to a clean machine. The first save is never touched.
- **A comparison drops nothing.** Files only one copy touched come first. The rest are counted and can be opened.

## What it does not do

- It is a prototype. We have only attacked it ourselves, once from another laptop over the internet, and the front door listens on `127.0.0.1` on purpose. Do not open it to strangers: `guest` is for one person you know.
- virtax keeps up to 64 memory layers for a machine. Past 32 it merges old ones in the background even while saves hold them. A very fast run of commands could outrun it. A save that fails is reported and recorded, not hidden.
- virtax counts a copy's full 1 GiB when it decides what fits, though a copy takes far less. So our 32 GB server holds just under 30 copies at once, and one more is refused.
- Every moment takes room in virtax's pool, and nothing is removed by itself. When only the pool's reserve is left, virtax has disks wait for room, and work on them waits too: we ran into this. `rewind up` now tells the room left and warns early.
- A careful attacker may notice they are in a virtual machine.
- The files and programs listed under *What if?* are read inside the copy, so an attacker who prepared for that could mislead them. *Check the disk* does not trust the copy's own tools, and compares its kernel. It covers the disk only: `/tmp` and `/run` are in memory. The commands, saves and stopped traffic are recorded outside.
- *Search the memory* finds words as they are written: not what is encrypted, nor what lies scattered over several places. It does not look in the files of `/tmp`.
- The pretend internet answers common TCP ports and DNS. It can name the site a TLS connection asks for, but cannot read it.

## Tests

```sh
npm test                    # needs no server: real SSH against virtax's pretend control plane
test/server/run.sh          # on a virtax server: the four tests that decided whether this could be built
```

## What came before

Giving a suspicious visitor their own microVM copy has been studied at the University of Essex. [Timescope](https://eudl.eu/doi/10.1007/978-3-642-31909-9_12) (Srinivasan and Jiang, 2012) replayed attacks on a honeypot, and its authors named going live from a past moment, and "what-if" changes, as future work. Rewind does both, on forks of running machines.

## New for this hackathon

All of the code here was written during the hackathon, from 28 December 2026. It uses these packages: `virtax`, `ssh2`, `ws`, `xterm.js`, Geist (fonts) and `libbpf`.

## Licence

[MIT](LICENSE). The eBPF programs, `guard/guard.bpf.c` and `test/server/guard.bpf.c`, are [GPL-2.0](LICENSE-GPL-2.0), as the kernel functions they use ask for. The typeface in `web/fonts` is Geist, under its own [open licence](web/fonts/LICENSE).
