# How Rewind works

[Back to the front page](../README.md)

## Ask every moment

![One question to six saved moments. The answer changed twice: a note appeared after one command and was gone after the next](ask-every-moment.png)

One command is run in a copy of every saved moment of an attack, five copies at a time, each with its guard. Moments that say the same are put together, so what is left is where the answer changed: when a file first appeared, or when a setting was altered. On our server, six moments were asked in 1.7 s, and a file that was there for one step only was found. It is like searching a night of camera film by asking, not by watching. The copies answer with their own tools, so what an attacker hides from those stays hidden here: *Check the disk* is for that.

## Search the memory

![A program whose file was deleted is still running, and holds the stolen payments in its memory](search-memory.png)

A save holds the memory as well as the disk. An attacker can start a program, delete its file and let it run on: the disk then shows nothing. [`demo/ghost.py`](../demo/ghost.py) does that, with the stolen payments in its memory.

The search opens a guarded copy of the moment and puts one small static program of ours in it, [`inside/memory.c`](../inside/memory.c). That asks the kernel, through a view of `/proc` of its own, so a changed `ps`, a preloaded library or something mounted over `/proc` does not stand in the way. It tells which programs run although their file is gone, came through a pipe, live in memory only, are hidden from the computer's own list, or hold code that came from no file. What already ran before the attacker came is known from the first save, and is not blamed on them. Give it a word and it reads the memory of every program for it, as plain text and as UTF-16. On our server, all 7 programs of the database computer, 62 MiB, were looked through in 0.7 s, and only that one held the name.

### Can the kernel be believed?

Both checks ask the kernel of a copy, and root can change a kernel. So it is not asked about itself. Every attacker's computer goes on from the same running kernel as the first save, so its code must still be the same, to the last byte. virtax holds a machine's memory on the server, and [`guard/outside.c`](../guard/outside.c) reads it there: the kernel's code, its fixed data such as the table of system calls, and the head of its list of modules, 31 MB in about 80 ms. Nothing in the machine runs for it or can tell.

On our server, copies of the first save and copies after an attack had no byte that differed. After one function was hooked on purpose (`vfs_read`, with a kprobe, which needs no module), it was found and named. Then Rewind says so above all else it shows, because what that computer tells about itself is worth nothing. It is done with each disk check and each memory search ([`src/kernel.mjs`](../src/kernel.mjs)).

#### What really runs

A kernel's code can be untouched and its lists still changed: take a program out of the table of process numbers, and no tool that asks the kernel sees it, while it runs on. So [`guard/programs.c`](../guard/programs.c) asks for no list and follows none.

- **It learns.** virtax's guest kernel is built without any description of its structures (no BTF, no debug data). Rewind opens a copy of the first save, in which no attacker has been, and knows what runs there. From that it works out where a program's number, its first thread, its memory, its file and its words are kept: the one way through the memory that gives every known program its own. This takes a fraction of a second, and is not tied to one version of the kernel.
- **It looks.** The copy is held still, and all of its memory is read from the server. Every place that has the shape of a running program is taken: it has memory of its own, and points to a first thread that points to itself and has the same number. So a program is found whether or not any list has it, and also when its first thread has ended.
- **It reads on** from there: through the program's own page tables to the words it was started with, and through the names of directories to its file, and whether that was deleted.
- **It compares** that with what the copy's kernel tells. What is missing there is looked for a second time on both sides, so that a program which has just begun or ended is not taken for a hidden one.

[`test/emulator/run.py`](../test/emulator/run.py) tries this on virtax's guest kernel in an emulator, with programs that hide in different ways. On our server it reads 1,024 MiB, and the whole comparison takes 1.1 to 1.8 s.

And before the first save, the machine is locked: from then on not even root can load a kernel module or start another kernel in it.

### As a part of virtax

`./rewind service` makes these tools a guest service of virtax itself ([`service/main.go`](../service/main.go), [`src/service.mjs`](../src/service.mjs)). virtax then puts the program into a copy from outside and starts it beside the machine's init, and Rewind asks it over virtax's own channel. Nothing is written into the attacker's file system and no command is run in their machine. It is given to the copy only, never to the machine an attacker is in, so there is nothing for them to notice. virtax keeps a machine's programs in a pid and a mount namespace of their own, and its services outside: the tool goes in to look, so it sees what the machine sees, while its file stays where nothing inside can reach it.

The command builds a small image, gives it out from this server for as long as virtax fetches it, adds one entry to the settings of the control node and the worker, and tries it on a real copy. If any step fails, the settings are put back as they were. `./rewind service remove` takes it back. Without it, Rewind puts the same tools in the copy as files.

## A whole company

`./rewind up company` gives each attacker three computers on a network of their own: a website, a database and a backup, passing numbered payments on to each other all the time. A key left on the website opens the other two, so an attacker can go from one to the next (`ssh pay-db-01`). The guard lets them, tells of every move, and still stops everything else.

After every command all three are paused, saved and let go together, so a moment is the whole company at one instant. *Open the company* brings all three back alive, on a new network and at new addresses, still at work, and the terminal can go from one to another.

[What we saw when we tried it](proof.md#the-company).

## Caught in the act

The guard tells of each try as it drops it. Rewind then holds the machine still, or all three of a company, and saves it as it stands: the program is still there, waiting. An address is caught once for each command, and at most twelve such saves are made of one attacker, so nobody can fill the server with them. What is told and what is saved are two steps, so the program may have run on for some milliseconds in between: each such moment keeps how many ([`src/receptionist.mjs`](../src/receptionist.mjs)).

Our demo program tells the attacker `Already up to date.` In the moment it was caught, its own code is still in its memory, with the line that would have sent the customer list out.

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

## How it is built

| | |
| --- | --- |
| [`src/cluster.mjs`](../src/cluster.mjs) | All that is asked of virtax: fork, capture, separate networks, clean-up |
| [`src/company.mjs`](../src/company.mjs), [`inside/company.py`](../inside/company.py) | The company of three, and the payments that show whether a save is whole |
| [`src/receptionist.mjs`](../src/receptionist.mjs) | The SSH front door. It turns keystrokes into commands and saves after each |
| [`src/line.mjs`](../src/line.mjs) | The line the attacker's cursor is on, as their own screen shows it. A command brought back with the up arrow, found with Ctrl-R or completed with Tab is never typed, so it is read from there |
| [`guard/`](../guard) | The eBPF program and its loader |
| [`src/web.mjs`](../src/web.mjs), [`web/`](../web) | The timeline, over one WebSocket |
| [`src/whatif.mjs`](../src/whatif.mjs), [`inside/`](../inside) | The two copies, the pretend internet and the comparison |
| [`src/every.mjs`](../src/every.mjs) | Asking every moment |
| [`src/without.mjs`](../src/without.mjs) | *Which step?* It plays the typed commands again from the first save, in up to four companies at once, each time with one step left out. A step is called needed only if what you asked about fails to happen twice without it. The full attack is played before and after, and has to end the same way both times |
| [`src/disk.mjs`](../src/disk.mjs), [`inside/disk.py`](../inside/disk.py) | Reading a saved disk from outside |
| [`src/memory.mjs`](../src/memory.mjs), [`inside/memory.c`](../inside/memory.c) | Searching the memory of a moment |
| [`src/kernel.mjs`](../src/kernel.mjs), [`guard/outside.c`](../guard/outside.c) | Comparing a kernel from outside |
| [`src/report.mjs`](../src/report.mjs) | A report that stands alone and runs no script |
| [`src/prove.mjs`](../src/prove.mjs) | The proof |

Some choices worth knowing:

- **The guard goes ahead of virtax's own program.** Both are tcx programs on the machine's tap. virtax puts its own last, so ours attaches first with `BPF_F_BEFORE` and needs no change to virtax. If a copy cannot be guarded it is destroyed, never handed out.
- **virtax blocks too.** Every machine has a network of its own and `egress: false`, so the guard is a second lock and the one that keeps the record.
- **The attacker's terminal does not use the network.** It goes through virtax's channel into the machine, so all packets can be stopped while the attacker stays connected.
- **The pretend internet never leaves the copy.** Local routes make every address lead back to the machine itself. The kernel takes the narrowest route, so each route the machine already has gets a local twin.
- **A saved disk is not whole by itself.** What the kernel had not written yet is in the save's memory. So a copy of the save writes it out first, by a tiny static program that asks the kernel directly and uses none of the attacker's tools. Then virtax attaches that disk to a clean machine. The first save is never touched.
- **A comparison drops nothing.** Files only one copy touched come first. The rest are counted and can be opened.
