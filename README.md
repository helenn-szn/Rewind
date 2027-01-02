<h1 align="center">
  <img src="docs/rewind.svg" alt="Rewind. An attacker signs in, runs a program, goes on to the database, steals the payments and deletes them. Each command is saved as a moment. Then Rewind goes back to moment 4, and the same company is alive again with the payments in it.">
</h1>

**Rewind is a fake company that lets attackers in.** Each one gets a private copy of it, running on [virtax](https://github.com/boxd-sh/virtax). After every command, and the moment a program tries to get out, the whole company is saved: the memory, the running programs and the disks of three computers, at one instant.

So when the attack is over, you don't read about it in a log. **You open the hacked computers at the moment you want, still running, and try what would have happened next.**

[![tests](https://github.com/helenn-szn/Rewind/actions/workflows/tests.yml/badge.svg)](https://github.com/helenn-szn/Rewind/actions/workflows/tests.yml)

<p align="center">
  <a href="https://youtu.be/hOi9WXVTZNY"><img src="docs/video.png" width="760" alt="Watch the video: the deleted payments are back, in a live copy of the company"></a><br>
  <b><a href="https://youtu.be/hOi9WXVTZNY">Watch the attack, and how we go back to it</a></b> (2 min 36 s)
</p>

[What we saw](#what-we-saw) · [What it does with virtax](#what-it-does-with-virtax) · [How it works](#how-it-works) · [What was hard](#what-was-hard) · [Run it](#run-it) · [Proof](docs/proof.md) · [Raw logs](docs/evidence/)

## What we saw

| | | | |
| :---: | :---: | :---: | :---: |
| **549 ms** | **0** | **1** | **36 of 36** |
| to bring three hacked computers back to life | programs that got out, in an attack over the internet | program hidden by the kernel itself, and found | checks passed on real machines |

We played the whole attack **100 times** in a row, each in a new company, and **all 100 held in every check**. In the hundred before that, 99 held and round 37 was cut short, most likely by our own second window, so now only one such command can run at a time. [What happened](docs/proof.md#a-hundred-times), and both full logs: [the first](docs/evidence/rounds-100-first.txt), [the second](docs/evidence/rounds-100.txt).

**Judging this?** These four are the ones to look at:

1. **[An attack over the internet.](docs/proof.md#attacked-over-the-internet)** One of us played the attacker, from his own laptop. All 12 moments were saved. His program tried twice to get out, and was stopped both times. The payments he deleted were back in a live copy of the company.
2. **[Three computers saved at one instant,](#three-computers-at-one-instant)** while payments run between them. All 5 copies went on without losing one. Saved one after another, they did not.
3. **[A program that the kernel itself denies.](#a-hacked-computer-can-lie)** We made the kernel of a computer forget a program that runs on. Rewind read all of its memory from the server, asked the computer nothing, and found it.
4. **[An attack played again with one step left out,](#which-step)** to find the steps that the theft needed. Each replay is a live company of its own.

## What it does with virtax

| | |
| --- | --- |
| **Forks of running machines** | Each attacker gets copies of three computers that are already at work. One is ready in about a tenth of a second |
| **Saves of memory and disk** | After every command, and at every try to get out, three machines are captured [at one instant](#three-computers-at-one-instant) |
| **Many copies of one moment** | One question is run in [every moment](#ask-every-moment), and a whole attack is played again [with one step left out](#which-step), up to four companies at a time |
| **Networks** | Each company has one of its own, with no way out. Our eBPF guard sits [in front of virtax's own program](#the-guard-has-to-come-first) |
| **The memory virtax holds** | It is read on the server, past the machine's kernel, to find [a program that the kernel denies](#a-hacked-computer-can-lie) |
| **Disks of a save** | One is copied and given to a clean machine, which finds [the files an attacker hid](#check-the-disk) |
| **Guest services** | Our memory and disk tools [can run as one](#a-tool-that-leaves-no-trace), so nothing is written to the attacker's disk |

## How it works

![The attacker comes in over SSH to a private copy of a website, a database and a backup. A guard on the server stops all that tries to leave. After every command and every try to get out the three computers are saved at one instant. Any saved moment can be opened, asked, checked, searched, or run two ways](docs/how-it-fits.svg)

1. **The attacker signs in** over SSH with a weak password. His copy is forked from computers that are already running, so a machine is ready in about a tenth of a second, and he shares it with nobody.
2. **He does what he came for.** A key left on the website opens the database. The guard lets him move inside the company, and writes down every step.
3. **Nothing gets out.** An eBPF program on the server, where he cannot reach it, stops every packet that tries to leave, and tells where it was going.
4. **Each command becomes a moment.** All three computers stand still for about 70 ms, are saved, and go on.
5. **Each try to get out becomes one too.** The computers are saved while the program still waits for its answer. After the command it may be gone.

Then it is your turn. Here is what you can do with a moment.

### Open the company

All three computers run again from that moment, on a new network, with their payments going on. You get a terminal in each of them. What you do there changes neither the save nor anyone else's copy, so you can break it and open it again.

### Ask every moment

Type one command, and Rewind runs it in a copy of every saved moment. Moments that answer the same are put together, so what is left is where the answer changed. *When did the payments disappear?* took 2.8 s over the 12 moments of that attack.

![One question to six saved moments. The answer changed twice: a note appeared after one command and was gone after the next](docs/ask-every-moment.png)

### Check the disk

The attacker swapped `ls` for one that leaves his file out. So we don't ask his computer. A clean one opens the saved disk, compares it with the disk from before he came, and marks what his computer does not list.

![An attacker went from the website to the database, copied the payments and hid the copy. Rewind found it on the saved disk](docs/hidden-file.png)

### Search the memory

Some things are on no disk at all. A program can start, delete its file and run on, with the stolen data in its memory. A save holds the memory too, so it is there. Rewind tells which programs have no file any more, which are hidden, and which ones hold a word you give it. In the attack over the internet that took 0.7 s.

![A program whose file was deleted is still running, and holds the stolen payments in its memory](docs/search-memory.png)

### What if?

One moment is opened twice, and the same command runs in both: once with no internet, and once with a pretend one that answers every address from inside the copy. Our demo program says `Already up to date.` when it is alone. Give it an internet to talk to, and it sends out the customer list.

![The same program run in two copies of one moment. With no internet it says it is up to date. With a pretend internet it sends the customer list out](docs/what-if.png)

### Which step?

An attack has many steps. Which ones did the theft need? Rewind plays the whole attack again from the first save, in fresh copies of the company, each time with one step left out. Where the theft no longer happens, that step was needed. For a deleted payments file, 2 of 9 steps were: going into the database, and the delete itself. That took 13 replays of three computers, in 112 s.

We tried it on ten attacks whose answer we knew, because we wrote them. [All ten were judged right](docs/proof.md#which-step), also the one with two ways to the same end, where no single step is needed.

![One step left out at a time. Without going from the website to the database, the payments are not deleted and the database is never reached](docs/which-step.png)

## What was hard

### Three computers at one instant

virtax saves one machine at a time. But a company is not three machines. It is three machines in the middle of talking to each other. Save them one by one, and the website remembers payments the database has never heard of.

![Saved together, the three computers stop at the same payment. Saved one after another, the website was told that payment 27,781 is safe, but the save of the database ends at 27,381](docs/saved-together.svg)

Rewind pauses all three, saves them, and lets them go on together. To know that this works, numbered payments run between them the whole time, and every copy is checked for one that is missing. The same check must fail when the three are saved one after another, and it does.

### A disk is not whole by itself

What a program has just written is often still in memory, and not on the disk yet. Read the saved disk as it is, and the newest files are missing. So a copy of the moment first writes out what it holds. A tiny program of ours asks for that, and uses none of the attacker's tools. Only then does a clean computer open the disk.

### A hacked computer can lie

Any tool inside it may have been changed, so we bring our own, and they ask the kernel. But root can change a kernel too. So Rewind goes around it, and reads the memory that virtax holds for the machine from the server. Nothing runs in the machine for that, and it is not asked anything.

![The computer's own kernel tells of three programs. Rewind reads all of its memory from the server and finds four. The fourth was hidden by the kernel](docs/bare-memory.svg)

*A drawing. The hidden program is the one from our test.*

**Is it still the same kernel?** 31 MB of its code and fixed data are compared with those from before the attacker came, to the last byte. When we hooked one function on purpose, it was found and named: `vfs_read`.

**What really runs?** A kernel can lie with its code untouched, by changing its own lists. So we follow no list at all. All of the memory is looked through for whatever has the shape of a running program. And virtax's kernel says nothing about how it lays things out, so Rewind learns that shape itself, from a copy of the company that no attacker has been in: where a program keeps its number, its name, its file and its words.

Then we made a kernel forget a program, by changing 8-byte links in its memory. Its code was the same to the last byte. It said there was no such program. Rewind found it, with its command, and saw that its file had been deleted. [How that works](docs/how-it-works.md#what-really-runs)

### Caught in the act

A program that steals can be over in a second. Save the computer after the command, and the program is gone, and so is what it was about to send. But to send anything, it has to come past our guard, and then it waits for an answer that never comes. So the guard's word is what sets off the save. On our server one computer stood still **9 ms** later, and a whole company 13 ms. The program was in that save, with what it was about to send in its memory. A save made after it had ended held no trace of it running.

### The guard has to come first

virtax puts an eBPF program of its own on each machine's network card, and wants to be the last one there. Ours attaches in front of it, needs no change to virtax, and sees each try before it is dropped. A copy that cannot be guarded is destroyed, and never handed out.

### A tool that leaves no trace

`./rewind service` makes our memory and disk tools a guest service of virtax itself. virtax puts them into a copy from outside. Nothing is written to the attacker's disk, and no command is run in his computer to put them there.

[More on how each part is built](docs/how-it-works.md)

## Run it

**Starting from an empty server? [Follow these steps](docs/install.md)**, which we tested on a new one. They install virtax too.

You need a Linux server with virtax 0.1.25 on it (x86-64, `/dev/kvm`, kernel 6.17 or later), Node.js 22 or later, and `sudo` without a password.

```sh
sudo apt install clang gcc libbpf-dev libelf-dev zlib1g-dev linux-tools-generic
git clone https://github.com/helenn-szn/Rewind && cd Rewind
export VIRTAX_API=<your control node> VIRTAX_API_KEY=<your key>
./rewind up company
```

The first start prepares the computers, which takes a few minutes. Then it prints how to be the attacker, how to reach the screen from your laptop, and the link to it. If it cannot download its programs, Docker or a firewall is in the way: [step 4](docs/install.md#4-let-virtaxs-machines-out) is the cure.

**Try it as the attacker:** `ssh -p 2222 root@127.0.0.1`, password `admin`. Paste [`demo/updater.py`](demo/updater.py) into `/tmp/updater.py`. Then choose that step on the screen, press *What if?*, and run `python3 /tmp/updater.py`. It is harmless, and only knows made-up addresses.

<details>
<summary><b>All the commands</b></summary>

| Command | |
| --- | --- |
| `./rewind up` | Set the trap, with one computer for each attacker |
| `./rewind up company` | The same, with a company of three |
| `./rewind up company guest` | For one person you invite over the internet: a strong password made for them, two at most at once, shut after 30 minutes |
| `./rewind prove` | Prove that copies are the same, separate, shut in, cannot hide from us, and leave nothing behind |
| `./rewind company` | Prove that three computers can be saved at one instant and go on together |
| `./rewind rounds 100` | Play the whole attack of our demo 100 times, each in a company of its own, and write down every round, the ones that fail too |
| `./rewind causes` | Ten attacks with a known answer, each played again with one step left out: is the right step found? |
| `./rewind company new 5` | Make the company from nothing, five times |
| `./rewind service` | Make the memory and disk tools a guest service of virtax. `service remove` takes it back |
| `./rewind bench 20` | Measure it with 20 guarded copies at once |
| `./rewind list` | List the saved moments |
| `./rewind open 1 3` | Open attacker 1's computer at moment 3, in this terminal |
| `./rewind fresh` | Remove the saves of all attacks so far, and begin again with attacker 1 |
| `./rewind clean --saves` | Remove every machine and save Rewind made |

`npm test` needs no server. `test/emulator/run.py` runs virtax's guest kernel in an emulator and reads programs out of its memory. It runs the same code against virtax's pretend control plane, and against machines that are broken on purpose.

</details>

## How fast

| On one server with 16 vCPU and 32 GB | |
| --- | --- |
| A private copy, running | 76 to 96 ms |
| Saving a running machine | 43 to 97 ms |
| Going back to an old moment, ready to use | 104 to 149 ms |
| A whole company of three, back alive | 569 to 646 ms |
| Memory each of 20 copies really took | about 22 MiB, of 1 GiB |

[All the measurements](docs/proof.md#measured)

## What is new

Giving each attacker a copy of their own has been studied before, and [Timescope](https://eudl.eu/doi/10.1007/978-3-642-31909-9_12) (Srinivasan and Jiang, 2012) replayed attacks on a honeypot. Its authors named going live from a past moment, and "what-if" changes, as future work. Rewind does both, on forks of running machines, and for several computers at once.

All of the code here was written during the hackathon, from 28 December 2026, by team Spiral. It uses `virtax`, `ssh2`, `ws`, `xterm.js`, `libbpf` and the Geist typeface.

## Good to know

- **Every command is a moment you can go back to.** The save holds the whole computer, so what a program leaves running, in memory or on the disk is in it too.
- **We don't take the attacker's word for it.** *Check the disk* and *Search the memory* bring tools of their own, and the bare memory is read from the server.
- **Invite people you know.** `./rewind up company guest` makes a strong password for one guest and shuts after 30 minutes. The trap is built for that, and not yet for strangers.

[The full limits](docs/limits.md)

## Licence

[MIT](LICENSE). The eBPF programs, `guard/guard.bpf.c` and `test/server/guard.bpf.c`, are [GPL-2.0](LICENSE-GPL-2.0), as the kernel functions they use ask for. Geist, in `web/fonts`, has its own [open licence](web/fonts/LICENSE).
