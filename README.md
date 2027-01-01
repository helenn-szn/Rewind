# Rewind

**Go back to any saved moment of a hack, and open the hacked computer as it was.**

Rewind is a trap. It looks like a payments company with a weak password. Every attacker who gets in is given a private copy of it, running on [virtax](https://github.com/boxd-sh/virtax), and the whole computer is saved after each command: its memory, its running programs and its disk.

So when the attack is over, you don't read about it in a log. You open the computer at the moment you want, type in it, and try what would have happened next.

![An attacker went from the website to the database, copied the payments and hid the copy. Rewind found it on the saved disk](docs/hidden-file.png)

## Judging this? Look at these three

| | What happened | |
| --- | --- | --- |
| **A real attack over the internet** | One of us attacked it from his own laptop. All 12 moments were saved. Both times his program tried to get out, it was stopped. The payments he deleted were back, in a live copy of the company, in **549 ms** | [The attack](docs/proof.md#attacked-over-the-internet) |
| **Three computers saved at one instant** | A website, a database and a backup are saved together while payments run between them. In **5 of 5** copies all three agreed. Saved one after another instead, they did not | [The company](docs/proof.md#the-company) |
| **A program that deleted its own file** | Nothing on the disk shows it. Rewind found it in the saved memory in **0.7 s**, with the stolen data it was holding | [How](docs/how-it-works.md#search-the-memory) |

`./rewind prove` checks all the claims about copies on real machines, and fails if one is not true: **30 of 30** on our server. [What it checks](docs/proof.md)

## Follow one attack

1. **The attacker signs in** over SSH and lands on `pay-prod-01`. It is their own copy, ready in about a tenth of a second.
2. **They look around, steal, and hide things.** After each command, Rewind saves the whole computer. They can go on from the website to the database, and all three computers are saved together.
3. **Nothing gets out.** A small program on the server, outside the attacker's computer, stops every packet and writes down where it was going.
4. **You open the timeline** and choose a moment. Then you can:

| | |
| --- | --- |
| **Open it** | The computer runs again from that moment, with a terminal |
| **Ask every moment** | Run one command in all the saved moments, and see when the answer changed |
| **Check the disk** | See each file that was added, changed or removed, and which ones the attacker hid |
| **Search the memory** | Find programs that left no file, or any word a program still holds |
| **What if?** | Run the same command in two copies of one moment, one with a pretend internet and one without |

*What if?* is how you catch a program that is pretending. Ours says `Already up to date.` when it is offline. Give it a pretend internet, and it sends out the customer list:

![The same program run in two copies of one moment. With no internet it says it is up to date. With a pretend internet it sends the customer list out](docs/what-if.png)

## What it does with virtax

- **Forks and saves of running machines.** Each attacker, each reopened moment and each side of *What if?* is a fork. An attack of a hundred commands is a hundred saves of one machine, and any of them opens again.
- **Several machines at one instant.** virtax saves one machine at a time. Rewind pauses a company of three, saves them and lets them go on together, on a network of their own.
- **A guest service.** `./rewind service` makes our memory and disk tools a part of virtax, so they go into a copy from outside. No command is run in the attacker's computer to put them there.
- **An eBPF guard in front of virtax's own.** Both sit on the machine's network card on the server. Ours goes first, and tells what was tried.
- **The kernel read from the server.** Rewind compares the kernel in a copy's memory with that of the first save, 31 MB in about 80 ms, and nothing in the copy runs for it. A function we hooked on purpose was found and named.

virtax itself is not changed. [How each part works](docs/how-it-works.md)

## Run it

You need a Linux server with virtax 0.1.25 on it (x86-64, `/dev/kvm`, kernel 6.17 or later), Node.js 22 or later, and `sudo` without a password.

```sh
sudo apt install clang gcc libbpf-dev libelf-dev zlib1g-dev linux-tools-generic
git clone https://github.com/helenn-szn/Rewind && cd Rewind
export VIRTAX_API=<your control node> VIRTAX_API_KEY=<your key>
./rewind up company
```

The first start prepares the computers, which takes a few minutes. Then it prints how to be the attacker, how to reach the screen from your laptop, and the link to it. (On a boxd machine, run `sudo apt install linux-headers-$(uname -r)` first.)

**Try it as the attacker:** `ssh -p 2222 root@127.0.0.1`, password `admin`. Paste [`demo/updater.py`](demo/updater.py) into `/tmp/updater.py`. Then choose that step on the screen, press *What if?*, and run `python3 /tmp/updater.py`. It is harmless, and only knows made-up addresses.

<details>
<summary><b>All the commands</b></summary>

| Command | |
| --- | --- |
| `./rewind up` | Set the trap, with one computer for each attacker |
| `./rewind up company` | The same, with a company of three |
| `./rewind up company guest` | For one person you invite over the internet: a strong password made for them, two at most at once, shut after 30 minutes |
| `./rewind prove` | Prove that copies are the same, separate, shut in, and leave nothing behind |
| `./rewind company` | Prove that three computers can be saved at one instant and go on together |
| `./rewind company new 5` | Make the company from nothing, five times |
| `./rewind service` | Make the memory and disk tools a guest service of virtax. `service remove` takes it back |
| `./rewind bench 20` | Measure it with 20 guarded copies at once |
| `./rewind list` | List the saved moments |
| `./rewind open 1 3` | Open attacker 1's computer at moment 3, in this terminal |
| `./rewind fresh` | Remove the saves of all attacks so far, and begin again with attacker 1 |
| `./rewind clean --saves` | Remove every machine and save Rewind made |

`npm test` needs no server. It runs the same code against virtax's pretend control plane, and against machines that are broken on purpose.

</details>

## How fast

| On one server with 16 vCPU and 32 GB | |
| --- | --- |
| A private copy, running | 76 to 96 ms |
| Saving a running machine | 43 to 97 ms |
| Going back to an old moment, ready to use | 104 to 149 ms |
| A whole company of three, back alive | 571 to 610 ms |
| Memory each of 20 copies really took | about 22 MiB, of 1 GiB |

[All the measurements](docs/proof.md#measured)

## What it does not do

- It is a prototype, and only we have attacked it. Do not open it to strangers.
- It saves after each command, so what happens between two saves is seen in the later one, not second by second.
- A careful attacker may notice they are in a virtual machine.
- What you see under *What if?* is read inside the copy, so an attacker who prepared for it could mislead it. *Check the disk* and *Search the memory* use tools of our own.
- Saves take room and are kept until you remove them. Rewind warns before it runs out.

[The rest of the limits](docs/limits.md)

## What is new

Giving each attacker a copy of their own has been studied before, and [Timescope](https://eudl.eu/doi/10.1007/978-3-642-31909-9_12) (Srinivasan and Jiang, 2012) replayed attacks on a honeypot. Its authors named going live from a past moment, and "what-if" changes, as future work. Rewind does both, on forks of running machines, and for several computers at once.

All of the code here was written during the hackathon, from 28 December 2026, by team Spiral. It uses `virtax`, `ssh2`, `ws`, `xterm.js`, `libbpf` and the Geist typeface.

## Licence

[MIT](LICENSE). The eBPF programs, `guard/guard.bpf.c` and `test/server/guard.bpf.c`, are [GPL-2.0](LICENSE-GPL-2.0), as the kernel functions they use ask for. Geist, in `web/fonts`, has its own [open licence](web/fonts/LICENSE).
