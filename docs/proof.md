# Proof

[Back to the front page](../README.md)

Everything here was run on one boxd machine: 16 vCPU, 32 GB, itself a virtual machine, with virtax 0.1.25.

## `rewind prove`

`./rewind prove` runs on real machines and exits with an error if any check fails:

1. Five copies of one moment run at once. Each goes on with the same process, a secret that was only ever in memory, and an open file that was already deleted. A search of the save's memory must find that secret in that process, and what was in the deleted file.
2. Each copy changes its memory and disk. No other copy sees it, nor does the save. A copy of the save's disk made before the first machine wrote on, and one made after, must hold the same files, while the next save has the new one.
3. Two machines on one network reach each other, which shows the test works. A copy on its own network reaches neither them nor the internet, first with virtax alone and then with the guard, which must also have told of every try. All five copies also try each other, 20 ways.
4. A machine is told to switch off while a save of it is under way. The save must be whole or not there.
5. One machine is saved 100 times, past virtax's 64 layers, and an old, a middle and the newest save are opened again.
6. An attacker hides a file by swapping `ls` for one that leaves it out. On their computer it is not listed. A clean machine must find it on the saved disk, with what it says, and mark it as hidden.
7. A program with something to send tries to reach an address. The machine must be saved while it tries, with the program in the save and what it was to send in its memory. A save made after it has ended must not have it.
8. A copy that no one touched must have the kernel of the first save, byte for byte. Root in it must fail to load a module, start another kernel, or undo either lock. A program that its kernel was made to forget must be found in its bare memory, and no other. After a function of its kernel is hooked and the machine saved, the save must be found out, with the function named.
9. Every machine, disk, network and save it made must be gone.

On our boxd machine, 1 January 2027: **36 of 36 passed** ([log](evidence/prove.txt)), with the guest service in use.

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
| 100 saves in a row | None refused. Median of the first ten 36 ms, of the last ten 40 ms, slowest 50 ms. The slowest in any of our runs was 168 ms |
| Moments 1, 51 and 100, opened again | Each as it was |
| A hidden file | Not listed on the attacker's computer. Found on the saved disk with its contents, and marked as hidden. The whole check took 8.9 s |
| A program that tries to get out | The machine stood still 9 ms after the guard told of it. The program was in the save, and what it was to send was in its memory |
| A save made after that program had ended | Holds no such program |
| The kernel of a copy no one touched | The same as in the first save, 31 MB compared in 109 ms |
| All the memory of that copy, read from the server | Shows the program its kernel tells of, and no other. 1,024 MiB in 1.3 s |
| A kernel made to forget a program | It no longer told of it, and its code was the same to the last byte |
| That program, looked for in the bare memory | Found, with its command, and that its file was deleted |
| Root tries a module, another kernel, and to undo either lock | All four refused |
| One kernel function hooked on purpose | Found in the save, with its name: `vfs_read` |
| Left behind | Nothing: 30 machines, 109 saves, 29 networks and 146 disks made and removed |

`npm test` runs the same checks against machines that are broken on purpose, to see them fail.

## The company

`./rewind company` tries it on real machines. On our boxd machine, 1 January 2027: **10 of 10 passed** ([log](evidence/company.txt)).

| Check | What we saw |
| --- | --- |
| Five saves while payments went on | Held still for 67 to 81 ms. No payment lost |
| Five copies of the company | In each, the three agreed and payments went on. 569 to 646 ms for three machines |
| The same, saved one after another (the control) | Torn: the database had confirmed payment 27,781 and had only 27,381 |
| One company reaching another | Timed out |
| Going from the website to the database | Let through and told. From there the internet was still stopped, and told |
| A file left on the database, then deleted | There again in the rewound company |

Each attacker then takes three machines, so our server holds about nine at once.

On 31 December the first making of the company, which is done once and then kept, failed two times out of three before it worked: the database never reached the backup. Rewind now writes the computers' address lists in one step, checks them, and tries again. `./rewind company new 5` makes a company from nothing five times and counts what does not work at the first try: on 1 January 2027 **all 5 worked at the first try**, in 12 s each ([log](evidence/company-new.txt)).

## A hundred times

`./rewind rounds 100` plays the whole attack of our demo again and again, each time in a company of its own. Each round hides a word of its own in the payments, so nothing left from another round can pass for it. This is the run of the evening of 1 January 2027, with the version of that evening.

| Asked in every round | |
| --- | --- |
| Nothing got out | 100 of 100 |
| The company was saved while the program still tried | 100 of 100 |
| The stolen payments were found in memory, in a program whose file was deleted | 100 of 100 |
| The deleted payments were back, in a company whose payments go on | 100 of 100 |
| Nothing was left behind | 100 of 100 |
| From the guard's word until all three stood still: middle, slowest | 13 ms, 23 ms |
| A whole company back: middle, slowest | 611 ms, 679 ms |

It took 32 minutes. [The log](evidence/rounds-100.txt) is as it was printed.

**This was the second hundred. In the first, earlier that evening, 99 of 100 held.** Round 37 was cut short after 5 s: one of its computers had been stopped and removed while the round was at work with it, so four of the five questions were never answered in it. We have not proved by what. The likely cause is our own: starting or stopping the trap in another window cleared away every machine of Rewind on the server, and did not ask whether another command was using them. Only one such command can run at a time now, and a round that is cut short tells how each of its computers ended. Then we ran the hundred above. That it held fits the cause, and does not prove it. [The first log](evidence/rounds-100-first.txt) is as it was printed too.

## Which step

`./rewind causes` takes ten small attacks on the made-up company. We wrote them, so we know which steps each of them needs. They hold steps that only look around, one that is undone later, a script that is written first and run later, a way through two computers, and two ways to the same end.

On 2 January 2027 all ten were judged right, 39 of 39 steps, in 76 replays. [The log](evidence/causes.txt).

- **The full attack is played first and last.** If what you ask about does not happen both times, no step is judged.
- **The answer has to be no before the attack begins.** Otherwise the question says nothing about the attack.
- **A step is called needed only if it fails to happen twice without it.** If the two replays differ, the screen says so and judges nothing.

Then we asked it about an attack by one of us, the one in the video: which steps were needed to delete the payments? 2 of 9, `ssh pay-db-01` and `rm /srv/database/payments.csv`, in 13 replays and 112 s.

With this added, on the same morning, [`prove`](evidence/prove-2-january.txt) passed 36 of 36 again, [`company`](evidence/company-2-january.txt) passed 10 of 10, and [the whole attack](evidence/rounds-5-2-january.txt) held in 5 rounds of 5.

## Attacked over the internet

On 31 December 2026 one of us attacked it from his own laptop, over the internet, with `./rewind up company guest` and a raw port of boxd in front of it. Twelve moments of the whole company were saved in eight minutes. His program's two tries to get out were stopped, though he himself was connected from outside all along. Afterwards, all 12 moments were asked in 2.8 s when the payments disappeared, the company was live again in 549 ms with the payments back, the file he hid was found on the saved disk in 7.9 s, and the program that had deleted its own file was found in memory in 0.7 s.

Our video shows a second attack, played the same way on 1 January 2027. That one has 11 moments.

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
