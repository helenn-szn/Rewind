# What Rewind does not do

[Back to the front page](../README.md)

- It is a prototype. We have only attacked it ourselves, once from another laptop over the internet, and the front door listens on `127.0.0.1` on purpose. Do not open it to strangers: `guest` is for one person you know.
- virtax keeps up to 64 memory layers for a machine. Past 32 it merges old ones in the background even while saves hold them. A very fast run of commands could outrun it. A save that fails is reported and recorded, not hidden.
- virtax counts a copy's full 1 GiB when it decides what fits, though a copy takes far less. So our 32 GB server holds just under 30 copies at once, and one more is refused.
- Every moment takes room in virtax's pool, and nothing is removed by itself. When only the pool's reserve is left, virtax has disks wait for room, and work on them waits too: we ran into this. `rewind up` now tells the room left and warns early.
- A careful attacker may notice they are in a virtual machine.
- The files and programs listed under *What if?* are read inside the copy, so an attacker who prepared for that could mislead them. *Check the disk* does not trust the copy's own tools, and compares its kernel. It covers the disk only: `/tmp` and `/run` are in memory. The commands, saves and stopped traffic are recorded outside.
- Reading the bare memory finds programs, not every other thing a kernel could hide, such as a connection or an open file. An attacker who forges what a program looks like in memory could still mislead it.
- *Search the memory* finds words as they are written: not what is encrypted, nor what lies scattered over several places. It does not look in the files of `/tmp`.
- The pretend internet answers common TCP ports and DNS. It can name the site a TLS connection asks for, but cannot read it.
- It goes back to saved moments, after each command and at each try to get out, not to any instant between them. Replaying a machine exactly needs a processor counter that counts a guest's branches without error. We measured the three that fit: on our server, itself a virtual machine, none does. The closest gave 10,006,321 to 10,009,891 where 10,000,000 was right. [The test](https://github.com/helenn-szn/Rewind/blob/replay/replay/first.c)
- A command is saved when its prompt is back. One that runs for longer than 15 s is saved as it runs, and again when it ends. Several commands pasted at once run one after another without waiting for us, so their saves may show what the later ones did too.
- *Which step?* plays typed commands again, not keys pressed inside a program, and without the attacker's pauses. An attack that does not end the same way when played in full is not judged. Where there were two ways to the same end, no single step is needed, and it says so.
- Tested with virtax 0.1.25.
