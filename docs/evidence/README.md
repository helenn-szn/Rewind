# What the tests printed

On our server, 1 January 2027 where no other day is given, with virtax 0.1.25 on one boxd machine (16 vCPU, 32 GB).

- [prove.txt](prove.txt): `./rewind prove`, 36 of 36
- [company.txt](company.txt): `./rewind company`, 10 of 10
- [company-new.txt](company-new.txt): `./rewind company new 5`, the company made from nothing, five times of five
- [rounds-100.txt](rounds-100.txt): `./rewind rounds 100`, the whole attack of our demo 100 times, 100 of 100
- [rounds-100-first.txt](rounds-100-first.txt): the hundred before that, 99 of 100. What happened to round 37 is told in [the proof](../proof.md#a-hundred-times)
- [causes.txt](causes.txt): `./rewind causes`, on 2 January 2027, which step an attack could not do without, 10 of 10 attacks judged right
- The older tests once more on 2 January 2027, with *Which step?* added: [prove-2-january.txt](prove-2-january.txt), 36 of 36, [company-2-january.txt](company-2-january.txt), 10 of 10, and [rounds-5-2-january.txt](rounds-5-2-january.txt), 5 of 5
