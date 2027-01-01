# What the tests printed

On our server, 1 January 2027, with virtax 0.1.25 on one boxd machine (16 vCPU, 32 GB).

- [prove.txt](prove.txt): `./rewind prove`, 36 of 36
- [company.txt](company.txt): `./rewind company`, 10 of 10
- [company-new.txt](company-new.txt): `./rewind company new 5`, the company made from nothing, five times of five
- [rounds-100.txt](rounds-100.txt): `./rewind rounds 100`, the whole attack of our demo 100 times, 99 of 100. What happened to round 37 is told in [the proof](../proof.md#two-hundred-times)
- [rounds-100-second.txt](rounds-100-second.txt): the same again after the fix, 100 of 100
