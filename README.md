# gtirb-compare

Memory-bounded semantic comparison of two GTIRB files. The executable loads
one IR at a time with CFG edges disabled, writes sorted semantic records to
bounded temporary chunks, releases the IR, and only then loads the other file.

It compares symbols, code/data blocks (including SHA-1 of initialized bytes),
symbolic expressions, and coalesced VA labels. Exit code 0 means equal, 2 means
semantic differences, and 1 means an operational error.

```powershell
gtirb-compare.exe generated.gtirb reference.gtirb --no-report
```

Use `--ignore-names` when synthetic symbol spelling is not part of the
contract. In this mode symbols are compared as a set of address, referent
address, size, `AtEnd`, and code/data/proxy type tuples; aliases and alias
multiplicity are ignored. Symbolic expressions retain their expression kind
and attributes, but resolved symbol names are replaced by the numeric value of
the expression.
Addresses come from each symbol's real referent (including `AtEnd`) or integral
value. Address-looking names such as `PD_<RVA>` and `FUN_<VA>` are never trusted
as substitutes for that referent.
Blocks remain byte-, address-, size-, and type-exact.
