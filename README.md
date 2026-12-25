# holodec

An open-source decompiler aimed at accuracy: every transformation should be checkable by
executing the program before and after it, and every assumption should be visible and
revocable.

This is a rewrite in [Odin](https://odin-lang.org) of the decompiler from my master thesis
*Multi-architecture Binary Decompilation* (TU Wien, 2019). The thesis code is kept in
[`legacy/`](legacy/).

## Design

The decompiler is built in layers. A layer never changes the ones below it; facts found later
(a jump table, a function signature, a user's correction) are stored with their source and
cause only the dependent layers above to be rebuilt.

```
L0  loader    file -> memory map, entry points, symbols
L1  blocks    instructions decoded and lifted once into a flat IR, basic blocks
L2  functions blocks grouped into functions, call graph
L3  SSA       SSA construction, signatures, optimisation           (planned)
L4  AST       leaving SSA, control-flow structuring                (planned)
L5  output    readable pseudo-C                                    (planned)
```

Status: layers 0 to 2 work for classic AVR. The command line tool prints the basic blocks with
the functions they belong to, which functions never return, tail calls and code shared between
functions; `-functions` adds one line per function, `-facts` every fact with its source. See
[`src/README.md`](src/README.md) for the code layout and how the semantics are tested, and
[`ROADMAP.md`](ROADMAP.md) for the plan.

## Build

Requires Odin `dev-2026-12a`. Older releases do not compile it.

```
odin build src -out:build/holodec.exe -vet -strict-style
odin test tests -vet -strict-style
build/holodec.exe workingdir/fibrec.hex -ir
build/holodec.exe workingdir/fibrec.elf -functions
```

## License

See [LICENSE](LICENSE).
