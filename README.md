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

## Projects

`-save` keeps your corrections in one project file, `<file>.holodec`:

```
build/holodec.exe fw.hex -noreturn=0x106 -save   # writes fw.hex.holodec
build/holodec.exe fw.hex                         # reads it
build/holodec.exe fw.hex.holodec                 # the same, without fw.hex
```

It also keeps `-device`, `-pc3`, `-rampz`, `-eind`, `-no-isa-check`, `-no-default-entry` and `-no-guess`
for the next run. Giving `-device` again, even the same one, replaces the saved device and drops the
saved `-pc3`, `-rampz`, `-eind` and `-no-isa-check`.

It is a zip file with the binary in it, so **whoever gets the project gets the firmware**. Saved facts
are addresses, so another build of the binary is refused; `-replace-binary` uses it anyway, and with
`-save` puts it in the place of the old one. The older `<file>.holodec.json` is still read. The first
`-save` makes a project from it and leaves it as it is.

## License

See [LICENSE](LICENSE).
