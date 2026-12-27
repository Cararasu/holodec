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
L3  SSA       SSA construction, signatures, optimisation           (started)
L4  AST       leaving SSA, control-flow structuring                (planned)
L5  output    readable pseudo-C                                    (planned)
```

Status: layers 0 to 2 work for classic AVR. The command line tool prints the basic blocks with
the functions they belong to, which functions never return, tail calls and code shared between
functions; `-functions` adds one line per function, `-ssa` every function in SSA form (the start of
layer 3), `-facts` every fact with its source. See
[`src/README.md`](src/README.md) for the code layout and how the semantics are tested, and
[`ROADMAP.md`](ROADMAP.md) for the plan.

## Build

Requires Odin `dev-2026-12a`. Older releases do not compile it.

```
odin build src -out:build/holodec.exe -vet -strict-style
odin test tests -vet -strict-style
build/holodec.exe workingdir/fibrec.hex -ir
build/holodec.exe workingdir/fibrec.elf -functions
build/holodec.exe workingdir/fibrec.hex -ssa
```

`build.bat` on Windows and `./build.sh` on Linux build this program and the website below.

## Website

`holodec-web` is a second program that shows the results in the browser: the functions with a search, the
instructions of one of them or of the whole program, with links to where each block goes, and beside them who
calls it, what it calls, and the facts with their source.

```
odin build holodec-web -out:build/holodec-web.exe -vet -strict-style
build/holodec-web.exe fw.hex                     # or a project: fw.hex.holodec
```

`web fw.hex` on Windows (`.\web fw.hex` in PowerShell) and `./web.sh fw.hex` on Linux do both in one go.

It prints the address to open, usually http://127.0.0.1:8017/, and runs until Ctrl-C. If port 8017 is taken
it picks a free one; `-port=N` picks one yourself. The options about the device, the entries and the facts
are those of `holodec`. Corrections are saved with `holodec`, also while it runs, as it loads a project again that
has changed. After a new build of the firmware itself start it again.

The program writes one thing only: where the blocks of a function's graph are, and that only into a project that
exists already. It never makes a file. Without a project the positions are gone when it ends;
`holodec fw.hex -save` makes one, also while it runs.

In the page the arrow keys move through the list of functions and through the instructions. "IR" shows what each
instruction does. The address of the page always says where you are, so bookmarks and going back work. "Whole
program" is the listing that `holodec` prints, with the data about the device, the memory and the warnings.

"Graph" draws the blocks of a function with lines to where they go: blue if the condition holds, orange if not, grey
always. Drag a block to put it somewhere else (with a finger or a pen by its heading), or go to its heading with Tab
and use the arrow keys, with Shift for small steps. Dragging the background scrolls. A project keeps where you have put
the blocks; "Reset layout" puts them back. If two pages move blocks of the same function, the last one wins: it saves
where all blocks of the function are on that page. Blocks that are gone because of a new fact are where you had put them if
you take the fact back, unless you have used "Reset layout" meanwhile.

"SSA" shows a function in SSA form, as `holodec -ssa` prints it: every value has a name of its own. Click on a name to
mark where the value is defined and used; beside the code is what is known about it. With the keyboard the arrow keys
left and right go to the names in a line, and Enter marks. Escape takes the mark away. "Complete" also shows what the
short text leaves out, such as flags that nothing uses. The text is still long, as nothing is simplified yet.

There are two kinds of blocks. The page of a function shows the function's own: they end only where this function
jumps. The blocks of the whole program are also split where any other function jumps in, so there can be more of them
for the same code. `vfprintf` in `workingdir/fibrec.elf` has 2 of its own, and 3 in the whole program.

It can be reached only from the same computer, and refuses requests that come from other websites. **Other
users and programs on this computer can open it, too,** see the firmware as long as it runs, and move blocks.

## JSON

`-json=FILE` also writes the results as JSON, for other programs: functions, blocks, calls, instructions,
facts and symbols, with `-ir` the lifted IR, too. `-json=-` prints it instead of the listing.

```
build/holodec.exe workingdir/fibrec.elf -json=fibrec.json
```

If the file exists, it is replaced only if it is such an export. In Windows PowerShell use the file and not
`-json=-` with `>`, which would write UTF-16. The fields are described in
[`src/README.md`](src/README.md#json-export); until phase 7 of the roadmap they may still change, and
`holodec_export` is the version of the format. The JSON of `-export` is something else: the saved decisions.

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

### Looking at saved decisions and undoing them

```
build/holodec.exe -decisions fw.hex.holodec      # one line each, with the flag that removes it
build/holodec.exe fw.hex -forget=0x106 -save     # removes all facts on that address
build/holodec.exe fw.hex -forget=all -save
build/holodec.exe fw.hex -export=fw.json         # facts, suppressions and disabled sources as JSON
build/holodec.exe fw.hex -import=fw.json -save   # replaces the ones in the project
```

`-export` does not write over a file, nor to a name that would be read as the project or that a save
uses. The JSON has neither the firmware nor the device in it.

### Projects in git

Git cannot compare zip files, but it can compare what `-decisions` prints. In `.gitattributes`:

```
*.holodec diff=holodec
```

and once in every clone, with `holodec` in the `PATH` (or its full path):

```
git config diff.holodec.textconv "holodec -decisions"
```

Then `git diff`, `git log -p` and `git show` list the changed decisions. (A change of the binary alone shows
no lines. If one of the projects is damaged or was made by a newer holodec, `git diff` stops there with
"unable to read files to diff"; `git diff --no-textconv` then names the changed files.)

If two branches have changed a project, export the three versions, merge the text and import it (in Git
Bash on Windows, as `>` in Windows PowerShell damages a binary file):

```
git show :1:fw.hex.holodec > base.holodec        # :2: is ours, :3: is theirs
holodec base.holodec -export=base.json           # the same for ours and theirs
git merge-file ours.json base.json theirs.json
holodec fw.hex.holodec -import=ours.json -save   # fw.hex.holodec is still our version
git add fw.hex.holodec
```

Device and options are not in the JSON: compare the output of `-decisions` for these.

## Library

All the work is done by a library that other Odin programs can use: package `session` in
[`src/session/`](src/session/) opens a binary or a project, changes facts, updates the results and
saves. It returns its errors, never prints and never ends the process. `holodec.exe` is a thin program on
top of it, and `holodec-web.exe` is another. An example and the rules are in
[`src/README.md`](src/README.md#session-library).

## License

See [LICENSE](LICENSE).
