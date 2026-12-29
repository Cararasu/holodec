# holodec (Odin rewrite)

Layered decompiler. Layers 0 to 2 exist for classic AVR; layer 2 is the fact store and function
composition. Of layer 3 there is the construction of the SSA form, which `-ssa` prints, the website shows, and in
which the targets of jump tables are found, and its validator and interpreter, which only the tests use yet.

```
L0  loader   file -> memory map, entry points, symbols                 (Intel HEX, ELF32)
L1  blocks   (addr) -> decoded instruction + flat lifted IR, cached;
             recursive discovery of basic blocks from that IR and the facts
    ir       the flat IR, its builder, validator, printer and interpreter
    avr      AVR decoder, lifter, register file and device profiles
L2  facts    sourced facts (entries, no-return, jump targets, ...): conflict
             rule, read sets, project file
    functions  functions composed from blocks and facts: own CFG, calls,
             tail calls, shared code, call graph, proven no-return functions,
             entries guessed from tail calls
    project  the project file: one zip with the binary, the decisions and a
             manifest; imports no other package of holodec
    session  the library for programs built on holodec: open, change facts,
             update, save
    export   what a session has found as JSON; only reads a session, but
             for its cache of SSA forms
    strict_json  reads JSON of a known form token by token, for input that others
             can write
    web      the website: requests and answers as plain data, and the server that
             carries them
L3  ssa      one function in SSA form: values, places in the program, printer,
             validator, interpreter
    tables   where a computed jump goes, found on the SSA form (tables.odin), what
             limits a table (limits.odin), whether somebody has chosen its end
             (chosen_end.odin), what has been calculated already (done.odin), and
             the loop that makes facts of that for layer 2 (update.odin)
    simplify makes a form shorter that does the same in every run: what applies
             rules (engine.odin), and the rules (rules.odin, equal.odin, chain.odin,
             phis.odin, compare.odin). Only the tests use it so far
L3+          signatures, AST: not written yet
```

`src/main.odin` is `holodec.exe`, the command line tool on top of `session`. It parses the
arguments, prints and picks the exit code. `holodec-web/main.odin` is `holodec-web.exe`, the same for the
website; it is not below `src`, as the packages in the folders there are the library:
they never print and never end the process (`library_does_not_print_or_exit` in
`tests/session_test.odin`). The one exception is a failed `assert`, which is a bug in holodec.

## Build and test

```
odin build src -out:build/holodec.exe -vet -strict-style
odin build holodec-web -out:build/holodec-web.exe -vet -strict-style
odin test tests -vet -strict-style

build/holodec.exe workingdir/fibrec.hex -ir
build/holodec.exe workingdir/fibrec.elf -functions
build/holodec.exe workingdir/fibrec.hex -ssa
```

`holodec.exe <file> [options]`: the file is Intel HEX or AVR ELF, told apart by content, not by
name (in `workingdir/`, `fibrec` is an i386 ELF and `media` a raw image). With no arguments it
prints the options (see below).

## Layer 0: input files

* Format by content (`loader.detect_format`): ELF by its magic, Intel HEX by a `:` after an
  optional UTF-8 BOM and whitespace. Anything else, such as a raw flash image, is an
  "unknown format" error.
* ELF: only 32-bit little-endian `ET_EXEC`/`ET_DYN` with `e_machine` 83 (or the old 0x1059).
  Parsing is bounds-checked and returns `Elf_Error`, never panics; an ELF32 for another
  machine reports its `e_machine`. The raw `e_machine` and `e_flags` are kept in `Binary.elf`
  and printed; decoding `e_flags` into a device is left to the device profiles.
* Program headers (`PT_LOAD`) decide memory; section headers are only metadata, so a file
  without them still loads. The loader is arch-neutral: `avr/elf.odin` maps flash
  `[0, 0x800000)` to `pmem` and `[0x800000, 0x810000)` to `dmem`.
* `.data` is placed twice: at its load address in flash (what the chip holds and what
  `__do_copy_data` reads with `lpm`) and at its RAM address in `dmem`, followed by the zeroed
  `.bss`. **`dmem` segments are an initial image of RAM after the C runtime init, not
  constants**: no pass may fold reads from them. They let single functions run without the
  startup code.
* Segments outside both windows (EEPROM 0x810000, fuses, lock bits, signature) are skipped and
  printed as `; skipped segment at ...`; a loaded segment whose load copy maps nowhere keeps
  its RAM copy and prints `; skipped load copy at physical ...`. Loaded segments that overlap
  in one space are an error.
* Entries: the format's entry points (ELF `e_entry` when it maps to code, a HEX start record
  03/05); only when there are none is 0, the reset vector, added
  (`facts.add_default_entry`). `-no-default-entry` drops that 0 but not the vector table;
  `-entry=` and the vector table are added in any case
  (facts can still remove them: `-noentry=`, `-no-heuristic`, a project file). With no
  entries at all holodec exits with "no entry points; give -entry=ADDR".
* Symbols from `.symtab` go to `Binary.symbols` with size, kind (`Function`, `Object`, `Other`
  for untyped labels such as avr-libc's asm routines) and binding. Unnamed, ABS, common and
  undefined symbols, all other types (section, file, TLS, ...) and values outside both
  windows are dropped. In the output a block start with a symbol gets its name (one per
  address: `Function`, `Object`, `Other`, then sized, then global, then the earlier one in
  `.symtab`), and a header line counts how many function symbols discovery found as
  entries. Function symbols (`kind == .Function`) also seed discovery, as `Binary_Metadata`
  `Function_Entry` facts with their name and size (see "Facts"); `Object` and `Other`
  symbols only label the output. Symbols can share one long name, so all their names
  together may have 1 MiB and twice the size of the string table (`NAMES_BASE`). The same holds for the
  names of the sections.
* Known limitation: ELFs linked without a vector table whose `e_entry` is 0 although data is
  there (`notes.elf`, `prime.elf` start with the PROGMEM table `__c.2224`) decode that data as
  code and stop at "could not lift 0x000a". holodec follows `e_entry` as given; the functions
  themselves are found from their symbols (all 26 in `notes.elf`), and `-noentry=0` drops the
  bogus seed.

`holodec.exe` with no arguments prints the options: `-ir`, `-functions`, `-ssa`, `-ssa=all`, `-device=NAME`, `-no-isa-check`,
`-pc3`, `-rampz`, `-eind` and `-no-default-entry`, and the fact
flags `-entry=ADDR`, `-noentry=ADDR`, `-noreturn=ADDR`, `-returns=ADDR`, `-no-heuristic`,
`-no-guess`, `-no-proven`, `-facts`, `-project=FILE`, `-save`, `-replace-binary`, and for saved decisions
`-decisions`, `-forget=WHAT`, `-import=FILE` and `-export=FILE`, and `-json=FILE` for the results. User facts are read
from the project `<file>.holodec` if it exists and written there (or to `-project=FILE`) only with
`-save`, together with the device, its overrides, `-no-default-entry` and `-no-guess`. The input can
be a project itself, see "Session library".
`-device` takes a device (`atmega328p`) or a generic core (`avr5`), case-insensitive; an unknown
name exits 2 and lists the known ones.
The inputs are checked in the order project file, input file, device, and only the first error is
printed. The exit code is 2 for a bad option, no input file given, two input files, `-project=`, `-import=`
`-export=` or `-json=` given twice, the same file for the last two, `-json=-` with `-functions`, `-ssa` or `-facts`,
another word than `all` in `-ssa=`, two projects (one as the input and one with `-project`),
`-replace-binary` without a binary, an unknown name in `-forget=`, another option
beside `-decisions`, an unknown `-device`, an ELF for a
core that is not supported (avrtiny, where no other argument helps) and no entry points, and 1 for
any other error, also for an unknown device in a project.
`-pc3`, `-rampz` and `-eind` override the chosen profile. When a device is known, the second
output line says which one: `; device atmega328p (avr5, from -device)`, plus any overrides. Instead
of `-device` it can say `ELF` or `project file`. Overrides from another place than the device are
listed on their own: `; device avr5 (avr5, from ELF; overrides -eind; overrides from project file
-pc3)`. If only overrides are saved, the line is there without a device, too:
`; device unknown (no device data, from project file; overrides -pc3)`.

## AVR device profiles

`avr/devices.json` (embedded at build time) holds 7 devices (atmega8, atmega16, atmega328p,
atmega32u4, atmega128, atmega2560, attiny85) and one generic profile per core (avr1 ..
avr6, xmega2 .. xmega7). Its `about` text and each entry's `source` say where the values
come from:

* device values were checked against the avr-libc 2.0.0 headers (`FLASHEND`, `RAMSTART`,
  `RAMEND`, `_VECTORS_SIZE`, SFR addresses), the core against avr-libc's `lib/<core>/`
  directories; xmega3 against avr-libc 2.2.1;
* a generic profile covers every avr-libc device of its core: flash and `io_end` are an
  upper bound, the special registers are the intersection, so a generic profile never turns
  a peripheral access into a register access. Exceptions, because code built for the core
  uses them: SPH on avr2/avr25, RAMPZ on avr31.

The profile is chosen by `avr.resolve_config`: `-device`, or else the device saved in the project,
wins over the ELF `e_flags` core, and with neither there is no device data (`UNKNOWN_PROFILE`, the
classic layout). An avrtiny ELF is fatal, even with a device; an unknown `e_flags` number warns and
falls back to no device data. `session.open` passes the `e_flags` for ELF input only; a HEX file gives
no core.

From the profile come:

* the I/O map and return-address size (see the modelling assumptions below);
* the memory regions (`avr.memory_regions`): register alias, I/O, extended I/O and RAM in
  `dmem`. `arch.is_volatile` is true for I/O and for any address outside every region.
  avr1 has no RAM region, and `pmem` has no regions;
* the interrupt vectors (`avr.vector_table_entries`): the table is read only if address 0
  holds `jmp` or `rjmp`. With a vector count, slots 1 .. count-1 that hold `jmp`, `rjmp` or
  `reti` become `Binary_Metadata` entries, up to the reset target. `jmp` counts only in 4-byte
  slots (a `jmp` at 0 on a device with 2-byte slots means there is no table); `rjmp` counts
  in either size, because linker relaxation shortens vectors. Without a vector count
  (generic cores, unknown device) the old "jumps before the reset target" heuristic runs
  and gives `Heuristic` entries. Vector tables moved to the boot section (IVSEL) are not
  handled;
* the core check (`avr/isa.odin`): when the device is known, `frontend_lift` rejects an
  instruction the core lacks as unliftable, with the reason (`; not in core avr4
  (atmega8)`). `elpm` also needs RAMPZ and `eijmp`/`eicall` need EIND in the profile. The
  check is off without a device, and `-no-isa-check` turns it off.

The core check accepts an instruction form if some real hardware of the class has it:
avr-as accepts it for a real device of that core, or the profile's registers make it valid.
That holds even where GCC never emits the form or avr-as rejects it for the specific device.
This is a deliberate choice: the check is there to catch data decoded as code, not to
reject code that other hardware runs. So `lpm Rd, Z` is allowed on avr1/2/3/31, `elpm Rd, Z`
on avr31, every XMEGA class (xmega2 and xmega3 included) has every core feature, `des` is
allowed on xmega3, and `elpm`/`eijmp`/`eicall` are allowed on atmega32u4 because its header
defines RAMPZ and EIND.

The output says why each function is one, e.g.
`function_0000:    ; entry (Binary_Metadata: reset vector) (Call_Target)`: the source and note
of the winning `Function_Entry` fact, then `(User: No_Return fact)` if the user named the
address with one (`-noreturn`, `-returns`), then `(Call_Target)` if a reachable call reaches the
address (a constant call to its own next instruction does not count, see "Rules for layer 1").
The first part is printed only when the winning fact says the address is an entry: a winning
"not an entry" (`-noentry`) removes the seed, also that of a `-noreturn` or `-returns`, so an address
that is still called shows only `(Call_Target)`. A block whose computed call has targets from a
`Call_Target` fact lists them on its edge line as `call 0x....`. What the output says about
functions beyond that is described at the end of "Functions".

## Rules for layer 1

* Lifting an instruction depends only on its bytes, its address and the frontend config.
  Nothing from analysis flows in, so the result can be cached and tested on its own.
* The flat IR names registers explicitly and is **not** SSA. Temporaries are local to one
  instruction. Flags are separate 1-bit registers.
* Flags are asked from the operation that sets them. `t0 = sub r24, r22, cf` takes the borrow in as a
  third operand, `carry t0, 8` is the carry or borrow out of its low 8 bits (`carry t0, 4` is AVR's H)
  and `overflow t0` its signed overflow. Both need a temporary that an `add` or `sub` of the same
  instruction made, which `ir.validate` checks; it does not matter if the inputs are overwritten by
  then. For the same reason a rewrite of such an `add` or `sub` in a later layer has to look at the
  `carry` and `overflow` that ask about it. `ir.write` lets the last operation write the register
  itself, so a copy is only there if the value is needed after the register changed.
* Control flow (block boundaries, call targets) is read from the lifted IR, not from the decoder.
  `Flow_Hint.Call` is only a hint; "a call returns to the next instruction" is recorded as an
  assumed edge (`Call_Return`). `flow_of` is a pure function of the lifted IR.
* Discovery is a function of the lifted IR plus facts read through a recorded read set (`Discovery.reads`):
  `Function_Entry` facts and `User` `No_Return` facts give the seeds, a `No_Return` fact on the callee drops a call's
  `Call_Return` edge, and `Jump_Targets` / `Call_Target` facts add jump edges and call targets to computed jumps and
  calls (and see the next point). `flow_in` applies the `No_Return`, `Jump_Targets` and `Call_Target` facts on top of
  `flow_of` (the seeds are added in `discover_facts`). It can be given assumed `No_Return` answers (`assumed`), for an
  analysis that derives them: these win over the facts, and nothing is read or recorded for them. Discovery passes none.
  The `Store` of lifted instructions is never modified, so a changed fact means rerunning discovery over the cached
  lifted instructions; only newly reached addresses are lifted.
* **A jump through shared code.** avr-gcc jumps to `__tablejump2__` for each switch, a few instructions with an `ijmp`
  at their end. A fact on that `ijmp` holds for everyone who comes there. So a `Jump_Targets` fact can also be on the
  constant jump that leads there (the **site**). `flow_in` then takes the constant jump as the computed one: its edges
  are the targets of the fact, the constant target is none, also if it is a known entry, and `Flow.through` and
  `Block.through` have the instructions that run in between.
  * `way_of` says which constant jumps can have such a fact. It knows no names and no bytes: from the target on every
    instruction has exactly one way on, up to a computed jump, in at most `MAX_WAY` (32) instructions. Further constant
    jumps can be on the way. A branch, a skip, a call or a return ends it, and the jump is an ordinary one. It depends
    only on the lifted code. On any other instruction such a fact has no effect.
  * Without a fact nothing changes: the constant jump has its one edge.
  * The code in between is no part of the block, and no part of a function because of that. Discovery goes there all the
    same, so it has blocks and is in the listing at its address.
* A **call to the next instruction** (a constant call whose target is its own address plus its
  size; avr-gcc reserves 2 or 3 bytes of stack with `rcall .+0`) is straight-line code: no
  function, no call, no `Call_Return` edge, no end of a block, and its target's `No_Return` is not
  read. The lifted IR and execution stay as they are, the return address is still pushed. It is
  an ordinary call only if the target is a function entry for another reason: a
  `Function_Entry` fact (guesses included), a `User` `No_Return` fact, or a call from elsewhere.
  `Function_Start.call_target` is not set by the call itself, so it never counts as a reason.
  Discovery decides after its traversal, since the same code is reached either way; the order
  does not matter. `flow_in` holds the rule and gets the known entries as a parameter
  (`flow_of` only sets `calls_next`). A computed call with such a target in a `Call_Target` fact
  stays a call. So does `rcall .+0` in the last word of flash, whose target wraps to 0.
  **Accepted risk:** a real function that is reached only this way (`rcall f` directly before
  `f`, and nothing else calls it) is not found without a symbol or `-entry`; its code is then
  part of the caller.
* An active `User` `No_Return` fact, "returns" or "does not return", names its address a function
  entry: the user calls it a function, and otherwise the fact would count only while something
  else makes the address an entry. A `User` "not an entry" fact on the address wins over that.
  `No_Return` facts of other sources never name an entry; they are derived for functions that
  are already known. `Function_Start` keeps every reason: `fact`, `no_return_fact` and
  `call_target`.
* `form_block` builds one block from a set of leaders (addresses where a block starts) given
  by its caller, so discovery and later layers with their own leaders share one definition of
  a block. `Block.unresolved` says which computed targets the facts do not fully give: after
  an unresolved jump control can be anywhere, an unresolved call is assumed to return.
* Overlapping instructions (a jump into the second word of a two-word instruction) are both
  kept, since the store is keyed by address. `Discovery.overlaps` lists each pair (outer start,
  inner start) and the output prints one line per pair. Blocks are not split for it, so when
  overlapping chains rejoin at an address that is not a block leader, the same instruction
  is in two blocks. Later layers that assume one instruction per byte must check the list.
* Every lifted instruction passes `ir.validate`. A frontend bug shows up as an unliftable
  instruction with the reason, not as wrong IR.

## Facts

Package `facts` holds statements about the program that analyses read instead of hard-coding
assumptions (ROADMAP guiding rules 2 and 3). It imports only `arch` and `loader`; `blocks`
and `functions` import it, never the other way. A fact is a key (kind plus subject: global, code
address, function or call site, plus a register or memory location for `Location_Value`), a
value, a source, a note saying where it came from, and an id. Kinds: `Function_Entry`,
`No_Return`, `Jump_Targets`, `Call_Target`, `Location_Value`, `Stack_Delta`; `Call_Contract`
is reserved for phase 4 and refused. Values can be negative ("not an entry", "returns"), so
a user can contradict a heuristic, not only switch it off. A fact never changes except for
its state; a new value is a new fact with a new id.

**Sources and conflicts.** Priority, lowest first: `Heuristic`, `Calling_Convention`,
`Binary_Metadata`, `Proven`, `User`. Among the active facts of enabled sources on one key the
highest source wins; within one source the first added wins (loaders add in file order, so
the result is deterministic). There is at most one active `User` fact per key: a new one
retracts the old. Losing, disabled and retracted facts stay in the store (a long session replaces the
whole store now and then, see "Session library"), so `-facts` can say
`Function_Entry 0x0004: User says not an entry (command line); overrides Heuristic entry
(vector table)`.

**Turning facts off.** `disable`/`enable` switch one user fact. For any other source they act
on the pair (key, source), as a suppression: heuristics and metadata are recomputed with new
ids on every run, so the pair is what can be saved and applied to facts added later.
`set_source_enabled` hides a whole source (`-no-heuristic`, `-no-proven`). `retract` is permanent, for
replaced user facts and producer output.

**Read sets and staleness.** Analyses read facts through `read`, `read_kind` and
`read_user_kind`, which record what they saw in a `Read_Set`; `is_stale` then says whether a
rerun could change the result. A point read records the winner id, 0 for "no fact" (adding the
first `No_Return` for a callee must dirty its caller). Ids name immutable values, so a losing
fact added under the winner does not dirty the reader. An enumeration (`read_kind`, how
discovery gets every entry) records a per-kind version, so any change to that kind dirties it:
coarse, but only whole-program artifacts enumerate. If the store's generation has not moved
since the last clean check, `is_stale` answers without looking at the reads. `read_user_kind`
enumerates only the `User` facts of a kind and records a version that only they bump, so
derived facts of that kind neither dirty the reader nor are refused. `peek`, `peek_kind`,
`winner`, `get` and `facts_of` record nothing and are for output, saving and the UI. An
analysis may use them only if it tracks the dependency itself: `Solution.fixed` in `functions`
keeps the answer it saw and compares it before the solution is used again, and an analysis
looks up its own facts this way, as `add_derived` refuses a key that was read.

**Derived facts.** `add_derived` adds a fact tagged with its producer and refuses
(`.Self_Dependency`) a key the producer read or a kind it enumerated, because the producer
would be stale the moment it finished. `retract_by_producer` clears a producer's old output.
There are three producers: `functions.update` derives `Proven` `No_Return` facts and
`Heuristic` `Function_Entry` facts for guessed entries (see "Functions"), and `tables.update`, which
calls it, `Jump_Targets` facts (see "Jump tables"). A session and holodec.exe call `tables.update`.

**What a result rests on.** A `Basis_Id` names a set of (key, source) pairs in a `Basis_Table`: the facts without which
the code alone does not give the result. 0 is the empty set. An assumption is always a fact, so it has a source and can
be switched off. The same set has the same id in one table; a `Store` and an `ssa.Function` have a table each, and
`basis_of(&to, basis_entries(&from, id))` takes a set over. `add_derived` takes a basis (`Fact.basis`) and refuses a
source stronger than `basis_source`, which is the weakest one in the set, but at most `Proven`, as a derived fact is
never the user's; it also refuses a basis with the fact's own key. A weaker source is fine. The basis only explains:
staleness is a matter of the read set, and bases are not saved. No analysis gives one yet, so 0 at a derived fact does
not mean that it needs no assumption; the note says that for jump tables.

**Binary metadata.** `add_symbols` turns each code-space function symbol (ELF `STT_FUNC`)
into a named, sized `Function_Entry` (`Binary_Metadata`, note "symbol"), `add_entry_points`
the file's entry points (note "entry point"), and `add_reset_vector` address 0 (note "reset
vector"). `add_default_entry` calls `add_reset_vector` only when the file gives no entry
point; function symbols do not count as one. `session.add_seeds` (`src/session/seeds.odin`)
adds them all, then the vector table; the symbols come first, so the named fact wins a tie.
Symbols seed discovery by default. The discovery-recall evaluation
(`discovery_recall_against_elf_symbols`, see "How the semantics are checked") measures
discovery against the symbols, so it calls `add_seeds` without `.Symbols`; that keeps the entry
points and the reset vector, which disabling all of `Binary_Metadata` would not. A new source
of entries is a new `Seed` value, so the evaluation uses it too; its note must also be allowed in
`recall_facts_without_symbols` (`tests/recall.odin`), or the evaluation fails.
Address lists from a frontend become facts through `add_entries`, with the source the frontend
gives: the vector table is `Binary_Metadata` when the device profile gives its slot count, and
`Heuristic` when it is guessed.

**Decisions as JSON.** `decisions.json` in a project (see "Session library"), or an old
`<file.hex>.holodec.json`, holds the user facts
(disabled ones marked `"disabled": true`), the suppressions and the disabled sources.
Everything else is recomputed from the binary. It is JSON with a version
(`"holodec_project": 1`) and one flat object per fact (`kind`, `subject`, `addr`, the value's
fields, an optional `note`), not Odin's union encoding, which drops the variant tag.
A `Location_Value` names its location with `reg` (by name), or with `space` (by name),
`loc_addr` and `loc_size`. Addresses and other 64-bit values are strings, written in hex and
read as hex or decimal as on the command line, so other JSON tools cannot round them. Output
is sorted by key: saving twice gives the same bytes. Loading is strict: an unknown name or
field, a missing field, a duplicate key, an integer out of range or a bad escape is an
error, naming the entry where there is one, and the store stays unchanged,
because a silent default would quietly change the analysis. More than 262144 values
(`PROJECT_VALUES_MAX`, about 50000 facts) are refused before parsing, as small values take more than 100
times their size in memory; saving and exporting refuse them, too. An empty `[]` or `{}` counts as two.
`-forget=all` still opens such a project. Package `session` reads and writes the files.

**Command line.** `session.open` fills the store with the project file, then the entry seeds
(`session.add_seeds`; `-no-default-entry` leaves out `.Default_Entry`); `src/main.odin` then
imports and applies the command-line flags. So saved suppressions apply to the recomputed facts, and
flags replace saved user facts on the same key. The order is always `-forget`, `-import`, the fact flags,
`session.update`, which adds the facts of the analysis, `-save`, `-json`, `-export`, wherever the flags stand on the
command line.
`-save` writes only after that has found at least one entry, so a run that exits with "no entry
points" changes no file. Facts of the analysis are never saved.
`-entry=ADDR`, `-noentry=ADDR` (removes a seed; a called address still becomes a function),
`-noreturn=ADDR` and `-returns=ADDR` add `User` facts with note "command line". The last two are
about the same key, so the last one on an address wins, and both also make the address an entry,
unless `-noentry` is given for it. `-returns` is for a function that the analysis wrongly takes for
one that never returns. `-no-heuristic` disables the `Heuristic` source, vector-table guesses and
entries guessed from tail calls and weak lists of jump tables alike, and `-no-proven` the `Proven` source: no
function counts as never returning unless the user says so. Entries are still guessed then, but code after calls that
never return is reached, which can change a guess. Jump tables have the source `Calling_Convention`, or a weaker one,
so `-no-proven` leaves them alone, and `-no-heuristic` takes only those that are a guess themselves (see "Jump
tables"). There is no flag to switch `Calling_Convention` off: a program does it with
`session.set_source_enabled`, and saved in a project or an exported file of decisions (`-import`) it works here,
too. The website cannot do it. All jumps whose table has this source are unknown then, and reported as such.
`-no-guess` hides only the entries guessed from tail calls. It is no source but an option of the session
(`session.Option.No_Guesses`) like `-no-default-entry`; both are saved in the project, too.
`-facts` prints every key with its winner and the other facts, except those that an analysis
added and took back itself (`facts.is_discarded`);
`-project=FILE` names the project file (it must exist unless `-save` is given with a binary); `-save`
writes it. Without `-save` nothing is written but the files of `-export` and `-json`: writing next to someone's binary
by surprise is worse than retyping a flag. `-forget=WHAT` undoes any saved decision, and `-decisions`
lists them with the `-forget` flag for each, see "Session library"; the opposite flag (`-entry` for
`-noentry`, `-returns` for `-noreturn`) only replaces a fact.

## Functions

Package `functions` groups layer 1's instructions into functions. It imports `blocks` and
`facts`, and `ir` and `arch` to read what an instruction does to the stack; nothing in layer 1
imports it, and it never changes a lifted instruction.

* A function is an entry plus everything reachable from it without following a call. `build`
  walks one function; `compose` builds one for every function discovery found, and these are
  also the known entries. Calls and tail calls are listed in `Function.calls`.
* A jump, constant or from a `Jump_Targets` fact, to another known entry is a **tail call** and is not followed; a jump
  to the function's own entry is a loop. A constant jump with a `Jump_Targets` fact goes where the fact says and is no
  tail call to its constant target (see "Rules for layer 1"). Everything else is followed, also a branch, skip or
  fall-through into another entry, so **shared code** belongs to every function that reaches it. The code that a jump
  with targets of its own runs through does not: if there is no other way to it, it is in no function. `owners` gives
  the functions of an instruction, `ranges` the byte ranges of a function.
* A constant call to the next instruction is a call, with a row in `calls` and an edge in the call
  graph, only if that instruction is a known entry; else the function goes on there (see "Rules
  for layer 1").
* Each function has its own blocks, formed by `blocks.form_block` from its own leaders. With
  discovery's leaders, a jump from another function into the middle of this one would change
  its blocks although nothing it read changed. Discovery's blocks are the same or smaller.
* A function depends only on the lifted instructions, the facts in `Function.reads` (read by
  key, never enumerated) and which of `Function.jumps` are entries: all jump targets, and the
  targets of constant calls to the next instruction, entry or not. The entry set is a
  parameter, not a fact read, so `is_stale` does not notice a changed entry; the caller has to
  compare `jumps` with the entries. `recompose` does both and brings a `Program` up to date: it
  builds only the functions that are new or out of date and keeps the others as they are. `update`
  uses `recompose`; `compose` is for a `Program` that is built once and not kept up to date.
* `returns` covers the function's own code only, not what it tail-calls. `unknown_exit` means
  control can go somewhere unknown: a computed jump or branch that facts do not fully give, or
  an address that could not be lifted. An empty `Jump_Targets` list, even a complete one, says
  nothing about where the jump goes, so it is an unknown exit too. An unresolved call is
  assumed to return.
* The **call graph** (`graph_build`) has an edge for every call and tail call, one per site
  and target. Its strongly connected components (SCCs) are listed bottom-up, each after the
  ones it calls, and are marked recursive if they have several members or call themselves.
  The order is the same on every run. It is rebuilt whole from a `Program`.
* A call to an address that is no function in the `Program` gets no edge, only its row in
  `Function.calls`. This happens when functions are built with newer facts than the discovery;
  running discovery again adds the missing function. So a missing edge proves nothing: the
  graph gives only the order and the grouping, and whether a function returns must be decided
  from `Function.calls` and the `No_Return` answers, never from `callees`.
* **No-return functions.** `update` (on an `Analysis`) claims `No_Return` as a `Proven` fact, note
  "no reachable return", for every function that has no way to return: no reachable return, no
  unknown exit, and no tail call to a function that returns. Code after a call counts only if
  the callee returns. Functions that call each other are solved together, one SCC at a time,
  bottom-up, starting from "none of them returns", so endless recursion does not return
  either. A function that can return gets no fact. `Proven` means proven from the facts in effect: if one of them is
  wrong, a claim that rests on it can be, too. That can be a `Jump_Targets` fact, which always assumes something (see
  "Jump tables"), a user's, or any other fact about where a jump or call goes. The claim does not say so.
* `update` repeats discovery (over the cached instructions), composition and the solver until
  no claim changes, then looks for guessed entries (below) and starts over if a guess changed.
  Call it again after any change to the facts or to `no_guesses`. A claim whose answer did not change
  keeps its fact id; a function that is gone loses its claim. A `User` fact on a function
  counts instead of the analysis's own answer, which stays visible as the overruled fact. A
  claim that is switched off (`disable`, or the whole `Proven` source) supports no other claim.
* **Incremental updates.** The results of `update` are always those of a new `Analysis` with the
  same input facts and the same `no_guesses` (see "Guessed entries" below), whatever both were
  before; only the work differs. Functions that are up to date are kept (see `recompose`), and since
  an unchanged claim keeps its id, a change stops spreading where the answer stays the same.
  `Analysis.built` lists the functions the last update built, `Function.builds` counts the builds.
  If neither a fact nor `no_guesses` has changed, `update` does nothing.
  Discovery always runs over the whole program, but only if a fact it read has changed.
* An SCC is solved again only if something its last `Solution` depends on has changed: the
  members, their claims, the answers fixed by the user or by switching claims off, the facts the
  solver read, or whether a jump target is an entry. The read sets of the functions do not tell
  all of that. For example nobody has to have read a claim that somebody retracts.
* `update` returns errors as `Update_Error`. `.Not_Converged` is a warning with valid results: no
  set of claims and guesses was found that agrees with the facts, so all of them are retracted,
  and discovery, functions and graph are what the other facts give without them. The next
  `update` returns the same without a new search until a fact or `no_guesses` changes. `update`
  gives up as soon as a pass starts with the same claims and guesses as an earlier one. After
  `.Fact` (the store refused a claim or guess) the `Analysis` is empty and its facts are
  retracted. `.Tables_Not_Converged` only comes from `tables.update`, see "Jump tables".
* A `User` `No_Return` fact that contradicts the code of its function is not a problem in itself:
  it also makes the address an entry (see "Rules for layer 1"), so it always counts, and the
  result does not depend on when it was added.
* Known case for `.Not_Converged`: a `User` `No_Return` fact that contradicts the code, on an
  address that the user also says is not an entry (`-noreturn=T -noentry=T`), if T is called. The
  fact counts only while the call makes T an entry, and claims that depend on it can decide
  whether the call is reached. With "returns" instead, or with two such addresses, there can
  be several consistent answers. The same goes for a `No_Return` fact of a lower source than
  `User`, which does not make its address an entry (nothing adds one today). With one on a member
  of an SCC, a claim may also not match the final code: the solver uses the member's own answer.
* Two answers are also possible if the claim on a function is suppressed (`disable`) and the
  function is an entry only through a call: it then counts as returning, but only while it is
  an entry. For G `rcall A; rcall T; ret`, A `rjmp T`, T `rjmp T` with T's claim suppressed: with a
  claim on A, G never gets to T, so T is no entry and its loop is part of A, which does not
  return. Without that claim T is an entry, and A tail-calls it and returns.
* While the store holds one of these cases, an `update` after a fact change first retracts all
  claims and guesses that are not switched off and starts from nothing. So the result is still
  that of a new `Analysis` (here the second answer). The price is that the claims get new ids and
  every function that read one is built again.
* **Guessed entries.** A function that is only reached by tail calls (`jmp is_odd`) is no known entry, so its code looks
  like a part of the caller. `propose` finds such jumps in one function, and `update` adds a `Heuristic`
  `Function_Entry` fact for the target of each, note "tail call from 0x00be". Discovery then makes it a function, and
  the jump is a tail call. A constant unconditional jump counts if it is the only way to its target, the code there
  never comes back to the rest of the function and lies completely outside it, and the instruction after the jump is not
  reached from there (a rotated loop). A jump from there to the function's own entry is a tail call, not coming back:
  `is_even` and `is_odd` jump to each other. The code there must also not release stack it did not push itself, and have
  no computed jump, with or without known targets, also no constant one that is taken as such: `ijmp` belongs to the
  switch before it, or libgcc's `__tablejump2__` would be guessed and take all cases with it. Excluded are functions
  that start with a jump (vector slots, thunks), `brne .+2; rjmp far` and the same with skips, targets of `Jump_Targets`
  facts, and open functions. The comment on `propose` has the exact rules.
* A function is **open** (`function_open`) if it has an unknown exit or tail-calls an open or
  unknown function; code not found yet could then be another way to the target.
* A guess is an ordinary fact. A `User` "not an entry" (`-noentry=T`) wins over it, and it stays
  visible as the overruled one; `disable` and switching off the `Heuristic` source hide it.
  `retract` does not help, as the next `update` adds it again. An input fact of the `Heuristic`
  source on the same address wins too, also if it is added later.
* A new `Analysis` finds all guesses at once when the claims have settled. A function returns or
  not wherever its code is split, so a guess changes no claim that counts on other functions
  either; exceptions are the cases above in which claims decide whether a fact counts. In the
  final state every guessed function is closed, so the guesses are right. Old guesses that a fact
  change makes wrong can take a pass each to go: G's `rcall .+0` right before a guessed T is a
  call as long as T is an entry, so G looks closed although T has become open.
* `Analysis.no_guesses` (`-no-guess`) switches guessing off for one analysis: `update` retracts its
  guesses and makes no new ones, as if it had never guessed. Unlike switching off the `Heuristic`
  source it leaves the vector-table guesses alone. It is no fact, and it can change between two
  updates.
* If two functions jump to the same guessed entry, each has a fact of its own, and one can go
  without the other. The one added first wins, so which note is printed as the reason can
  depend on the order of earlier changes. Nothing else does.
* A guess is kept with its id while its function still makes it. `update` asks a function again
  only if a fact its last `Proposal` read has changed, or for one of the jump targets whether it
  is an entry or whether it is open. The guesses go when their function is gone.
* `propose` takes the known entries without the guessed ones, so a guess cannot remove its own
  reason. These are not only the entries with another fact or a call to them: F may jump to T and
  T call F, and the two must not keep each other. So `update` searches from the entries with a
  fact that is no guess. `propose` records every fact it reads, but the entries and the open
  functions are parameters, which the caller has to compare itself: for the function's entry and
  for every address in the `jumps` that `propose` returns. `Function.jumps` is not enough, as the
  function ends at a guessed entry but the search for guesses goes on in the code behind it.
* The stack rule tells an epilogue (behind an endless loop with a single `return` in it, say)
  from a function: at some point it pops a register that the code before the jump pushed. The
  effect of an instruction is read from its lifted ops and `Architecture.stack_pointer`
  (`stack_effect`). A call counts as 0, because the callee pops the return address, but a call to
  the next instruction that is straight-line code counts as the 2 or 3 bytes it pushes. If the
  stack pointer gets any value but itself plus a constant, there is no guess. So a tail-called
  function that sets up a frame through SP (`out SPL, r28`) is missed; finding it needs the stack
  analysis of a later phase. An epilogue that restores nothing (only `ret`) still looks like a
  function.

`holodec.exe` runs `update` once and prints discovery's blocks. The texts about functions come
from `functions/print.odin`:

```
; 882 blocks, 199 function entries, 6902 instructions lifted
; 199 functions (1 from a tail call), 130 do not return, 3 shared blocks, 1 recursive SCC

function_4f90:    ; entry (Call_Target) (no return: Proven)
block_4f90:
  ...
  4f96  jmp 0x5658
  -> Jump 0x5658 (tail call)

block_49d4:    ; shared by 0x49ae, 0x49ce

; function 0x4f90: 1 block, 0x4f90-0x4f9a; tail calls 0x5658; does not return (Proven: no reachable return)
; function 0x5658: 2 blocks, 0x5658-0x565c; does not return (Proven: no reachable return); guessed (tail call from 0x4f96)
```

* The functions line follows the first line, or the device line if there is one. "From a tail call"
  counts the guessed entries; one that is also called or named by another fact is no guess and
  does not count. "Do not return" counts the functions whose winning `No_Return` fact says so,
  the user's included. "Shared blocks" are printed blocks that belong to several functions.
  "Instructions lifted" on the first line can be more than what is printed: it includes addresses
  that could not be lifted, and code that later turned out to be behind a call that does not
  return.
* `(no return: Proven)` on a label names the source of the winning fact. A winning "returns" gets
  no note there; `-functions` and `-facts` show it.
* `shared by` lists the entries of the owners, at most 8 and then only how many more there are
  (all unused interrupt vectors can share one handler).
* `in no function` is on a block that only jumps with targets of their own go through, or that is only reached from such
  code by a fact on its computed jump. A jump with targets of its own names where the shared code starts, and the shared
  code says that its own jump has no targets that hold for all (if others come there, too, it has an
  `(indirect target unresolved)` like any other):

  ```
  -> through 0x01d6: Jump 0x00c4, Jump 0x00ca

  block_01d6:    ; in no function
    ...
    ->  (indirect, each jump through here has its own targets)
  ```
* `no targets`: a fact says that the list of the computed jump is complete, and it is empty.
* `(tail call)` marks a jump that is a tail call for every function the block belongs to. If the
  block also belongs to the function that starts at the target, the jump is a loop there, and the
  note is `(tail call except in 0x....)` with that function.
* `-functions` prints one line per function after the blocks, sorted by entry, with the symbol's name if there is one:
  its own blocks and byte ranges (end exclusive), the targets of its calls and tail calls (sorted, each once),
  `jumps through` with the starts of the shared code its jumps go through, `recursive` if it calls itself or
  `recursive (with 0x....)` with the other members of its SCC, what the winning `No_Return` fact says, and the note of
  the guess. Lists are not shortened. More blocks can be printed for the same code than the line says, because discovery
  also splits them where other functions jump in. `may continue in unknown code` marks a function with an
  `unknown_exit`: an unresolved jump, or code that could not be lifted. Its blocks and calls may be incomplete. A user's
  complete list without a target gives the mark, too, although the listing says `no targets` there. A jump
  through `push; push; ret` counts as a return, so the mark is missing there. A function whose entry cannot be lifted
  has no blocks, and the line says only that.
* `-ssa` prints the functions in SSA form after that and before `-facts`: for each an empty line, its line as
  `-functions` prints it, and its blocks (see "SSA"). `-ssa=all` leaves nothing out; the last one given counts. Like
  `-functions` it only adds to the listing. `-save` and `-json=FILE` write the same with and without it. If a
  function has no SSA form, by a bug or for lack of memory, a line says why, the rest is printed, and the exit code is 1.
* `.Not_Converged` and `.Tables_Not_Converged` print a warning to stderr and the run goes on, exit code 0. `.Fact` is an
  internal error: exit code 1, before anything is printed or saved.

## SSA

Package `ssa` builds the SSA form of one function (`ssa.build`) from its blocks and the lifted instructions, which it
never changes. It imports `functions`, `facts`, `blocks`, `ir` and `arch`.

* A `ssa.Function` lives in its own arena: it is built whole and freed whole with `destroy`.
  Values and blocks are indices, which are never saved: another build can give others.
* **Variables** are the root registers, flags included, and one memory value per space. Reading a
  part of a register is an `extract` of the root, writing one a `concat` with the untouched parts, or
  a `zext` with `zero_extends_parent`.
* Construction is that of Braun et al. 2013, without recursion. Copies make no value, a constant is
  one value per width, trivial phis are removed, and **nothing else is simplified**. In an irreducible
  loop a group of phis that are only redundant together can stay.
* The first block, `b0`, has no predecessors. It is the code at the function's entry, unless something
  jumps there: then `b0` only has the values at the entry and goes to that code, `b1` or later. If the
  code at the entry cannot be lifted, `b0` is only a `Not_Lifted` exit. Predecessors count per edge, so a
  block can be there twice, and a phi has one argument per edge. A block of the function is cut where an
  overlapping chain of instructions joins it, so every instruction of the function is in the form once. An operation
  after a branch in the same instruction gets a block of its own.
* **Shared code that a jump runs through** (`blocks.Block.through`) is copied to the end of the block with the jump,
  once for each such jump, so each copy computes the target from its own index. The end of the block has the address of
  the constant jump and in `Terminator.through` where the shared code starts. Every value, origin and place has a
  `site`: the function's own instruction that it runs for. That is the constant jump for the copies, and the same as
  `addr` for all else. So an instruction is known by (`addr`, `site`), as the same address can be there several times.
* Loads and stores keep their order and stay, used or not. A **call** takes and gives every register and
  every space; an intrinsic takes and gives every space. A call that does not return ends its block.
* **Ordered writes.** A write to a register that `arch.Register` marks with `write_orders_memory`, or to anything
  that overlaps it, is a step of its own (`Ordered_Write`): it takes the new value of the root register and every space, and
  its results are the register's value from then on and a new value for every space. So no access can pass it
  without breaking the chain of memory values, and it stays, whether its results are used or not. The place
  (instruction, register) leads to the result. On AVR only the I flag is marked, which `cli`, `sei`, `reti` and every
  write to SREG at a constant address change: what is between two of them can be a protected section. A write to SREG through a
  pointer is an ordinary store, like all accesses through pointers. The interpreter only passes the value on.
  On real hardware `sei` takes effect only after the next instruction, which is still protected. Nothing here models that: the
  step is where the instruction is.
* An **exit** has a kind (`Return`, `Tail_Call`, `Unknown_Jump`, `Not_Lifted`), a target and the value of
  every variable. One side of a branch, or one target of a switch, that has no code here goes to a
  block with only an exit. `unknown_exit` is the same as in `functions.Function`.
* A computed jump with `Jump_Targets`, or a constant one that is taken as such, ends in a switch; if the list is not
  complete, any other target is an `Unknown_Jump`.
* **Places** say where a value is defined in the program, which is what names and types will be
  attached to: (instruction, site, register) for every register write, also of a copy or a constant, (function
  entry, register), (call, register) for what a call leaves, and (block start, register) for a phi. If an
  instruction writes a register twice, the last write counts. A write to a part has a place for the
  part and one for the root. **Origins** are the instructions a value comes from. Memory has no places.
* Values change their users only through `replace(old, new, piece)`, which moves origins and places along.
  It refuses to replace an `add` or `sub` that a `carry` or `overflow` asks about by anything but the same
  operation, to replace a memory that an ordered write gives, and to remove a phi without the name of the pass,
  which its place keeps as the reason.
  A pass must also never replace the memory that a call, an intrinsic or a store gives by an older one, which
  would take the access out of the order. Nothing notices that.
  The caller must make sure that `new` is computed before the users of `old`, and with a piece before
  `old` itself.
* **A phi of no variable** (`imm` is `NO_VAR`) is what a pass puts into the place of several phis of a block that are
  parts of one number. `replace` moves their places to it, each with its piece, as the registers still get their values
  there. So it is the only thing that a phi can be replaced by without a reason. It has no register, comes after the
  phis of the variables, and is never a memory. `build` makes none. If a place is missing at such a phi, no check can
  notice it: nothing else says that a register had a phi there.
* **Edits.** A pass adds and removes values between `edit_begin` and `edit_end` (`src/ssa/insert.odin`). In between, the
  order of each block is a linked list beside the function, in memory of the caller's allocator, so a step does not take
  longer in a longer block. `Block.phis` and `Block.values` are out of date then, until `edit_sync` or `edit_end` writes
  the order back; `validate` says `Open_Edit` before that. After every step the function is a right form, apart from
  phis that `replace` has made trivial: `remove_trivial_phis` removes them, also inside of an edit.
  * `insert` puts a pure operation before a value, with the address and the site of that, `insert_at_end` at the end of
    a block, with the address of the terminator for both. They refuse what `validate` would say of it alone. Whether its
    arguments are computed before it is for the caller to know (`is_computed_before`). They look for no equal value, and
    the new one has no origins until `replace` moves some to it.
  * `insert_phi` adds a phi of no variable to a block, with one argument for each edge into it. The caller has to know
    that each of them is computed at the end of the block that the edge comes from, and that the phi is not trivial.
  * `replace` takes as long as `old` has users, places and origins. To replace a value by one that is replaced itself
    later, and so on, is quadratic in the length of that chain.
  * `remove_unused` removes what no effect, exit, branch or result needs, also phis that only use each other. A division
    stays unless its divisor is a constant other than 0, as a run ends at a division by 0. Constants stay, too.
  * `remove_if_unused` does that for given values and then for what they were computed from, in the time of what goes.
    It does not find phis that only use each other.
  * `edit_reserve` makes room for new values in the tables of the edit, for who wants to know that there is no memory.
* **What nothing uses is gone, but not forgotten.** Such a value is `Removed`, and `resolve` gives `NO_VALUE` for it and
  for all that it had replaced, without a basis. Its places are gone with `Unused` as the reason, and its origins are in
  the list of `values[0]`: an instruction that has none elsewhere left nothing. But a place or origin of only a part of
  the value, where `replace` puts it with a piece, goes to what these bits come from (through `extract`, `concat` and
  `zext`), if that stays. An origin of all bits, or of bits from several values, is cut: the parts that places of the
  same instruction lead to go there, so a register still has a value that comes from the instruction that wrote it, and
  the rest goes to `values[0]`. So an instruction can be an origin of several values, each with its bits.
* **What a replacement rests on** (`basis`, see "Facts") is kept per use and per place (`Use.basis`, `Place.basis`), not
  per value: that a register after a call is still `x` can need an assumption, `x` itself does not. `replace` adds the
  given basis to every use and place that it moves; the caller has to put in that of each argument it has looked at
  (`arg_basis`). `resolve_with_basis` also says what it rests on that a replaced value is the one it leads to. A trivial
  phi rests on all its arguments. A place that is gone has no basis. `build` makes no assumption, so all are 0 there.
* `validate` checks the rules of the form and returns the first thing that is wrong, with its value, block, argument or
  place: every value in exactly one block, arguments that are live and have the type, space and width their user needs
  (the rules of `ir.validate`), computed on every way to their use, one phi argument per edge and no trivial phi, at a
  phi of no variable only places of its own block, each for other bits, edges the same from both ends, exits and calls
  with all variables, intrinsics and ordered writes with all spaces, the latter with the right register, `no_addr`
  exactly where no instruction made the value (an Extract can have it or not), no `site` for a call or for what no
  instruction made, lists of users, origins and places, and bases that the function's table has. A removed value leads
  to a live one or, without a basis, to `values[0]`; only if there is one of the latter can `values[0]` have origins and
  a place be gone as `Unused`. It needs only the function, so a pass can be followed by it. Blocks that cannot be
  reached are allowed; there the arguments must be live values, but need not come before their use, and a phi can be
  trivial: in a loop that is cut off, its only other value can be computed from the phi itself. What a call leaves in
  the registers must be taken before the next call.
* `validate_places` also needs the store and the `functions.Function`, and compares the form with the code. Every
  register write, also in the code that a jump runs through, once for each such jump, and every register after a call
  must have its place, with a live value or marked with the pass that removed it, and no other place of these two kinds
  may be there, marked or not. Every value and origin must be of an instruction (`addr`, `site`) that there is, a place
  must lead to a value with this instruction as an origin if that has computed it, and each computed jump must have the
  `through` that the function has for it. That holds after a pass, too: values can go to other blocks, but they keep
  their address, and `replace` takes origins and places to the same value.
* `validate_built` is only for a form that no pass has changed: each value stands in the block with its instruction, a
  copy of shared code in the block that ends with its jump, and has no other instruction as an origin. A pass may move a
  value or join two blocks.
* `build` calls none of the three. They do not show that a value is the right one. The order of memory versions is not
  checked: a load can have any memory of its space that is computed before it. The place of a register that an
  instruction only copies can lead to a wrong live value. Wrong values are for the comparison of the interpreters to
  find, but that does not look at the table of places.
* `write_function` prints it. A value is named after the register it was first written to, `r24.2`, with `.0` for the
  value at the entry; others are `tN:width`, without a width for 1 bit. The short text hides flags, memory values and
  whatever else only the state handed to a call or exit needs, and the computation of a return address; a jump through
  shared code is `switch t2 through 0x01d6`, and `...` stands for the hidden part of a state. A state lists the
  registers this function has written, so not those with what they had at the entry or after a call, and at a return not
  the stack pointer. It makes no difference for that whether a pass has joined phis (`src/ssa/untouched.odin`), if the
  other rules have been applied, too. Only where an `extract` of a `concat` is left can the lists differ, as over an
  edge from a block that cannot be reached, where no rule simplifies anything: it counts as written for a phi of a
  register, but a joined phi is looked at bit by bit. `.Complete` hides nothing. The numbers are made for the text and
  differ between the two. An ordered write always has a line in its place, in both: `set if.1 = 0x0` for `cli`, `set
  if.2 = r0.1[7:1]` for `out SREG, r0`. The write itself starts with `set`, as `if.1 = 0x0` would look like a branch. A
  line like `if.1 = r0.1[7:1]` can still come before it, where the bit is computed: in the complete text, or if
  something else uses it, too. The complete text (`-ssa=all`) adds the memory values that it takes, and has a `result`
  line for each that it gives. Other flags are only in the short text if something shown uses them.
* `function_text` gives the same text as data, for a reader that must not parse it: blocks (with the indices of
  `Function.blocks`), lines and pieces, all as offsets into one text. Both procs run the same printer. A piece is plain
  or names a value or a block. The name of a value (`write_value_name`) has no padding and no width: these are plain
  text after it. Constants are pieces that name a value, too, although no line defines them. Every other value that is
  named has a line that defines it, but for those at the entry. A line has the address of its instruction, and 0 is one
  like any other. These have none: the head of a block, the list of the values at the entry, a phi, the piece of another
  value that `replace` puts in the place of a phi or a value at the entry (`Value.no_addr`), and the end of a block that
  is there only for the entry (`Block_Kind.Entry`) or has no terminator. For a line of shared code `Text_Line.site` is
  the jump that it runs for. A line also says which value it shows, if only a call without a name, and a piece which
  argument of that it names.

**Simplifying it.** Package `simplify` (`simplify(f) -> Stats`) makes a form shorter that `build` has just made. It
imports only `ssa`, `facts` and `ir` and knows nothing about AVR.

* It assumes nothing, so the simplified form does the same in every run, and it touches no effect and no edge: loads,
  also unused ones, stores, calls, intrinsics, ordered writes, their order, the memory they take, and all blocks stay.
  So a value that is left has the same id as in another form of the same function that stays as it was built.
* The rules, for any width (x, y are values, K constants, `v[o:b]` are b bits of v from bit o on):

  | Rule | |
  |---|---|
  | `Fold` | an operation on constants gives its result (`ir.eval`), but not a division by 0, which ends the run |
  | `Neutral` | `x+0 x-0 x\|0 x^0 x&~0 x<<0 x&x x\|x` and `not not x` are x; `x&0 x-x x^x` are 0; `x\|~0` is ~0; x compared with itself is 0 or 1; a carry in of 0 goes; `x + K` and `x - K` with a carry in of 1 become `x + (K+1)` and `x - (K+1)` |
  | `Order` | the constant of a commutative operation is the second operand |
  | `Sums` | `(x + K1) - K2` and the like become one sum of x, also if something else uses the first one |
  | `Small_Addend` | `x + K` becomes `x - (2^n - K)` if K is more than half of the range, and the other way round |
  | `Piece` | a piece of a piece, a `concat`, a `zext` or a constant is a piece of what that is made from, unless it goes over the border between two parts |
  | `Join_Pieces` | `concat(v[o:a], v[o+a:b])` is `v[o:a+b]`, also as the last two parts of a longer `concat`; `concat(x, 0)` is `zext x` |
  | `Equal` | an operation on the same operands as one that is always computed before it is that one, with the operands swapped if it is commutative; not a load and not an `Undefined` |
  | `Zero_Chain` | `v[o:a] == 0 & v[o+a:b] == 0` is `v[o:a+b] == 0`, with the parts in any order, also if one of them is an operand of another `&` before it. That is Z over `cp` and `cpc` |
  | `Carry_Of_Constants` | a carry or overflow of a sum of constants is 0 or 1 |
  | `Chain` | `x0 + y0` and `x1 + y1 + its carry` are pieces of `concat(x0, x1) + concat(y0, y1)`, the same for `-` |
  | `Join_Phis` | `concat(p, q)` of two phis of a block that are parts of one number is one phi of the concats of their arguments; p and q are pieces of it |
  | `Carry_Of_Zeros` | a carry or overflow of `x + K` or `x - K` is 0, if K has only zeros up to there |
  | `Equal_Difference` | `x - y == 0` is `x == y` and `x + K == 0` is `x == -K`, the same for `!=`; not with a borrow in |
  | `Unsigned_Less` | the borrow out of all bits of `x - y` is `x < y`, unsigned; not with a borrow in |
  | `Signed_Less` | the last bit of `x - y` `^` the overflow of `x - y` is `x < y`, signed; not with a borrow in |
  | `Not_Compare` | `not(x < y)` is `y <= x`, `not(x == y)` is `x != y`, and so on for all six comparisons |
  | `Less_Or_Equal` | `x < y \| x == y` is `x <= y`, unsigned or signed |

  They come to an end: why is at `STAGES` in `rules.odin`, and a new rule must fit there. What a carry or overflow asks
  about is replaced only by the same operation, so `Order` and `Equal` can do that, and `Neutral` if the carry in is 0,
  and all others leave it as it is. Only `Chain` gives another answer to those questions first.
* The rules come in five stages, each with all rules of the one before it: first without `Chain` and all that are behind
  it in the table, then with `Chain`, then with `Join_Phis`, then with `Carry_Of_Zeros`, and last with those that make
  comparisons. So the parts are simple when they are joined, the concats of a sum say which phis belong together, and
  the low byte of `x + 0x100`, which adds 0 and carries nothing, still belongs to the sum. The borrow of a low part
  becomes a comparison only when no high part can take it any more.
* `Chain` joins two parts at a time, from the lowest one on, so three and more are a longer sum and take no longer. The
  parts can have any widths, up to 64 bits together; what is above that is a new sum with `carry(T, 64)` as its carry
  in. The sum T is put before the low part.
  * What asks for a carry then asks T, with a low part of L bits: `carry(low, k)` is `carry(T, k)`, `carry(high, k)` is
    `carry(T, L+k)`, the overflow of the high part is that of T, and that of the low one is `carry(T, L) ^ carry(T,
    L-1)`. Such a flag stays where it was, with the address of its instruction. The registers of the parts are pieces of
    T.
  * Parts stay apart if they are in different blocks or an operand of the high part is computed only after the low one:
    nothing is moved up. Also if the low part is already joined with another high part. `Stats.not_joined` counts all of
    these, before the borrow between them can become a comparison.
* `Join_Phis` would be right for any two phis, but would make code longer that has two numbers. So on at least one of
  the edges the arguments must be neighbouring pieces of one value, or two other phis of one block that are in a
  `concat` themselves, as in loops inside of each other. Two constants say nothing. Nor do p and q themselves, as in a
  loop where two numbers change places. One such edge is enough, also if the arguments of all others then need a
  `concat` that was not there before.
  * The concats of the arguments are made at the end of the blocks that the edges come from. This can be the block
    itself, as what is computed there still has the values of this round.
  * It joins two phis at a time. The phi for the first two parts and the third part are the next pair, up to 64 bits.
  * A phi can be in two pairs. Then only one of them is joined, and the other one stays a `concat` with a piece of it.
* A comparison takes the place of one flag, with its name and the address of its instruction. The difference itself and
  all that others ask about it stay as long as something uses them; else they are gone. These stay flags:
  * a borrow out of the low k bits (the half carry), a carry and the overflow of a sum, and all flags of a difference
    with a borrow in;
  * the last bit of a value alone, which says that it is below 0. That is also what is left of `x < 0` with signs, as
    `x - 0` does not overflow.
* A rule is a proc that looks at one value and says what can take its place (`instead`). It may insert values, but only
  the engine calls `replace`, removes the phis that become trivial, and counts. The arguments that a rule looks at it
  gets from `arg`, so that what they rest on is in the basis of its answer. It can replace a phi only by one of no
  variable in the same block.
* Rules are called only for values of blocks that can be reached. In a loop that a pass has cut off, values can be made
  from each other, and rules would go round in it for ever or find what makes no sense. No rule is applied there; only
  what nothing uses is removed, and what is replaced elsewhere is replaced for its users there, too. A rule can come to
  a value from there only through a phi, and may look at it, as no run takes that edge.
* A group of rules is applied until none of them finds anything and nothing is unused. After each answer the engine
  looks again at the values with a new argument, at those from which a rule has read the arguments of one of these
  (`arg` notes that), however far away, and at what has lost a user. All of that at most 16 times per value; what is
  left then is found by another pass over all values.
* An answer that `replace` refuses, as a carry asks about the old value or the new one is made from it, is no error; it
  is tried again only after something else has changed. What a rule has inserted and nothing uses is removed at once
  (`ssa.remove_if_unused`), and so is what the replaced value was computed from: an unused carry would be in the way of
  other answers.
* Rules that undo each other are stopped after 64 answers per value. What is there then is still a right form.

**Running it.** `run` runs the program from an address until it comes to a `Stop`: an address, and
the stack pointer there if it matters. With the return address as the stop that is one call of a function.
It works on an `ir.Machine`, does its values with `ir.eval` and its accesses with `ir.load_value` and
`ir.store_value`, like the flat interpreter, and compares nothing.

* The caller gives a `Lookup` from an entry address to an `ssa.Function`, or nil. It is asked at every call and
  every jump out of a function, so it can build functions when they are needed. It is not asked if that ends the run at
  the `Stop`, lets a waiting frame go on, or leads to where a form says that there is no code. A call or jump of the flat IR
  to the next instruction does not ask, it just goes on; the `Stop` is looked at there, too. What has none runs from the
  flat IR, up to the next jump to a function or back to a caller that waits. `flat_steps` counts that.
* The machine's registers are up to date only where a function is left: at a call and at an exit. A
  run that ends inside a function (step limit, an error in an operation) leaves older ones. Memory is always right.
  An error in the flat IR leaves what the instruction had written before it.
* Every call leaves its frame waiting, on a stack of its own and not the native one. The frame goes on when
  control comes to the instruction after the call **with the stack pointer above what the call left it at**.
  The address alone is not enough, as recursion comes there deeper in the stack first. If the call does not
  move the stack pointer (a return address in a register), the same stack pointer will do. While a frame waits,
  the calls that the flat IR makes wait, too, so that their returns are not taken for that of the frame.
* A tail call leaves no frame, so the callee returns to the first caller. A callee that returns elsewhere, or a
  jump like that of `longjmp`, drops the frames of the functions it has left; what remains of those
  runs from the flat IR. If a call returns that should not, by a fact, its caller goes on in the flat IR, too.
* **Which waiting frame goes on is a heuristic**: the return address and the stack pointer do not say for sure whose
  return it is. Today that changes no result, since after a call the form takes all registers and memory from the
  machine, and a dropped frame costs nothing but flat steps. Before forms keep values over calls (contracts,
  phase 4), this needs a rule of its own: the frame of another call has other values, and dropping a frame whose
  callee is still active can give its return to a frame further out. Examples, not all cases:
  * a callee that takes its return address off first, pushes arguments, calls itself, and at the end takes its own
    arguments off and jumps to the saved address: the inner return is above both frames, so the outer one goes on;
  * a call through a register whose callee returns one instruction too far: its frame still waits, and a later
    return with arguments taken off skips to the next frame outside;
  * a switch to another task with a higher stack, or a stack pointer that wraps around 0;
  * with return addresses in registers, a `longjmp` to an outer call of a recursion, or a jump to the address after
    the innermost call that is no return;
  * a frame whose call is over without being noticed, as the flat IR ran on into the return address or a function
    has the code there itself; recursion without a call instruction (`push` and `jmp`).
* Calls through a register that never return and do not move the stack pointer (`lr = 0x11`, call 0x12, and there a jump
  back to 0x10) cannot be told from recursion. In SSA form their frames pile up until the run ends with `Too_Deep`.
  In the flat IR there is no such end: without room it drops all frames and goes on.
* A switch whose facts say that all targets are known ends the run with `Unlisted_Target` if the jump goes elsewhere:
  the form has no registers for that.
* Steps are values, terminators and flat instructions. The limit is looked at once per block. In SSA form
  a step is not an instruction, so the count cannot be compared with that of the flat IR.
* `at_block_end` is called at the end of each block with the values so far, for tests that compare two forms.

## Jump tables

Package `tables` answers for one computed jump in one SSA form where it goes (`tables.find`): all targets, sorted,
or a `Refusal` with the reason. `tables.update` makes `Jump_Targets` facts of the answers (see below). **A wrong list is
worse than none**, so `find` refuses whatever does not fit. It knows no patterns of instructions:

* From the target it walks back through operations and loads from the code space. What cannot be computed is an
  **unknown**: a value of the entry, a phi, what a call left, a load from other memory. The exception is a phi whose
  arguments all are the same number, also over loops and with `x ^ x`: that is known. It then does the calculation
  for every combination of the unknowns, with `ssa.compute` and thus `ir.eval`, and reads tables from the file.
* Only bits that matter count, at most 16 for all unknowns of the target and its conditions together. `x - x` and `x ^
  x` do not depend on x.
* A **condition** holds if every way to the jump takes that one edge of the branch (`ssa.dominating_edges`). Those
  that have nothing to do with the bits that the target depends on do not matter. All others should be used, or the list
  can be too long. One that also depends on something that the target does not depend on (`if (x < y) switch (x)`) cannot be:
  see "Checks that are left out".
  Higher bits of the same unknown are the exception: avr-gcc doubles a 16-bit index in 16 bits, which loses bit 15,
  but the check looks at it. They are tried out with the rest.
  The edge of a `switch` that already has its targets is a condition like that of a branch: in its case, its target is
  the address of the case. A condition on a phi, or on what is loaded from data memory at an address, is an `Unknown_Condition`
  if the phi or the address is made from the unknown (`if (ok[x]) switch (x)`): it says something about x, but not what.
  A condition that depends on nothing unknown is always looked at, so an assumed zero that contradicts a check gives no list.
* **Something must limit the length of every table**, or the walk would go on behind its end. That is either a
  constant **mask** for each unknown in the address (`andi r24, 7`): on every way from the unknown it clears the
  highest bit that arrives there, until then the bits have only been moved, and what the masks clear does not come
  back from another way and would not be lost anyway. A mask after a sum, a `com` or a sign extension is part of the
  calculation. Or it is **conditions**: the unknowns are one index, so that without conditions all addresses are
  different and equally far apart, and those conditions that look at the whole index and leave no gaps leave a range less
  than half as long. Exactly half is what a check of the sign leaves, however it is written. **No gaps** means that the
  values of the index that the condition lets through, without the help of any other one, follow each other. After the
  highest value comes 0, so `x != 3` leaves no gaps, but `x % 2 == 1` does. One that looks at a part of the index
  (of `j` in `table[j][i]`), at some of its bits or at what a table holds (`f = table[i]; if (f != 0) goto *f;`) takes
  targets away, but says nothing about the length. Everything else is refused, also a mask for one unknown with a check
  of another. The comment on `Sink` has the reasons.
* **The address may be computed in fewer bits** than the space has. For a `switch` over a `char` or `int8_t`, gcc extends the
  index to 16 bits with its sign, and on devices with more than 128 KiB adds that to an address of 24 bits. So
  without a check the addresses are two groups 0x10000 words apart, and on the others, too, if the table is so low that
  the address goes below 0. That is why they only have to be equally far apart in some number of lower bits. Those that pass
  the conditions must follow each other in all bits, so they are in one of the groups.
* **An index that is computed first and then checked** (`switch (lo * 4 + hi)`) is measured from there on: if every way from the
  unknowns to the address and to the condition leads through the same few values (a **cut**, on AVR the two bytes of the
  sum), the rule for conditions is asked again as if the program had loaded these from data memory. What they are made of does not
  matter then, also not what other tables gave, if those have limits of their own. It is only tried where there would be no
  list otherwise.
  * It has to be the same value of the SSA form. A check of `i + j < 12` says nothing about `table[i * 4 + j]`, one of the index
    before something is added to it nothing about the sum, and one of only the low byte nothing about both.
  * The check must also turn away more than half of what the index really can be, and leave a range of less than half of that. A
    `signed char` in an int is below 128 whenever it is not negative, and the sum of two bytes always is below 512. The other
    conditions do not count for that: `lo < 3` and `hi < 4` do not take the meaning from `lo * 4 + hi < 12`.
  * The list has only what all conditions together let through, so those on the parts can make it shorter than the check.
* **Known limits:** a switch over one byte with more than 127 cases is refused. So is one whose compiler knew the range
  by other means than a check or a mask, e.g. from `x % 5`, and one with a mask on only one byte of an int (`x&0x1FF`).
  A register that is known to hold a number has no unknown bits: an index that is a phi of equal constants is no table
  (`Not_A_Table`), and an int whose upper byte turns out to be always 0 is an index of one byte, so more than 127 cases
  are refused there, too. For `x >> 4`, `swap; andi 15` is a mask, but a shift is none. A switch that pushes the address
  of the case and returns to it (`push; push; ret`, avr-gcc -O0 on devices without `jmp`) counts as a return and is not
  looked at. `& 0xFF` on a wider value counts as a mask, although it can be only a cast. A `switch` over a `uint32_t` is
  an `Unknown_Condition`, as only the check looks at the upper bytes, and nothing else is a limit. So is, as
  `Unlimited`, one over a `uint32_t` that was computed from less: a cut can have 16 bits that matter, and so can the
  unknowns and tables that it is made from. Two switches in one function that share a jump stay unknown if the code
  before it is not straight, as the index there is a phi, of which nothing is known (for `__tablejump2__` see "Jumps
  through shared code"). A target that depends on nothing unknown is no table and is refused, too: the jump of
  `__prologue_saves__` goes back to each caller. A check of a sum before a jump through a table of the programmer,
  `uint16_t k = a + b; if (k >= 9) return; goto *table[k];` with two bytes, is `Unlimited` as well: gcc knows that k is
  small and compares with a sign (`brge`), and of 16 bits, which k could have for all that the code says, such a check
  alone leaves half. Which bits a check looks at is worked out from its calculation: a sum or a comparison looks at all,
  a mask or a shift only at those that it keeps. So `(x & 0x8001) == 1` over a signed byte (odd and not negative) says
  nothing about the length, and neither does `(x & 0xFE) < 10`, though that would be a limit. After a sum, a mask looks
  at all bits through the carry: `((x + 1) & 0x8001) == 1` does not count because it leaves gaps. A check with a
  division, a remainder or a shift by an unknown number never counts, as nobody works out which bits these look at.
  If gcc makes the upper byte of an int from a sign with a skip (`ldi r25, 0; sbrc r24, 7; dec r25`), that byte is a phi and could
  be anything. So `switch ((int8_t)x + (int8_t)y)` is refused when it is written like that (`Too_Many_Unknowns`).
* **The index is not the address.** With entries of 3 bytes and `int x`, `t[x]` can be every address of 16 bits, and those that
  `x < 9` leaves lie apart, but the values of x do not. What the index is made of can have its bits in another order, like the two
  bytes of an int or `y = (x & 3) * 8 + (x >> 2)`. The order shows in the address: what a bit adds to it ends with one zero more
  than what the bit below adds, also if the entries have 3 or 257 bytes. So `y < 5` limits `table[y]`, and `x < 5` does not: it
  leaves 0, 8, 16, 24 and 1. What is added or xored before the bits change places does not count for the order: then a check that leaves
  one piece of x can leave two of the index. If two bits would have the same place, as in `table[x ^ (x >> 1)]`, no check of x is a limit.
* **Checks with gaps** do not count even if they are a limit, like one of `lo ^ hi`, of `x ^ 3` or of `swap(x)` in front of
  `table[x]`. They only take values away from a list that another check limits.
* **A list can be too long** if the only thing that limits the table is weaker than the table, and nothing in the file tells.
  Then `find` cannot know:
  * **A check or mask that is weaker than the table,** with a programmer who knows more: `table[x & 15]` always has 16 entries, and
    `if (x < 100) goto *table[x]` has 100. If no check names an end, the list is only a guess, see "An end that only the type gives".
  * **A stricter check that is not one edge on every way,** like `if (x < 5 || x == 7) goto *table[x & 15]`: the ways of `||` meet
    before the jump. So do those of a check whose result is kept: `ok = y ? x < 5 : x < 9; ...; if (ok) goto *table[x & 15]`.
  * **A stricter check of a copy** that is not seen as one: it went through data memory or a call (`if (is_valid(x))`), the same
    memory was read twice (`if (buf[i] < 5) goto *table[buf[i] & 15]`), or the index is a phi, of which nothing is known, and
    the check was about what it is made from.
* The list is refused if a target cannot be lifted, if there are more than 4096, if a load is outside of the file, and
  if a target lies in the bytes that were read as the table: then the walk has gone on into the code behind it.
* **Assumed zeros:** first nothing is assumed. If an unknown comes from a register of `Architecture.zero_at_entry` (avr-gcc: r1 and
  EIND), it is tried again with these at 0 when the function is entered and after every call. The result names the
  registers that it needed, and where.
  * The second answer counts if the first attempt has no list, if its list is shorter, or if somebody has chosen its end and only the type
    gives that of the first one. Otherwise the first one stays, as it assumes less, also if the second attempt has no list.
    avr-gcc -O2 needs this: it writes the upper byte of `c - 3` as `sbc r25, r1`. If r1 could be anything, a check of c would name no end of
    `table[c - 3]`, and for `uint8_t c = (15 - x) >> 1; if (c < 40) goto *table[c ^ 1]` there would be 40 entries instead of 8.
  * If the shorter list is only a guess, `-no-heuristic` leaves the jump without a list, although the first attempt alone would have given
    the longer one. That is wanted: the longer one is known to be too long if the convention holds, so it must not come back as the better answer.
  * Code that uses r1 as data at the entry or after a call, like `table[(x & 3) | (r1 & 4)]`, gets only the targets for r1 = 0. The note names
    that assumption.
  * The shorter list must be a part of the longer one. With the same checks it always is. If the first attempt could use a check that the
    second one leaves out, it need not be, and then the first one stays.
  * It counts what the callee leaves, so it does not matter what the function itself had in the register before the call. After
    any other change the register holds what was computed. `mul` leaves something unknown in r1, and the `clr r1` behind it a 0
    without an assumption. Where ways meet, all of them must give the same number.
  * A **`Location_Value` fact** replaces the 0. A global one does so everywhere. One about the function is about its entry:
    there the stronger of the two counts, or the one about the function if they are equally strong. What a call leaves is
    then still 0 if that fact says 0. If it says something else, and there is no global one, the program does not
    follow the convention: the register is unknown after a call, and a switch that needs it is refused.
  * Nothing is assumed about what an ordered write (`arch.Register.write_orders_memory`) leaves, about memory, or about the
    way back from an unknown jump.
* **Checks that are left out:** what `x < y` or `x != y` turns away depends on y, which nobody knows. If there is no list because of
  such a check (`Unknown_Condition`), both attempts are made again without them. The others must limit the table by themselves, by
  the same rules. The source of the answer is `Heuristic` then, so `-no-heuristic` takes the list away, and the note names the
  check by the address of its branch: `leaves out the check at 0x0152`, or the first 8 and how many more there are. That can also
  be the jump of another switch: which of its cases was taken says something about its index, like a check.
  * The compiler's own check of a `switch` is one of the others, so for `if (x < y) switch (x)` the list is right. **It is too
    long if the check that is left out is the tighter one,** like that of n in `if (x < 100 && x < n) goto *table[x]`. In the random programs of
    `tables_random_checks_left_out` that is so for 434 of 1679 lists (26 %), and 237 of these are at least twice as long as the table. None
    misses an entry. These programs have 1 to 4 checks, at least one of them with a y (`<`, `<=`, `>=`, `!=`, a sum or a difference), the
    others mostly `x < n` with n up to 40, and every third a mask of 3 to 6 bits. y is one of up to 40 numbers in a row that begin at 0 to 3, and
    the table has exactly the entries that this leaves. Real programs have such a table far less often.
  * If only a check like that is there, the jump stays unknown, with the first reason: `Unknown_Condition`.
  * One that only needs an assumed zero, like `cpc r25, r1`, is not left out: the attempt with zeros uses it.
  * A check of something that is made from the index, through a phi or a load (`if (ok[x])`), is never left out: it says something about
    x that nobody sees, and can be the tighter one. That costs right lists: in about 10000 builds of small C programs, 169 jumps would get a
    list without this rule, each the right one, and it prevented no wrong one there. Wrong ones are only known from programs that were written
    against it, where the table has just the entries that `ok[x]` lets through. The rule stays, as nobody would notice such a list.
  * There also is no list if what is left has only an end that the type gives (see below), as for `if (x > 0 && x < y)`: there y is the end.
  * For `if (x < 5) goto *table[x & 15]` over an int, the upper byte of x is such a y: the target does not depend on it. The
    check is left out, and the mask gives 16 entries.
* **An end that only the type gives:** `if (x > 0) goto *table[x]` over a signed byte leaves 1 to 127, however long the table is. That is less
  than half, so it is a list, but only a guess: its source is `Heuristic`, and the note says `nothing but the type of its index may limit it`.
  Some examples, where s is a signed byte and u one without a sign:

  | what is left | the list | |
  |---|---|---|
  | `s > 0` | 1 to 127 | a guess |
  | `s > 0 && s < 10` | 1 to 9 | like any other: a check names the end |
  | `s < -100` | -128 to -101 | a guess: the type gives the begin |
  | `u >= 128 && u < 200` as two comparisons | 128 to 199 | like any other |
  | the same in one, `u + 128 < 72`, as avr-gcc writes it from -O1 on, and a jump with u | 128 to 199 | a guess: for a signed byte the type gives the begin |
  | `s >= 0 && s != 0` | 1 to 127 | a guess: `!=` names no end |
  | `k > 0` for `signed char k = s - 1` | k = 1 to 127 | a guess |
  | `s - 32 < 96` without a sign and a jump with s - 32, as gcc -O2 writes `case 32 ... 127` | s = 32 to 127 | like any other |
  | the same check and a jump with s, as for `table[s]` | 32 to 127 | a guess: s ends at 127 |
  | the same as gcc -O0 writes it, `s >= 32` | 32 to 127 | a guess, though the list is right |
  | `s > 0 && s < y`, where nobody knows y | none | y is the end, see above |

  The rules: what counts is what the checks leave, not how they are written.
  Each check is asked by the numbers of the last value that it and the jump have in common: for `signed char k = x - 1; if (k > 0) goto *table[k]`
  that is k, which ends at 127, and not x, for which it would be 128. That is so, too, if the check only looks at some bits of k, like
  `(int8_t)(k & 0xF8) > 0`, or at more than k, like `k + 3L > 5`, which is about 4 bytes.

  A check names the end if it refuses **the next number after the last one that is left**. Numbers that the index can never be are skipped: with
  `y = x & 0xFE` the next one after 28 is 30. The end comes from the type
  * if there is no next number: the last one is the highest number of the index, or the highest one that is not negative, or those above it are none
    that the index can be. The other end of the numbers does not count, so more than half of them further on is no next one. For a signed byte
    `(unsigned)x < 32767 && (unsigned)x >= 2` is no end, as only the negative numbers come after 127;
  * if the list begins at the lowest negative number, and the check that ends it gives that begin (`x < -100`, but not
    `x >= 128 && x < 200` as two checks). The index need not be able to be exactly that number: `int8_t y = 2 * x + 3` is always
    odd, so `y < -5` begins at -127. The numbers missing below the begin must not be more than are missing somewhere between two
    numbers that y can be. In an int, `k = x - 20` for a byte without a sign begins at -20, with thousands of missing numbers
    below it. That is a begin like any other, so `k < 10` names an end. If k was made from a sum, where only k itself is an index,
    any hole will do and the list is a guess: a signed byte in an int looks the same there;
  * if the check only takes single numbers away, never two that follow each other, like `x != 0` or `(x & 127) != 127`;
  * if the check leaves exactly half, like one of a sign: `(int8_t)(x + 1) >= 0` ends at 126;
  * if nobody can tell where the check ends k, because it looks at only one byte of an int k that also needs the carry of that byte, or at something
    else as well, like `(k > 0) & (x != 7)` in one calculation.

  So it matters what the jump uses: gcc makes `x - 32 < 96` of `case 32 ... 127` over a `signed char` and jumps with x - 32, for which 96 is an end
  like any other. At -O0 it checks x and leaves the check of the highest number out, or writes it as one of the sign. So there the right lists of
  switches over a `char`, `int8_t` or `uint8_t` with 127 as the last case, or -128 as the first, are only guesses, too. The same if x - 32 is an int
  that was made from the signed char: then nothing can be behind 95, and the check says nothing that the type does not say. As a
  byte, x - 32 goes on.

  What is not noticed, so that such a list is `Calling_Convention` like any other: an end that comes
  from a bit of a product, as `(x * 3 & 0x300) == 0x100` leaves 86 to 170.
  Nor is one that names the highest number of a narrower type: `i > 150 && i <= 255` for a byte without a sign in an int leaves 151 to 255. That
  looks like the check that gcc makes for `case 32 ... 127`, which also ends at the highest number that there is. And if k is
  checked as above, but the jump uses x, then x is all that they have in common, and `k > 0` leaves 2 to 128 as if somebody had
  chosen that. The same goes for the sign of a part: `int k = (int8_t)x + 5; if ((int8_t)(k & 0xF8) > 0) goto *table[k]` leaves 8
  to 127. That is the end of the lower byte, but k goes on to 132. Or only the lower byte is the index:
  `long k = (int8_t)x + 3; if (2 * k > 11) goto *table[(uint8_t)k]` leaves 6 to 130, but the byte goes on to 131, which is k =
  -125, and the check refuses that one. And a signed byte that is a part of a wider register ends at 127 only if the address has
  its sign. The AVR has no such registers. The same if only one bit of the upper byte is made from the sign of x: with
  `int k = x; if (x < 0) k += 512;` for a signed byte, k is 0 to 127 or 384 to 511. `k > 0 && k < 200` leaves 1 to 127, where x
  ends, but the check refuses 384, which looks like the next number. That needs code that copies the bit
  (`bst r24, 7; bld r25, 0`). avr-gcc writes this C with a skip (`sbrc`), so the upper byte is a phi, and the list is 1 to 199.
  Nor is it seen that a list begins at the lowest number of a signed byte y if the check is about an int made from y, and y was
  calculated, too: `int8_t y = 100 - x; int k = y + 41; if (k < 6) goto *table[k + 87]` leaves all from y = -128 on. The checks
  are asked by the numbers of x and of k, and neither begins at its lowest one there. The same if y has holes of different sizes,
  only one number is left, and the hole at the end of the type is wider than all others:
  `int8_t y = (x | 0x8F) * -7 - 4; if (y < -87) goto *table[y + 128]`.

  The other way round, a list can be a guess although a check names its end. gcc -O2 makes `x >= 0xFFFD` of
  `int c = -x; if (c < 1 || c > 3) return; goto *table[c - 1];` and jumps with `~x`. By the numbers of x the list ends at the highest
  one, 0xFFFF, which is the first entry; that the check has chosen the last entry, 0xFFFD, is not seen.

  **The order of the checks** can matter: they are added one after the other, the last one before the jump first, until they are a limit
  with a chosen end. `x < 128 && x >= 47 && x < 129` ends at the type, but two of the three already are a limit that ends at 128. If these
  are the last two before the jump, the source is `Calling_Convention`, otherwise `Heuristic`. With a check that is left out (`&& x != y`) it
  is a list in the first case and `Unknown_Condition` in the second.
* **No list is `Proven`.** Nothing in the file says how long a table is. The length is taken from the checks and
  masks before it, and in rare cases these are weaker than the table is long, so that what lies behind it counts, too. So
  the source of an answer is `Calling_Convention`, or that of a weaker `Location_Value` fact that it needs, or `Heuristic` if a check
  is left out or only the type gives the end. A stronger fact, also the user's, does not raise it.
* If the function has **another exit to somewhere unknown**, control could come back from there behind the conditions.
  The result then says that it assumes otherwise (`unknown_ways`). With two switches in a row that is so only until both
  have their targets. What is assumed for the other list is not named.
* All work is bounded: the walk back through the calculation and the conditions, and the operations for all
  combinations. A search for cuts has budgets of its own, so it never costs a list that is found without it. Whoever
  reaches a bound gets `Too_Long`, never an answer without the rest. Only the search for phis that are a number has no
  bound, as its time grows in proportion to the size of the function.
* The answer is about one jump in one function. **The code of a jump can belong to several**, and each comes to it with
  its own table, while a `Jump_Targets` fact is about the address. For shared code like `__tablejump2__` the jump to ask
  about is therefore the constant one that leads there, in a form that has a copy of the shared code for it.
* The code of the cases is not in the form as long as the jump has no targets. It can lead back to before the jump and
  change the index there, so an answer has to be checked again in the form with the cases, which works the same.
* Accepted: a program that writes to its own flash (`spm`) can change a table; the file's bytes are used all the same.

**From answers to facts.** `tables.update` (`src/tables/update.odin`) is `functions.update` and a loop around it. `session.update`
calls it, and whatever wants the functions of a session has to do the same. It runs `functions.update`, asks `find` about
every computed jump without targets, adds facts, and starts over, until a round changes nothing. The comment on it has the
reasons for all of this:

* **Jumps through shared code.** If a constant jump leads through straight code to a computed one (a site, see "Rules
  for layer 1"), the fact is for the site, and each site has only its own targets. So with 40 switches that jump to
  `__tablejump2__` there are 40 facts, and the function has the cases of its own switches only. `find` is asked in a
  function in which all sites without targets are taken as computed jumps (`copied` of `functions.build`), because
  only there each has its own copy. It does not matter if one function has several of them, if two functions share
  one, or if the shared code is a known function. The `ijmp` of the shared code gets a fact only in the cases below.
  **If one of the functions that have this `ijmp` has a site with a list of its own that leads there, the `ijmp` never
  gets the cases of several switches:** an unknown jump is better than that. In code that is not straight the site itself can
  be one of several functions. If their lists for it differ, it gets the one that has all targets of the others: they come
  to the middle of the same switch and know more about its index. If none has them all, these are several switches, and
  neither the site nor the `ijmp` behind it gets a fact. But all of them must have an answer for the site. If a single one
  has none, for example because the site never runs there, the site gets no fact, nothing says that these are several
  switches, and the `ijmp` can get the list for all, as without a site.
  * Shared code that **is a whole switch**, with the check of its index, has the list itself, and the jumps to it are
    plain jumps. That is so if every function that keeps the jump in there has the same answer for it. A function
    keeps it if it still has it with all sites cut off: it runs into the code, a branch leads there, or it begins
    there. So a tail call to a function with a switch stays one, and in `for (;;) switch (x & 7)` the end of each case
    goes back to the one switch.
  * If the way of a site leads over another constant jump, the inner one is asked first. If it is the end of a whole
    switch, or only one function has it, that one gets the list: the code up to it is not shared then.
  * A site can have no answer, for example because it never runs: gcc leaves such ways when it copies a check. The other
    sites keep their lists, but the function still has the jump in the shared code, which stays unknown, and so the
    function stays open. Value ranges can close it, by cutting off the ways that never run (5.3 in `ROADMAP.md`). If two or
    more of these ways meet at the jump in the shared code, only the checks that all of them have count there. If these are
    a limit, the jump gets a list, and the function is closed.
  * A site with a fact from somewhere else is not looked at, nor one with a jump on its way for which there is one or
    for which our answer is switched off. So a user's fact at the `ijmp` of the shared code holds for all that jump
    there, as long as there is none at the site. While a fact at a site is switched off, the jump in the shared code
    gets none either, or the list would come back there.
* **All functions that have the jump are asked,** each with its own form. The fact is the union of their lists (but
  not for a site or a jump behind one, see above: there one list must have all, or they have to be equal),
  has the weakest of their sources, and its note names everything that one of them assumed or left out. If one
  refuses, there is no fact.
* **Every fact is checked again** on the functions that it leads to. The loop ends only when `find` gives exactly the list,
  source and note of every fact, on forms with the cases of all jumps. A list that got longer replaces the old one. A fact
  without an answer is dropped, and its jump stays unknown for the rest of the update. So does one whose source goes to and fro between
  one that is switched off and one that is not: the cases can lead back and make a check useless that was needed without them.
* The note names all that this answer assumes: always "its index is limited to its length", and where it is needed also `r1 = 0`,
  `eind = 0`, "leaves out the check at 0x0152", "nothing but the type of its index may limit it" and "no way back from unknown
  code". `r1 = 0` is about the entry of the function, `r1 = 0 after calls` about calls, and `r1 = 0 also after calls` about both. If
  facts give two numbers, both are named: `r1 = 1, r1 = 0 after calls`. `-facts` shows it:

  ```
  ; Jump_Targets 0x029c: Calling_Convention says targets 0x01b8, 0x01c4, ... 0x0254 (complete) (jump table, assumes its index is limited to its length, eind = 0)
  ```

* A jump for which there is a fact from somewhere else, such as the user's, is not looked at. A fact that is switched off, by
  `disable` or with its source, stays visible and does not count (but see "Shared jumps are bounded"). Like all derived facts they are not saved.
* **The results are those of a new session** with the same decisions. For that, every change of the facts takes all
  jump-table facts back first. So the functions with a switch are built again after each change, and their facts get new ids.
* Without an unresolved jump there is no SSA form and one run of `functions.update`, as before. `Updater.forms` and `.runs` count
  both.
* **It is bounded** by `MAX_ROUNDS` (64) rounds. A round finds all switches that can be reached, and the last one
  only checks, so switches can lie 63 deep in the cases of others. Beyond it, the error `.Tables_Not_Converged` is a warning like `.Not_Converged`:
  the results are valid, but without any jump table at all, also without those that had nothing to do with it.
* **Shared jumps are bounded, too.** This is about jumps that several functions have, so not about sites with targets of
  their own. Each function with such a jump gets the cases of all, so the time grows with the square of their number.
  For each shared jump the update multiplies the number of functions with the code behind the list, and if the sum is
  above `MAX_SHARED` (100000 instructions, about 1 s in a debug build), **no shared jump** gets a fact. Jumps of one
  function do not count and keep theirs, and lists that are switched off do not count either, but if there is too much
  without them, their facts go like the others. The jumps that the fewest functions share are asked first, and as soon as
  the lists found so far are too much, no other one is asked. `Updater.too_much_shared` says if that was so. The
  listing has a line about it, and the JSON the warning `Shared_Jumps`, which the website shows, too.
* All these facts assume something, and the `Proven` `No_Return` claims that rest on them do not show it (see "Functions").
* **Known limits,** besides those of `find`. Only jumps that are shared or have no check give wrong results: functions that are too
  large, and possibly a wrong guessed entry. The others leave jumps unknown, which is reported, or take time.
  * **Shared code that is not straight,** or that is reached by a branch, a skip or by running into it, has one list
    for all that come there. Two switches in one function then stay unknown, and so do two functions with different
    tables if one of them also has a site with a list to that code, or if they share a site behind a branch in there
    (`breq J; nop; rjmp J; J: nop; ijmp`): it gets no list either. If all of them only branch there, or their sites
    have no answer, each function gets the cases of the others. For a site that they share it is enough that one of them
    has no answer for it. The same for any shared `ijmp` at which one source of our answers is switched off and the answer
    has the other one, as its sites are plain jumps then. With about 20 to 35 functions of ordinary size `MAX_SHARED` is
    reached, fewer if their cases are long, and all these switches stay unknown. `__tablejump2__` is straight, and avr-gcc
    jumps to it, so there each of these jumps has a list of its own or none.
  * **Several ways that never run, to one shared `ijmp`:** the list that the `ijmp` can get then may be longer than those of
    the sites. With `x < 100` around all of it and `x < 10` before each jump, the site has its 10 targets and the `ijmp`
    has 100, as only `x < 100` holds for all ways that meet there. The function then has code that is not its own. Only
    seen in made-up programs.
  * **A mega2560 image without its device.** The trampolines of the linker (`jmp` to a case, one for each entry of a
    table) lie behind the vectors and are taken for more of them. So each case is a function that has the rest of the
    switches' function in it, and all of them share the jumps. `MAX_SHARED` leaves them unknown if one function has many
    switches with many cases: what counts grows with the square of the number of all cases. At -Os 10 switches of 10 cases
    are too much, and 10 of 8 or 6 of 12 are not. With the device given all are found.
  * **A site that several functions share, with address tables:** if all cases of one table are also cases of another
    one, it looks like one switch, and one function gets the other cases, too. Not known from a compiler.
  * **A check that gcc left out.** After `default: __builtin_unreachable()` nothing checks the index of a switch. If a case
    of another switch goes to it with a higher one, the list has what the code reads behind the table, and no case.
  * **A check on each way.** gcc -O2 copies the check of an index to the end of a loop, and the ways meet only behind
    it, right before the jump. Each way limits the index, but no check holds for the phi of both, so `find` says
    `Unlimited`. These switches stay unknown.
  * A site needs an SSA form of a copy of its function in every round, and what has no list at the end is asked again and
    again. `find` does the same calculation only once in an update, also for several functions (`src/tables/done.odin`).
    That is where the time went with many functions that share jumps: a program of 170 such functions took 22 s with
    -o:speed, and now takes 1.3 s.
  * **`MAX_SHARED` does not bound the time.** It counts what is known before a run of `functions.update`, so it works one
    round late if that run finds many more functions with the same jump. How long that takes depends on the
    code. In a debug build, with a first switch whose 8 cases call all the other functions: about 9 s for 100 functions and
    1000 instructions in each case, 3 minutes and 2.3 GB for 600 functions and 4000 instructions, and all of it is thrown
    away. Below the limit every round costs a run: 33 switches with 8 cases of 6 instructions, each in a function that a
    case of the one before calls, take 10 to 15 s.
  * If a wrong first list has led to code that takes the answer of another jump away, both are dropped.
  * Below `MAX_SHARED` each function that shares a jump gets the cases of all, as the fact does not know who jumps. So they
    are larger than they are, and share blocks. A case of the other function can then look like a tail call to the code that it
    jumps to, which gives a wrong guessed entry (seen with made-up code whose shared `ijmp` lies before both functions).
  * The time is quadratic in the number of switches in one function: 400 in a row took about 3 s in a debug build.

## Session library

Package `session` is what other programs link against: a binary with its facts and results in
one value, without printing and without ending the process. The command line tool
(`src/main.odin`) is such a program and the longest example.

```odin
s, err := session.open({binary_path = "fw.hex"})
if err.kind != .None {
	defer session.error_destroy(&err)
	... // show err.text
	return
}
defer session.close(s)
session.set_fact(s, facts.make_key(.No_Return, facts.function(0x106)), facts.No_Return_Info{no_return = true})
session.update(s)            // s.analysis, s.code and s.fs are up to date now
save_err := session.save(s)  // to fw.hex.holodec
```

* `open` reads the state file (the project file) first, then the binary from its path or from bytes
  in memory (also empty ones: only `binary = nil` reads the path), then picks the device and adds
  the entry seeds. It does not analyse; before the first `update` the results are empty.
* **What a file is, its first bytes say,** not its name (`src/session/files.odin`): `PK\x03\x04` is a
  project, `{` (white space may come first) an old JSON file. Anything else can only be a binary.

  | given | state file |
  |---|---|
  | `fw.hex` | `fw.hex.holodec`, else the old `fw.hex.holodec.json`, else none |
  | a project P, as the binary or alone as `state_path` | P, with the binary in it |
  | a binary and `state_path` P | P, a project or an old JSON file; else, if P ends in `.holodec`, the old `P.json`; else none |
  | a project and `state_path` | error `.Two_Projects` |
  | bytes, with or without a name | only `state_path`: an upload must not pick up a file by its name |

* **What a project could not hold is not read either:** a binary over 64 MiB, also as bytes, is
  `.Binary_Unread`, and an old JSON file over 16 MiB is `.State`. A file with a known size is refused
  before it is read, a pipe as soon as it has given too much. An AVR image cannot get that large (8 MiB of
  flash are 23 MiB of Intel HEX), only the debug info of an ELF could: `avr-strip -g` removes it.
* **The binary must be the one in the project,** else the error is `.Binary_Changed`: saved facts are
  addresses. The bytes count, not the file name, so converted line ends in a `.hex` make another binary.
  `replace_binary` uses the given one with all decisions, and the next save puts it into the project,
  where the old one is gone. An old JSON file does not know its binary, so nothing is checked.
* **Old JSON files are only read.** If the project P is missing and there is an old `P.json`, its
  decisions are used, and the first save writes P. While both exist only P counts. `state_note` says
  both, for the user. All this only if P ends in `.holodec`: `fw.json` may have nothing to do with
  `fw`. Saving to an old file that was named by `state_path` is the error `.State_Old`; import it instead,
  after renaming it if it has the name of a project.
* **Device, overrides and options** (`src/session/options.odin`) of the project are used together with
  what `open` is given. A given device replaces the saved one and the saved overrides, as these correct
  that one profile. Given overrides without a device are added to the saved ones, and given options
  always. `Session.device`, `overrides` and `options` are what is in effect, and `save` writes them;
  `state_device`, `state_overrides` and `state_options` are the part that came from the project, for the
  listing. The core of an ELF is a result and is not saved. A saved name that this version does not know
  is a `.State` error that names the file, except for a device or override that a given device replaces.
  `.Device` is only about a given device, or an ELF for avrtiny.
* **Command lines of programs.** `parse_open_flag` puts the input file, `-device=`, `-project=`, the
  overrides and the options into `Open_Options`, and `write_flag_error` has the text if that fails. Programs
  use these and `facts.fact_from_flag` with `facts.write_cli_error`, so that a flag means the same in all of
  them. `parse_file_flag` is for a program's own flags with a file. A program sets `state_must_exist` itself
  if `-project=` was given and it does not create that file. A new row in `option_names` or
  `avr.override_names` is parsed at once, but the usage texts are written by hand.
* **Looking at decisions and forgetting them** (`src/session/decisions.odin`). `write_decisions`
  (`-decisions`) lists what is in effect, one line per decision, which right after an `open` with nothing
  but files is what is saved. The text has no paths, revisions or times, and backslashes, control and
  bidi characters in names and notes are escaped, so git can compare it (see the main `README.md`). Every
  line ends with the flag that removes it. `Open_Options.forget` (`-forget=`) leaves out saved decisions
  before the device is chosen and the entries are added, so the order is fixed and the next save drops them:

  | `-forget=` | what goes |
  |---|---|
  | an address | user facts and suppressions on it, as code, function or call site, whatever their kind |
  | `global` | user facts and suppressions without an address |
  | `device` | the device and all overrides; there is no way to forget one override alone |
  | `no-default-entry`, `no-guess` | the option |
  | `no-heuristic`, `no-proven`, `no-calling-convention`, `no-binary-metadata`, `no-user` | the disabled source |
  | `all` | everything |

  Something that is not saved is the error `.Not_Saved`, also if it is given on the command line, and then
  nothing opens. What is forgotten is not checked: `device` mends a project with an unknown device or
  override, `all` also one with unknown options or invalid `decisions.json`. In an open session
  `forget_address` does the same for an address; the other changes have procs of their own.
* **Export and import.** `decisions_to_json` and `export_decisions` (`-export=`) give the facts,
  suppressions and disabled sources in effect, byte for byte the `decisions.json` that `save` would write.
  An existing file is an error, never replaced, and a failed export leaves no file. A name that a later run
  would take for the project is also an error: `state_path`, `<binary>.holodec`, or one of these with
  `.json` behind it. So is a name that a save uses (`-temp`, `-journal` or `-lock` behind the project's),
  as the next save would remove the file, and on Windows a stream (`a:b`), as that makes an empty `a`.
  `check_export` finds such errors before a save that comes with an export, and `check_export_name` only those
  about the name, for other files that a program writes.
  `import_decisions` and `import_file` (`-import=`) replace all of them by those of a document, an old
  project file, or a project with the same binary (another one is `.Binary_Changed`; JSON does not say
  what it was made for). More than 16 MiB of JSON are refused, by an export, too. Device, overrides and
  options stay. Everything is checked first; then the decisions go into a new fact store with the seeds, as
  in a long session (below), so the results are empty until `update`. Only `save` writes them to the project.
  The command line checks the export before the save and exports last, so not at all if there are no entry
  points or the save fails.
* Facts are changed with `set_fact`, `remove_fact`, `set_fact_enabled`, `set_source_enabled` and
  `apply_flag` (a parsed command-line flag). They name a fact by key and source: ids last only
  until the next change or update. The packages below may read a session, never change it.
* Errors are values: `kind` for decisions, `text` for the user, plus the error of the layer below.
  "No entry points" is no error here; the caller decides what to do about it (the command line
  refuses the run before it saves).
* `save` writes binary and decisions to the project, whatever the results look like. If somebody else
  has changed the file since this session read or saved it, the error is `.State_Changed` and nothing
  is written; the session can go on, and the next save compares again. `overwrite` saves anyway, also
  if the file is gone (not offered by the command line, which says to run the command again); the
  positions of blocks that were in it are lost then. While
  another program uses the file, `open` and `save` wait for up to `lock_wait` (1 s), then the error is
  `.State_Locked`. On Windows a file that may not be read also takes that long to be reported.
* `state_changed` says whether others have changed the project since this session read or saved it: `Same`,
  `Changed` (also if there is one now and was none), `Gone`, `Busy` (ask again) or `Unreadable`. It is
  meant to be called every few seconds. While size and time of the file stay the same it does not open it. As
  a file time can be up to 2 s coarse, it goes on reading until the contents were the same 3 s after it first
  saw that time. Then it reads only the manifest and the decisions, about a millisecond for a small project; a
  save of another program in that moment tries again. The answer is `Same` if only other members have
  changed, without a state file, and for an old JSON file. A new version of the binary's own file
  is not noticed either. On Windows a file that is just being replaced looks like one that cannot be read, so
  `Unreadable` can take 30 to 60 ms there, and so can `Gone`.
* **Positions of blocks** (`src/session/layout.odin`): where the user has put the blocks of a drawn graph.
  `function_layout` gives those of one function, `set_function_layout` replaces them (an empty list
  resets them) and saves them at once. They are no decisions: they change no result, are not in the
  exports, and `forget` and `import` leave them alone.
  * Saving them changes neither the revision nor the decisions, so it never makes a save fail, and
    `state_changed` stays `Same`. The other way round it does not matter that others have saved decisions,
    only that the project still has the same binary.
  * Each call replaces the whole entry of its one function in what the file holds at that moment. So nobody
    loses other functions, and for one function the last one wins, also over blocks that somebody else has
    moved since the caller read them. Positions of blocks that do not exist any more are given as well, to be
    ignored when drawing; they are gone from the file once the caller sets that function without them.
  * `function_layout` reads the file each time, as `state_changed` does not tell when others move blocks. After
    an error the positions are unknown, not empty: do not save new ones over them.
  * A damaged, too large or newer `layout.json` is no obstacle for `open` and `save`, which keeps it as it is.
    `function_layout` says what is wrong (`.Layout`), and `set_function_layout` refuses to write over it.
  * Without a project no file is made. The positions are in the memory of the session until there is one:
    `save` writes them right after the decisions (if only that fails, `layout_note` says so), and so does the
    next `set_function_layout` if another program has made the project meanwhile. A program that replaces its
    session by a new one calls `hand_over_layouts` before it closes the old one: that saves them, or moves them
    into the memory of the new session if they cannot be saved.
* The options are the decisions that are neither facts nor about the device: `No_Default_Entry`
  (`-no-default-entry`, saved as `no_default_entry`) and `No_Guesses` (`-no-guess`, `no_guess`). The
  overrides are saved as `pc3`, `rampz`, `eind` and `no_isa_check` (`avr.override_names`).
* **SSA forms** (`src/session/ssa.odin`). `function_ssa` gives the form of the function at an entry, built when
  somebody asks for it, so an update takes no longer. The session keeps it until an `update` builds that
  function again or drops it, or the results go as a whole: with an import, a new fact store (below) or
  `close`. That is enough, because a form depends only on its function and on lifted instructions, which never
  change. Everything else that has a part in it (known targets of a jump, calls that do not return, what is an
  entry) makes `update` build the function again. An error is `.Ssa`, or `.No_Function`; it is not
  kept, so the next call tries again. `write_ssa` appends what `-ssa` prints and keeps all the forms.
  `parse_ssa_flag` reads that flag.
* `write_listing` and `write_facts` append what the command line prints (the listing, and `-facts` with
  its empty line in front) to a `strings.Builder` of the caller. Call `update` first, also after a
  change of the facts: they print the results as they are.
* **Long sessions.** Facts that were taken back stay in the store, and while facts contradict each
  other every `update` adds all claims and guesses anew (see "Functions"). So when the store has
  grown by more than `growth_limit` (4096 facts) and to more than twice its size after its first
  update, the next `update` that has something to do starts a new one: it copies the decisions
  (`facts.copy_decisions`), adds the entry seeds and starts a new `Analysis`, as a save and reopen
  would. Results and errors are the same, and nothing is lifted again. One exception: if two
  functions guess the same entry, the reason in the listing can change to the one a reopen gives
  (the fact added first wins, see "Functions"). And the user facts that were replaced or taken back
  are gone from `-facts`, all ids and pointers into the store are invalid, `analysis.built` has
  every function, and the counters of the analysis start from zero.
* Ownership: `open` returns a pointer, as a session holds pointers into itself. Everything in it
  belongs to it and uses the allocator given to `open`, except for the texts and lists inside facts:
  they are in the fact store's own arena, with pages from the system, and so is every SSA form in one of its
  own. `close` frees them all. The caller
  keeps what it passed in, and frees error texts with `error_destroy`. The comment on `Session` says
  how long pointers into it are valid. No proc leaves scratch in the caller's
  `context.temp_allocator`.
* One thread at a time per session; the caller locks. Several sessions are independent.

## JSON export

Package `export` writes what a session has found as JSON, for other programs and for the website. The
types in `src/export/format.odin` are the format: their field names are the ones in the JSON. The format
may still change; the number says when.

```odin
data, err := export.to_json(s, {ir = true})               // the whole document, the caller's
part, found := export.function_part(s, 0x0610, {}, arena) // one function with its instructions
write_err := export.write(&sb, part)                      // a part, or a struct with `using _: export.Function_Part`
```

* **One document,** compact, on one line. `holodec_export` (1) goes up when a field changes its meaning or
  goes away, not for new fields or new kinds of warnings: a reader ignores what it does not know, and a
  warning has its text. The parts (`program_part`,
  `function_part`, `listing_part`, `facts_part`) have the same types and contents and are made by the same
  procs, but only what is asked for. They leave out the number, which belongs first in the answer they are put into.
* **The SSA form of a function is only in a part of its own** (`ssa_part`), not in the document, which would be many times as
  large with it. `ssa` has the lines of `-ssa` (or `-ssa=all`) for this function, so that nobody has to parse them:
  * `blocks` with `number`, `kind`, `addr`, `predecessors` and `successors` (numbers, one for each edge, so one can be there twice)
    and `lines`. The first line is the head of the block, the last one says where it goes.
  * A line has the `addr` of its instruction or null, the `value` it defines or null, and `pieces`, which together are
    the line. A piece is a string, or `{"text", "value"}` for the name of a value, or `{"text", "block"}` for that of a
    block. `site` is there for a line whose `addr` is in shared code: the address of the jump that it runs for. The same
    address can have lines for several of them.
  * `op` of a line says as data what the line does, e.g. `{"kind":"Sub","args":[0,4]}` for `r24.2 = sub r24.1, 0x1`. It is null for the
    head and for the list of the values at the entry. The operation that computes a value is there only once: in the line
    that defines it. The last line has the one that ends the block. Fields that say nothing for a `kind` are not there,
    but `args` always is: `[]` for `Goto`, `No_Return`, `Undefined` and `Result`.
    * `kind` is the name of the operation (`ir.Op_Code`) or `Phi`, `Call`, `Intrinsic`, `Ordered_Write`, `Result`; for the
      end `Goto`, `Branch`, `Switch`, `No_Return`, or how the function is left: `Return`, `Tail_Call`, `Unknown_Jump`,
      `Not_Lifted`. `None` is an end that is not known.
    * `args` are indices in `values`. A phi has one for each of the `predecessors`, in their order. A load has the
      memory and the address, a store also what it writes, an intrinsic every space, an ordered write what it writes and
      then every space. `Add` and `Sub` can have a third one, the carry or borrow into them, and `Concat` has the low part
      first. A call or exit has only its target there; what the registers and spaces hold is in `state`, as
      `{"reg", "value"}` or `{"space", "value"}`.
    * What the text leaves out is null in `args` and missing in `state`, and `left_out` counts both. The complete text has
      all of it, and never this field.
    * `offset` and `bits`: an `Extract` takes `bits` bits from bit `offset` on. `Carry` has only `bits`, how many low bits the
      carry comes out of. An `Ordered_Write` has both if the short text writes an extract in its place: `set if.1 = r24.1[7:1]`
      writes these bits of its first argument.
    * `space` of a load or store, `reg` that an ordered write writes, `intrinsic` with its name. A `Result` has the `reg` or
      `space` that it is, and `result_of`: block and line of the call, intrinsic or ordered write, which is no value.
    * `cases` of a switch are the addresses for the block's `successors`, in their order; one successor more is for any
      other address. `through` of a `Switch` or `Unknown_Jump` is where the shared code starts that the jump runs
      through. The successors of a `Branch` are where it goes if its argument is not 0, and else.
  * `values` has every value that the lines name, in the order of the text; `value` is an index in it. `name`, `kind`, `reg` (the register
    it was first written to), `bits`, or `space` for the contents of a whole space, `instructions` it comes from
    (a value at the entry, a phi and a constant have none of their own, only those of values they have replaced), and
    `defined`: the block and the line in it that define it. That is null for a constant, and in the short text for a value at
    the entry, which has no line there. A piece can differ from `name` only for a constant that is a code address: `0x0006` for `0x6`.
  * `uses` counts the pieces that name the value, without the one that defines it: what can be marked in this text. The short text leaves
    out uses, like those of a register that a call is handed unchanged, so 0 does not mean that nothing uses it.
  * Without an SSA form `error` says why, and `blocks` and `values` are null. A lack of memory is not told there: `ssa_part` returns
    `.Out_Of_Memory`, and `/api/ssa` answers with 500, so that no page keeps it as the answer for this function.
  * Names and numbers are made for one answer. They must not be saved or compared with those of another one, also not between the
    short and the complete text. Simplifying the form later will change which lines and values there are, not this format.
* **Two sets of blocks.** `functions[].blocks` are the function's own blocks, the ones `-functions` counts.
  `listing.blocks` are those of the discovery, which the listing prints: they are also split where other functions jump
  in, and name all functions they belong to. `vfprintf` in `fibrec.elf` has 2 own blocks and 3 in the listing. A block
  with `through` ends with a jump that goes through the shared code at this address, and its `edges` are where that jump
  goes from here. In the listing such shared code has blocks of its own. If all who come there have targets of their
  own, `functions` is `[]` and `run_through` is true: then an `indirect` jump at its end goes where each of them says.
  `block_count` is the number of own blocks and always there, also where `blocks` is left out.
* **Instructions are there once,** by address, as code can be shared. A block has its start and the number of
  its instructions; each one starts where the one before it ends. They are taken from the blocks and never from
  `blocks.Store.instrs`, which also has what an earlier state of the facts reached.
* **Every 64-bit number is a string,** as JavaScript cannot hold it: addresses as in the listing (`"0x0028"`),
  sizes and other values as `"0x30"`, a stack delta in decimal (`decisions.json` has a number there). JSON
  numbers are only counts, indices and small sizes. Ranges have an exclusive end, also `memory` and `regions`.
* **Names** are those of the Odin enums, and for the rest the tables in `src/export/export.odin`,
  `session.option_names` and `avr.override_names`. `export_enum_names` lists all of them: a renamed enum
  value changes the format. Key and value of a fact are named as in `decisions.json`.
* **Missing things:** a list with nothing in it is `[]`. `null` is "there is none" (`name`, `no_return`, `elf`, the
  `addr` of a warning, `device.from`, `next`). Left out are only `blocks` and `ir` where they were not asked for,
  `source` and `note` of a reason that is no fact, `functions` of an own block, `through` and `run_through` of a block,
  `through` of an `op` and `site` of a line where there is no shared code, and the fields that a key or a value does not
  have. An edge has `tail_call` (true or false) in an own block and `tail_call_in_listing` (`no`, `yes`,
  `except_target`) in the listing, where one jump can be both.
* **Text is raw:** names and notes from the binary or the project are only escaped as JSON, and bytes that are
  not UTF-8 become U+FFFD. Whoever shows them has to escape them.
* **The same results give the same bytes:** no times, folders or counters. The facts on a key are sorted by
  source, the strongest first, and not by when they were added. As in `-facts`, a user fact that was taken
  back or replaced stays there as `retracted`, until the session is opened again or `update` starts a new
  fact store (see "Long sessions" above). The exception "two guesses for one
  entry" (see "Functions") is the same as in the listing.
* Call `session.update` first; after its error `.Fact` there is nothing to export. `converged` is false, with a
  warning, after `.Not_Converged` and `.Tables_Not_Converged`: both have the kind `Not_Converged`, and the text says which. `Shared_Jumps`
  is the line of the listing about shared jumps (see "Jump tables"); `converged` stays true. "No entry points" is only a
  warning here. The structs of a document or a part hold texts of the session and many
  small allocations: give them an arena, and write them before the session changes. The written JSON is
  independent of the session.

**In a file.** `export.write_file` (`-json=FILE`) writes the document to a new file `holodec-<number>.tmp` in the
same folder and renames it, so there is never a part of one, and after an error the old file is as before; a
killed process can leave the `.tmp` file. The results can be made again, so an existing file is replaced, but only a
regular file that starts with `{"holodec_export":` and may be written to. Links are not followed. The
binary and the names that `check_export_name` refuses are errors, too. `check_file` finds all this
without writing; the command line asks it before `-save`, so a refused name saves nothing. It writes the JSON after the
save and before `-export`, whose new file would be in the way of a second try. `-json=-` writes the same bytes to stdout
and leaves out the listing; notes go to stderr. Without entry points (exit code 2) there is no JSON, and
`.Not_Converged` and `.Tables_Not_Converged` are only warnings.

## Website

Package `web` answers the requests of the website from a session (`web.App`), in the JSON of the export.
`web.respond` gets a `Request` and gives a `Response`, both plain data, so most tests need no server. Only
`serve.odin` knows sockets, see "The server" below.

| path | answer |
|---|---|
| `/`, `/app.css`, `/app.js` and others | the files in `src/web/static`, which are built into the program (`STATIC_FILES`) |
| `/api/state` | `binary`, `project` (the file the decisions were read from, or null), its `revision`, `reload_error` or null |
| `/api/program` | `program`, `warnings`, `symbols`, `call_graph`, `functions` without their blocks, and `project_id` |
| `/api/function?entry=0x0610[&ir=1]` | `function` with its own blocks, its `instructions`, and `layout`, see "Moving blocks" |
| `/api/ssa?entry=0x0610[&detail=complete]` | `ssa`: the SSA form of the function as `-ssa` prints it, or as `-ssa=all`; or why there is none |
| `/api/listing?from=0x0000&count=200[&ir=1]` | up to `count` (1 to 500) blocks of the listing, their `instructions`, and `next` |
| `/api/facts` | `facts`, `suppressed`, `disabled_sources` |
| `/api/export` | the whole document, the same bytes as from `-json=FILE` |
| `/api/layout` | only POST, see "Moving blocks" |

* **Every JSON answer of `respond`** starts with `holodec_export` and, except for `/api/export`, `state`: the number of the
  session it comes from (`App.state`). A page must not mix answers with different ones. The first one is the time of
  the start in microseconds, so that a page which stayed open sees that the program was started again.
* **`project_id`** in `/api/program` is a hash of the full path of the project file, or null without one. It is no part of the
  export: a page tells by it that the server was started again with another project of the same binary.
* **A changed project is loaded again** by `web.refresh` (`src/web/reload.odin`), which the server calls before
  `respond`. It acts only on a GET of `/api/state` that `respond` will answer: a refused request or a HEAD never
  starts anything, and `respond` itself changes no result: it only lets the session keep the SSA forms that
  `/api/ssa` asks for. `refresh` asks `session.state_changed`, opens a new session with the
  same options and flags as at the start (`web.open_session`, for both), and only if that has results does it
  replace the old one and raise `state`. No entry points and facts that contradict each other are no reason to
  refuse it. Positions of blocks that were only in memory go along (`hand_over_layouts`).
  * **Otherwise the old session stays,** and `reload_error` says why: what `open` says, or that the project is
    gone. It has the path as the user gave it, not only the name. It is null again once
    the project is as it was or could be loaded. While another program is using the project nothing changes, and
    the page asks again.
  * **A failed reload is not repeated with every request:** only if the size or time of the project or of the
    binary's own file is another one, or 10 s after it has failed (50 times as long as the attempt took, if that is
    more, but at most 2 minutes). Only while a file is locked is it tried each time, for 0.1 s at most.
  * Not noticed: a new version of the binary's own file, and an old JSON file. Restart for these.
  * An `App` without `input` (filled by hand, as in tests) never loads anything.
* **Checks,** before anything else: the target starts with `/`; exactly one `Host`, which is `127.0.0.1:PORT` or
  `localhost:PORT` with the port that is really used; no `Origin` or exactly one with such a host; no
  `Sec-Fetch-Site` or exactly one that is `same-origin` or `none`. Otherwise the answer is 403. They keep out other
  websites, not other programs on the same computer. A method other than GET and HEAD is a 405, for
  `/api/layout` one other than POST.
* **Queries are strict:** a name that the path does not know or that is there twice, a missing one, and a value in
  another form than above are a 400. A path or function that does not exist is a 404. After the update error
  `.Fact` there are no results, and all that needs them is a 500. These errors are JSON with `state` and `error`,
  the ones of the checks are plain text. None repeats anything from the request.
* **`respond` adds the fixed headers** (`FIXED_HEADERS`: content security policy, `no-store` and others) to every
  answer it gives; there is never a CORS header. Whoever sends an answer sends all its headers. For HEAD the body is the
  one of GET, of which only the length may be sent.
* **Memory:** the body is in the allocator given to `respond` or a constant. Nothing points into the session or the
  request.
* **Text from binaries is hostile.** The server puts it only into JSON. The page may only use `textContent` and
  `createElement` for it; `web_page_has_nothing_forbidden` searches the files for anything else, for scripts inside
  the page, and for addresses of other websites.

### Moving blocks

Where the user has put the blocks of a graph is the only thing the website writes: `layout.json` in a project that
exists (see "Positions of blocks" in "Session library"). It never makes a project, and no other member, not even the
revision, changes. So `/api/state` stays the same, and a page does not load everything again after its own save.

* **`layout` in `/api/function`** is next to the parts of the export, but no part of that format:
  * `blocks`: `start`, `x` and `y` of the blocks that were moved, without those that the function no longer has. Null if
    they are not known. `error` says why then, and a page must not save new ones over them. `busy`: only because
    another program is using the project, so ask again.
  * `only_in_memory`: there are positions, of this or another function, that are in no project. They are gone when the
    program ends, unless there is a project by then. The page should name `holodec FILE -save`. `note`, if not null,
    says why they are not in the project that there is.
* **`POST /api/layout`** with `{"state": N, "entry": "0x0610", "blocks": [{"start": "0x0610", "x": 40, "y": 120}]}` replaces
  the positions of one function's blocks; no blocks puts all of them back. The answer has `only_in_memory`.
* **Positions of blocks that the function does not have now stay** in the project when others are saved: a fact that somebody tries and
  takes back changes the blocks for a while. `post` reads and adds them itself, as a page does not know them. Only a POST without
  blocks removes them, or one with so many that there is no room for both (`LAYOUT_BLOCKS_MAX`). If they cannot be read, nothing is saved.
* **A POST is carried out only by `web.post`** (`src/web/layout.odin`); `respond` never writes a file. `web.takes_body` tells from the
  headers whether a request is one that `post` takes. For all others the body is never read. `post` makes all
  checks again, as a project can be loaded again while the body is on its way.
* **What it must have,** besides the checks of every request: exactly one `Origin` (a missing one is refused, too),
  one `Content-Type` that is `application/json` to the letter, without `charset`, and one `X-Holodec: 1`. A page of another
  website cannot send the last two without a CORS answer, which we never give. Otherwise it is a 403.
* **The other refusals:** 411 without a `Content-Length` (so no chunked body), 413 for one above `BODY_MAX`, 256 KiB, which has
  room for `LAYOUT_BLOCKS_MAX` blocks with the longest numbers; 400 for anything behind the address and a body
  that is not exactly as above (fields that are unknown, missing or there twice, numbers out of range, a block that is there
  twice or is not one of the function's own, no such function; a byte order mark in front is skipped); 409 for another `state`.
* **When saving fails** nothing has changed, and `error` says why: 503 while another program is using the project,
  so try again; 400 if there is no room for more positions; 500 for the rest, like a damaged `layout.json`, which is
  never written over, or a project that is gone.
* **Time:** a request waits at most 0.1 s for another program, a POST twice (it reads, then writes). But a save copies the
  whole project, about 10 ms for
  a small one, over 1 s for one of 64 MiB and about 4 s for one of 200 MiB (other files in it count, too), and nothing
  else is answered meanwhile. That is close to `STUCK_LIMIT`, see "A long pause" below. So save when a block is dropped,
  not while it moves.

### The page

Plain JavaScript modules without a build step. `app.js` draws what the address says and notices keys, clicks and
new states; `place.js` has the address and all links, `data.js` what the server has said, `code.js` the blocks,
`details.js` the right side, `dom.js` making elements. For the graph `graph.js` says where blocks and lines go,
`drawing.js` draws them and moves blocks, `moves.js` keeps and saves positions. `ssa.js` shows a function in SSA form.

* **All state is in the address:** `#f=ENTRY&i=INSTRUCTION` or `#l=ADDRESS`, `&ir=1`, `&view=graph` or `&view=ssa`, `&all=1`
  (the complete text of the SSA form). Only the marked value of the SSA view is not. Addresses are parsed as
  numbers before they are used. Selecting an instruction replaces the entry in the history, links add one. How far the
  code was scrolled is kept in the entry, too.
  What was selected while an answer was on its way is written to the address first, and `draw` reads that again before it
  shows the answer. Going back before the answer is there leaves the page as it is, with what was selected meanwhile; a link
  leads to what it says.
* **Text from the server** becomes a text node in `el`, or goes through `show`: control characters and those that
  change the direction are shown as `\x01` and `\u202e`, and the backslash is doubled, as in `write_decision`; so are characters that cannot be
  seen. A function whose name starts with a digit or is 4 or more hexadecimal digits is `0x010c (at 0x0104)`, and its name never
  replaces the address in an instruction. So it is with names that look like what the page writes itself: `fn_0104` (4 or more digits) for a function
  without a name, and `(at 0x0104)` at the end.
* **One state at a time:** everything but the functions' own blocks, the IR and the SSA forms is loaded at the start, and all of it
  again when `/api/state` differs or the server was gone for a while. An answer with another `state` is not shown.
  If only a function or its IR cannot be loaded, just that is asked for again, with the next `/api/state`.
  The listing is needed as a whole because only its blocks say which functions share an instruction.
* **The function view shows `functions[].blocks`, the whole program `listing.blocks`,** so one block of a function
  can be several there. "partly shared" is a block that others have only a part of.
* **All views** have their rows from `codeRow` (the listing and the graph by way of `instructionRow`), so selecting, arrow keys and
  scrolling to an instruction are the same code in `app.js`.
* **The SSA view** shows the blocks, lines and pieces of `/api/ssa` as they are and parses no text. It relies only on the
  format, so it stays when the SSA form is simplified. If there is no form, it says why.
  * Blocks have their number (`b3`), with links to the blocks before and after them. The names of values are bold, but not those of
    constants. Lines have the address of their instruction; it is shown once if the next lines come from it, too. A line without one,
    like a phi, belongs to the start of its block.
  * A line of shared code (`site`) has its own address, but it stands for the jump that it runs for: that is the
    selected instruction, also in the address, as only the jump is in the function. The right side names the shared code
    and links to it in the listing.
  * "Complete" switches to the text of `-ssa=all`. "IR" means nothing here and is hidden, but stays as it was for the other views.
  * The selected instruction is kept when the view changes. Several lines can come from one: its first one is selected
    (`rowsByInstruction`), and the others are highlighted, too. For one without a line it is the first line of the nearest
    instruction before it in its block that has one, or else the first of the block, and the right side says so.
  * A click on the name of a value marks it wherever the text has it, its definition most strongly. A second click on it, a click on
    a line or another value, or Escape takes the mark away. Without a mouse: up and down go to a line, left and right to the names
    and links in it, and Enter or Space marks the value or takes the mark away.
  * The right side then shows the name, what the value is if it is a constant, a phi or there at the entry, its width or the
    space whose contents it is, the register, a link to its definition, how often this text uses it, and the instructions it
    comes from, as links into the listing.
  * Names and numbers of values are good for one answer only. So the mark is gone when the view, "Complete" or the state of the
    project changes. A link to a block knows its line (`goalOf`), but the address gets only the instruction, as several blocks can
    start with the same one.
* **The graph has the function's own blocks** as elements, and the lines behind them as SVG. The namespace comes from the
  `<svg>` in `index.html`, as no script may have an address in it. What no line can show (tail calls, unknown targets, code
  that could not be read) is said below the block.
* **Places** (`graph.js`) depend only on the edges and the sizes of the boxes: a block is in the row below the last one that
  leads to it, without the edges that go back. A line that passes a row has a place of its own there, up to `BENDS_MAX` of
  them, so it does not run through a block. A line from or to a moved block goes straight and can. x is 0 in the middle
  of the entry and y at its top, so positions can be negative.
* **Positions that the user has changed** are in `moves.js` until the server has them, whatever is shown. An answer of the server
  counts for all blocks but the ones that were moved since the last save that worked; after a reset that is not saved yet it
  counts for none. All moved blocks of the function are sent when one is dropped, or 0.5 s after the last key; one request
  at a time for each function, and what changes meanwhile goes with the next one. It tries again after a 503, after no answer, and
  after a 409 once the new state is there. Moves of blocks that are gone by then are forgotten, and the page
  says so. Any other failure is shown until the next move.
  Moves after a reset that is not saved yet are sent after it, by themselves, as only a request without blocks removes everything.
  When the page is closed, what is left is sent with `keepalive`, which takes 64 KiB (more than 1000 blocks). That is
  one request, so after such a reset with moves the positions of blocks that are gone stay.
* **Another program or project at the same address** (the server was started again with other files): the page tells it by the
  hash of the binary and by `project_id`, forgets all positions of the old one and says so if some were not saved. That
  stays there until the next move after it was shown, also if the old program is back. Until the page
  knows, the server refuses them for their `state`. If one of the ids is null it is the same project, as after
  `holodec FILE -save`.
* **While something is dragged** the page is not drawn anew; a new state is shown after the drop.
* **`layout.blocks` null:** what is moved then stays on the page, but is not sent. If the project is only busy, it asks again
  every 2 s, and adds the moves to the saved positions.
* A page does not notice positions saved by another page until the graph is opened again; the last one to save a function wins.

### The server

`src/web/serve.odin` is the only file that uses `core:http/server`: `web.listen`, `serve`, `shutdown` and
`destroy`. The program is `holodec-web/main.odin`; `tools/web/smoke.py` runs it in CI, and
`tools/web/check_page.py` checks the page in Chrome or Edge without a window. Without a browser it checks nothing and says so,
which is an error in CI.

* It compares the listing, the graph and the SSA form (short and complete) of some functions with the export and `/api/ssa`:
  the page is read as a tree after its scripts have run.
* It uses the SSA view as a user does, with real clicks and keys, in three browsers at the same time: changing
  the view, marking, links, going back, "Complete", answers that come late, and projects that change meanwhile.
  `tools/web/devtools.py` drives the browser for that over its debugging protocol, with only the standard
  library of Python.

* **One thread:** `listen`, `serve` and `destroy` are called on the thread of the session, and requests are
  answered there one after the other. A changed project is loaded there, too, so others wait for that long.
  Only `shutdown` may come from elsewhere, also from a signal handler.
* **Always 127.0.0.1,** there is no option for another address. `listen` puts the port that the system really
  gave into `App.port`; before that every request is refused.
* **All values of a header** go to the checks, not only the first one. Without the memory for all of them, or
  for all headers of the answer, the connection is closed without an answer.
* **Not from `respond`,** so without its headers, are the answers that `core:http/server` gives itself, all
  without a body: 400 for a malformed request, for HTTP/1.1 without `Host` or for two of them, 408 (also for a body), 414 and 431
  for one that is too slow or too long, 501 and 505 for an unknown method or version, 500 if there is no memory
  to read it, and 200 for `OPTIONS *`.
* **Only the body of a POST that `takes_body` allows is read,** in pieces, while other requests are answered. It has the
  time limits of the headers: 5 s, refilled by 1 s for every 500 bytes, and 10 s in all. After any other request with a
  body the connection is closed; whoever is still sending then may not see the answer.
* **The end:** Ctrl-C (on Linux also SIGTERM and SIGHUP) ends `holodec-web` with code 0 when the requests
  that have begun are answered. A client that is stuck delays that by `STUCK_LIMIT`, 5 s; one that sends or
  reads slowly can delay it longer. A second Ctrl-C ends it at once. A shell that starts a program in the
  background may have it ignore SIGINT. At the end positions of blocks that are only in memory go into the project
  if there is one by now; if that fails, the code is 1.
* **A long pause loses requests on Linux:** if one answer keeps the thread busy for more than `STUCK_LIMIT`,
  other connections count as stuck, even if their next request has arrived meanwhile, and are closed. Only
  extreme files take that long ("Hostile binaries" in the roadmap), and saving positions in a project of more than
  about 200 MiB; loading a project again takes milliseconds.
* **Port:** 8017, or a free one if that cannot be used. With `-port=N` that is an error (code 1),
  as it is if the address cannot be printed.
* **Output:** only the address goes to stdout, in one line, once the server listens. Requests are not
  logged, as they can have hostile text in them.
* **Arguments:** `session.parse_open_flag` and `facts.fact_from_flag` take what both programs know. Flags of
  `holodec` that write or print are refused with a text that says so. Without entry points it starts all the same,
  and the page can show why.

## Project container

Package `project` reads and saves the project file: one zip file with the binary and all decisions.
Package `session` decides which file that is.

| member | content |
|---|---|
| `project.json` | the manifest: `holodec_project` (2), `revision`, `binary` (the path below), `binary_sha256`, and if they are not empty `device`, `overrides`, `options` |
| `decisions.json` | facts, suppressions and disabled sources: the version 1 JSON file as it is (see "Facts") |
| `binary/<name>` | the binary, byte for byte |
| `layout.json` | positions of blocks in drawn graphs, see `src/session/layout.odin`; often not there |
| `cache/...` | reserved for data that can be computed again; dropped by every save that changes something |
| anything else | not ours: ignored, and kept by a save with its comment and packing |

* **Layers.** Decisions are bytes to this package, device, overrides and options are strings. Which
  names are valid is checked above it, in `src/session/options.odin`.
* **`layout.json` is apart from the rest.** `write` keeps it as it is, even a damaged one, and drops it only
  when the bytes of the binary change. `Seen` does not have it. `write_layout` changes it and nothing else,
  also not the revision or `cache/`: it reads the member, lets a proc of the caller change the bytes, and
  writes them, all under the lock of a save and with the same commit. The file must have the binary with the
  given hash (`.Other_Binary`), and one that is gone is not made again. A `layout.json` that cannot be read is
  an error of `read_layout` and `write_layout` only. (An older holodec keeps it as "anything else", also when
  it replaces the binary.)
* **Strict.** The manifest, the decisions and the binary must be there exactly once, as unencrypted regular files, and the
  binary must match its hash. The manifest is plain JSON without unknown or double fields, a number is
  written as an integer that fits, and only `device`, `overrides` and `options` may be missing. The
  version is looked at first, so a newer file reports its version and not its new fields.
* **Limits** (constants in `project.odin`): file 256 MiB, manifest 64 KiB, decisions 16 MiB, binary
  64 MiB, `layout.json` 1 MiB, 64 MiB of working memory for the decoder. They are checked before anything is unpacked or
  allocated for it, a member can never give more bytes than its declared size, and `write` refuses
  what `read` would refuse, also when members that are not ours make the file too large (it refuses
  up to a few hundred bytes early). At most 4096 members of any kind, checked before any is unpacked.
* **The name of the binary** must be a file name that works on Windows and Linux
  (`binary_name_ok`, the same on both); `safe_binary_name` gives `firmware` for any other.
* **Compare, then write, under one lock.** `Seen` is what the caller last read or wrote: the bytes of
  the manifest and the decisions. `write` locks the file and compares it with that. The revision alone
  is not enough, as a zip tool or `git checkout` can bring other contents with the same one. If the
  file differs or is gone, the error is `.Changed_On_Disk`; if the caller knows of no file and there
  is one, `.Exists`. `overwrite` skips the comparison, but never saves over a file that is damaged. If
  the file is gone, `overwrite` makes it again, with a revision above the one the caller knows. A file
  that holds the caller's contents already is not written, so the revision counts changes, not saves.
  The same contents on top of the same file give the same bytes: the times in the zip are fixed.
  `read_seen` reads only what is compared, and `seen_equal` compares it, for a look without a save.
* **Waiting.** While another program uses the file, `write` and `write_layout` try again every 5 to 15 ms for 1 s in all
  (`wait`), then the error is `.Locked` and nothing was saved. `read` does not wait, `session.open`
  does. With `overwrite`, if a file appears where there was none, or the one that was there is gone, `write` tries again
  once at once, however much of the time is left. On Windows a file or folder that may not be written to also takes that second until its
  `.Write_Failed`.
* **A lock of our own on Windows.** `core:archive` locks the project and its temporary file, but on
  Windows it has to give up both locks just before the rename. So there each of the two also holds
  `<path>-lock` during each try, until the temporary file is renamed or removed; Windows deletes that
  file when it is closed, also after a kill. On Linux the locks of the package last until after the
  rename. The lock goes by the path: `p.holodec`, `.\p.holodec` and `p.holodec.` share it, but a short
  8.3 name or a link to the file or a folder is not recognised as the same file.
* **Long paths on Windows.** `core:os` and `core:archive` disagree about relative paths of 260
  characters and more, so a file could be written that a check did not see. `full_path` makes one path
  that both take, `same_path` compares two. Use it for every access to a project or a file beside it,
  and the caller's path for texts.
* **Links are not followed by a save.** A project that is reached through a symlink becomes a regular
  file in the place of the link on the first save; the target keeps the old state.
* **Not covered:** the change of a program that ignores our locks, which is every one but holodec, can
  be lost. On Linux that is any change between the comparison and the rename. On Windows nobody else
  can open the project during the comparison, so only the short gap between giving up the locks of the
  package and the rename is left. A project that such a program creates just before our first save to
  that path is replaced, on both. Network drives may not honour any of the locks.
* **`<path>-temp`, `<path>-journal` and on Windows `<path>-lock` belong to holodec.** They exist during
  a save, and the first two can stay after a killed one. Never put a file of your own there, and keep a
  `-journal` with its project: it is needed to read the state before the killed save.
* A failed `write` leaves no `<path>-temp`. One thing can stay on Windows: a path like `ab:c` names a
  stream of the file `ab`, so the refused save leaves an empty `ab` if there was none.
* Ownership: `read` and `write` allocate what they return with the allocator they are given; free it
  with `contents_destroy` and `seen_destroy` and the same allocator. An `Error` owns nothing, and
  after an error there is nothing new to free.

## How the semantics are checked

* `every_opcode_lifts_to_valid_ir`: all 65536 first words are decoded, lifted and validated,
  under the `avr6` profile and under `DEFAULT_CONFIG`.
* `every_opcode_allowed_on_full_profiles`: every decodable opcode passes the core check on
  `avr6` (except `des`) and on `xmega7`, and with the check off `frontend_lift` rejects
  nothing that `lift` accepts. `isa_gating_per_core` checks the per-core rows.
* Classic regression: the per-instruction tests run under `DEFAULT_CONFIG`, the fixed classic
  layout from before profiles. `classic_io_same_for_all_classic_profiles` gets the same
  results on atmega8, atmega328p and atmega2560, and
  `vectors_unknown_device_matches_old_heuristic` compares the vector entries with a copy of
  the old heuristic.
* `device_values_match_datasheets`: the device profiles against values copied from the
  avr-libc headers (the headers are not needed at test time).
* `ssa_*` (`tests/ssa_build_test.odin`): the SSA form of small functions, mostly for a made-up
  architecture with sub-registers, compared as text; every function of `media_unit_fw.hex` and of the
  whole corpus is built and validated, those of the first also after random replaces. For every rule of
  the validator there are functions damaged in one place, with the exact error expected, and its
  dominance is compared with plain reachability on random graphs.
* `ssa_text_*` (`tests/ssa_text_test.odin`): the text as data. For real and made-up functions, short and complete: the pieces
  put together are the lines that `write_function` writes, and what they name exists and is defined.
* `ssa_edit_*` (`tests/ssa_edit_test.odin`): inserting and removing values. Random edits of every function of
  `workingdir/media_unit_fw.hex` are compared with plain lists and with the same steps outside of an edit, and the
  edited form must run like the plain one. What `remove_unused` removes is compared with its definition, applied the
  slow way, and `remove_if_unused` with that. The time is checked by the counted work (`Edit.work`) in a block with 4000
  and 16000 instructions.
* `simplify_*` (`tests/simplify_test.odin`): the simplified form of every function of `media_unit_fw.hex` and of the
  whole corpus beside the plain one (`tests/two_forms.odin`). Both must have the same blocks, edges, terminators and
  effects in the same order, with the same memory. Then both go the same random paths through the graph, whatever the
  conditions say (`tests/two_forms_walk.odin`), and both run from the same random states. At the end of each block the
  arguments of the effects and of the terminator, what each place leads to, and what each value has become must have the
  same bits. A place may be gone only for a reason that is checked. No bit of an origin may be lost, and a place whose
  value came from the instruction there must still lead to bits that do.
  * The paths must reach 95% of the blocks that the graph has a way to; the log says how many, per device for the
    corpus. Runs alone reach about half of those of `media_unit_fw.hex` and find fewer than half of the mistakes that
    can be made there.
  * Values from outside are random on a path: at the entry, from memory, after a call, and each `Undefined`. So a rule
    that uses what a branch or a fact says about a value fails there, though it can be right. Phase 5.2 needs other
    paths.
  * `two_forms_*` (`tests/two_forms_test.odin`): that this comparison finds mistakes, each made in a right form on
    purpose.
  * `simplify_rules_*` (`tests/simplify_rules_test.odin`): each rule alone on small functions of a made-up architecture
    (`tests/made_up_code.odin`), at widths from 1 to 64 bits, with how often it must apply, also where it must not. A
    rule without a case is an error. Both forms are computed with all inputs, or with random ones and those at the
    edges. Each argument also gets a basis of its own: if it is another value, all that does not rest on it must stay
    right. For more than one block both forms also go all ways through the first four branches, whatever the conditions
    say.
  * `simplify_random_functions_*` (there, too): 5000 random functions with all operations and all rules; a failure
    prints the seed. 1000 more have registers that are parts of others, so that a value has the origins and places of
    several. `simplify_random_chains_*`: 3000 of sums in parts, with any widths, questions about any carry, late
    operands, shared parts and branches in between. `simplify_random_loops_*`: 2000 of numbers in parts that become each
    other, change places or get another part in loops.
  * `simplify_rules_chain_*` (there, too): what whole numbers in bytes become with all rules, where the registers and
    flags are then, and that the time grows with the length of the code, for many chains, a chain without an end, and
    chains that can be joined only from the last one back to the first.
  * `simplify_rules_phis_*`, `simplify_rules_phi_places`, `simplify_fibonacci_text` (`tests/simplify_test.odin`): the
    same for phis, with the loop of `fibonacci` in `fibseq.elf` as text. `simplify_rules_phis_untouched*` (at random
    also against a definition of its own, bit by bit), `simplify_untouched_*`: calls and exits list the same registers
    as without the joined phis. The time that takes is checked by the counted work of a text that is written in an edit.
  * `simplify_rules_comparison*`, `simplify_comparisons_text` (`tests/simplify_test.odin`): the same for comparisons,
    also as machines with other flags than AVR make them, with `a16_cmp_signed` and `a16_cmp_unsigned` of the corpus as
    text. `simplify_rules_flags_of_differences`: that flags say this, with numbers that have no end.
    `simplify_random_comparisons_*`: 3000 random functions with differences in parts and conditions made of their flags.
  * The log says for `media_unit_fw.hex` and each device of the corpus how much smaller the forms are, how often each
    rule applied, how many parts of sums were not joined and why, and what the branches go by. There are bounds for the
    size and for how many of the branches go by a comparison.
  * `simplify_engine_*` (`tests/simplify_engine_test.odin`): the engine with made-up rules, also some that undo each
    other or are always refused, with the form validated after each application, on small functions and on random code.
    The time is checked by counted work.
* `export_ssa_*`, `web_ssa` (`tests/export_ssa_test.odin`): the SSA form in the JSON. Its pieces put together are what `-ssa`
  prints, for every function of some programs, short and complete, and its numbers fit each other. The operations are
  compared with those of the `ssa.Function`, and their arguments also with the values that the line names.
* `ssa_run_*` (`tests/ssa_interp_test.odin`): the SSA interpreter against the flat IR, from the same state. The end, its
  address, the registers, all written memory, and the loads and stores with their order and values must agree
  (`ir.Machine.observer` records them). All of it is run with the simplified forms, too. If a run ends in the middle of
  a function's form, the registers are left out, and at the step limit only the accesses so far are compared.
  * Small programs for every way to leave a function and to come back, with the number of instructions
    that had to run from the flat IR, which shows whether frames went on. For the right one there are forms in
    which a value from before a call is used after it, as contracts will make them.
  * `ssa_run_random_calls_that_keep_a_register`: 500 random groups of functions that call each other in several
    ways and restore a register, which the forms keep over calls (`-define:HOLODEC_SSA_CALLS=N`).
  * `ssa_run_random_programs`: 600 random programs of up to 16 instructions, 4 states each.
    `-define:HOLODEC_SSA_PROGRAMS=N` and `-define:HOLODEC_SSA_FIRST_PROGRAM=N` run others; a failure prints the
    program and its seed.
  * `ssa_run_avr_functions`: every function of `media_unit_fw.hex` and of some corpus builds, called with
    random registers and memory. `ssa_run_fibonacci_*`: the Fibonacci functions, with nothing left to the flat IR.
    `ssa_run_avr_rampz_and_eind`: calls and returns with values in RAMPZ and EIND, which are always 0 in the corpus.
* `ssa_calls_agree_<device>` (`tests/ssa_call_test.odin`): the exit criterion of phase 3, without simavr. All calls of
  `oracle_corpus_functions_agree` below, 7200 per device, and each of the 80 programs per device from reset until `main`
  returns, in SSA form, plain and simplified, and from the flat IR. End address, registers, all written memory and the
  loads and stores with their order and values must agree. `HOLODEC_ORACLE_CALLS` and `HOLODEC_ORACLE_SEED` work here,
  too.
  * The forms come from the analysis of the `.elf` with its symbols, as in a session, and each is validated, places
    included, when a run first comes to it.
  * The test fails if a call leaves a single instruction to the flat IR, except `dense` of switch_dense on the
    attiny85 at -O0: it goes to its cases by `push; push; ret`, which is a return for the form, so they run from the
    flat IR. That is 16 of the 7200 calls and 279 of 3.6 million instructions, and 17 instructions of the whole program. On the
    atmega328p and the atmega2560 there is none.
* `tables_*`: `tests/tables_test.odin` has `tables.find` on made-up functions and on the corpus against the `.lst`, and
  `tables_of_the_corpus_in_a_session`, the same through a session. `tables_session_*` (`tests/tables_update_test.odin`) are
  about the loop: switches in a row and in cases, cases that lead back, jumps that functions share, contradicting facts, the
  bounds, save and reopen. After every update each fact must be what `find` says about the final functions, and after random
  changes, in random programs and in the builds of switch_dense, the complete text that of a new session.
  `tables_session_random_everything` also imports, lets updates fail and changes the bounds;
  `-define:HOLODEC_TABLES_PROGRAMS=N` and `-define:HOLODEC_TABLES_SEED=N` run others. `tables_avr_random_calls`
  (`tests/tables_avr_test.odin`) follows every way through random programs that call, multiply and clear r1, so it knows the right
  list and what has to be assumed; `-define:TABLES_AVR_CALL_SEEDS=N` runs more.
* `session_ssa_*` (`tests/session_ssa_test.odin`): the forms that a session keeps. After random changes of facts, in
  random programs and a real one, the complete text must be that of a new session with the same decisions. The
  pages of a form come from the system, where the test runner sees no leak, so in test builds
  `ssa.live_functions` counts the forms of each thread.
* `decode_matches_thesis_*`: disassembly matches the listings from the thesis, which came from
  an independent disassembler.
* Per-instruction tests with flag values from the AVR instruction set manual.
* `fibonacci_*_runs_correctly`: the compiled functions from `workingdir/` are executed through
  the lifted IR and compared with the C source (iterative n = 0..40, recursive n = 0..15);
  `fibonacci_recursive_runs_from_elf` does the same for the 16-bit one in `fibrec.elf`.
* `media_unit_fw_*` (`tests/perf_test.odin`): every reached address is lifted exactly once and
  a second discovery lifts nothing. Lift plus discovery of `media_unit_fw.hex` (6902
  instructions, 893 blocks, 198 function entries) has a budget of 50 ms in an `-o:speed` build
  (measured ~13-14 ms median; in the default build ~40 ms alone, up to ~65 ms within the
  parallel test run). In the default test run this test fails only above 2000 ms, about 30x
  that, so it does not flake on shared CI runners; the CI job `lift-budget` builds the test
  with `-o:speed -define:HOLODEC_LIFT_BUDGET_MS=50` and fails if the fastest of 5 runs
  exceeds 50 ms.
* `tiled_firmware_lift_and_discover_time` (same file): ten copies of `media_unit_fw.hex`,
  built in memory with their `jmp`/`call` targets moved into their own copy, must give exactly
  ten times the instructions and blocks and lift and discover within 3000 ms (measured
  510-660 ms), which the measured quadratic variants exceed. The margin is small: a runner
  more than ~4x slower than the development machine fails it.
* `media_unit_fw_analysis_time` (same file): `functions.update` from nothing, lifting included,
  under 2000 ms in the default build (measured ~100 ms alone, up to ~260 ms within the parallel
  test run; ~30 ms with `-o:speed`). It finds 199 functions, one of them guessed, and 130 that do
  not return, in 4 passes with 3 discovery runs. Every block of discovery must belong to a
  function, and an update after a change of a fact that nobody has read must build, lift and
  discover nothing. The test also logs what an update costs after one fact has changed, and how
  much of it is discovery and `is_stale` (see "Open questions and risks" in `ROADMAP.md`).
* `tiled_firmware_analysis_time` (same file): the same on the ten copies, which must give exactly
  ten times the functions, claims and guesses, within 12 s (measured 1.2-3.3 s). The time limit
  catches a cost that is quadratic in the instructions, but not one in the functions. The work is
  counted too: ten times the builds and searches for guesses, in as many passes and discovery
  runs as for one copy.

Against simavr 1.6 and avr-objdump (roadmap 1.2):

* `oracle_single_step_atmega328p`, `oracle_single_step_atmega2560`: random machine states,
  each run for one instruction in simavr and through the lifted IR, compared field by field
  (next PC, r0..r31, the 8 flags, SP, RAMPZ/EIND, the memory windows, any other write,
  simavr's run state and the harness log).
  * An opcode class is a mnemonic, split by pointer and mode for ld/st/ldd/std/lpm/elpm.
  * Every liftable first word gets one state, then every class gets N more
    (`HOLODEC_ORACLE_N`, default 1000). Half of the values are edge values (0x00, 0x01,
    0x0F, 0x10, 0x7F, 0x80, 0xFF). X/Y/Z and SP point into SRAM (Z of lpm/elpm into flash),
    and the PC stays 4 KiB from the ends of flash.
  * The seed is fixed (`HOLODEC_ORACLE_SEED`, default 42), so a reported state can be rebuilt
    from its seed and number. Each mismatch prints a replay line for the harness, at most
    `HOLODEC_ORACLE_MAX_REPORT` (default 5) per class; the call mode uses the same limit per
    function and device.
  * Not compared, counted in the log: `des`, I/O instructions on addresses simavr hooks
    (peripherals), elpm/eijmp/eicall on devices without RAMPZ/EIND.
  * Explained differences are data in `tests/oracle_allow.odin`, each of one kind:
    `Modelling_Choice` (listed below), `Known_Bug` (listed under "Known bugs") or `Oracle_Bug`
    (simavr is wrong; the reason cites the manual). An entry that applied but explained no
    difference fails any run with N >= 1000. One that never applied fails only the default
    run (seed 42, N >= 1000) and is logged in other runs. The pointer probe always checks
    both. Today the only `Oracle_Bug` is a taken skip over `adiw`/`sbiw` with K mod 16 =
    12..15: simavr's two-word check takes them for `jmp`/`call` and skips 4 bytes.
* `oracle_pointer_to_registers_diverges_as_documented`: the pointer probe. ld/st through X/Y/Z
  onto r0..r31, SPL/SPH/SREG and RAMPZ/EIND on purpose; asserts the documented divergence
  and that plain unhooked I/O addresses agree.
* `oracle_corpus_functions_agree`: call mode. Every function of `corpus/manifest.txt`, at every level on every device,
  with 20 random inputs (`HOLODEC_ORACLE_CALLS`). Both sides run from reset to `main`, set the arguments as avr-gcc
  passes them, then run until the function returns. Result, step count, registers, SREG, SP, `.data`/`.bss` and the
  stack are compared. A failed call is bisected to the first step where the two differ. Every call then runs in SSA
  form, too, plain and simplified, and is compared with the flat IR as in `ssa_calls_agree_*` and with simavr's answer.
  Only the step count and the lowest stack pointer, which bounds the stack that is compared, are those of the flat run:
  an SSA run counts values and has the stack pointer only where a function is left.
* `disassembly_matches_objdump`: every `corpus/out/*/*.lst` (`avr-objdump -d -z`) against
  `avr.format`, line by line, after the seven normalisation rules of `objdump_rules` in
  `tests/objdump_test.odin`: `Whitespace`, `Comment`, `Relative`, `Hex_Case`, `Invalid_Word`,
  `Zero_Target` and `Data_Dump`. PROGMEM data that objdump dumps instead of disassembling is
  checked by its bytes only. Lines we knowingly print differently would be listed there as
  expected mismatches (none today).

Function entries and boundaries against the ELF symbols (phase 1 exit: at least 95% of the
function entries found; phase 2.2 exit: the bytes of the functions match), without simavr:

* `discovery_recall_against_elf_symbols` (`tests/recall_test.odin`, harness in
  `tests/recall.odin`) scores every corpus build.
  * Truth comes from the build's `.elf`, cross-checked against avr-nm's `.sym`
    (`recall_truth_matches_corpus`). Scored: sized `STT_FUNC` symbols in code, one per
    address, static ones included. Reported apart: sized global untyped symbols (avr-libc
    and libgcc routines), split into called and not called. Zero-size symbols, local labels
    and objects only name addresses.
  * Only direct functions count. A function is direct when the objdump listing has a
    `call`, `rcall`, `jmp` or `rjmp` to it from outside its own range, outside the
    trampolines (`__trampolines_start/_end`), and from code that is itself direct (a fixed
    point that starts from the code outside all functions). The others are listed as
    indirect-only; the test pins them to fnptr's pointer targets.
  * `tables.update` runs on the `.elf` with the seeds of the CLI except the symbols (entry
    points, reset vector, vector table; `recall_discover` is the only call site), so
    entries guessed from tail calls count as found. Any error of the analysis fails the test,
    `.Not_Converged` too. There are two configurations, `device` (as `-device=<mcu>`) and `elf`
    (the core from `e_flags`, vector heuristic). Each must reach 95% over the corpus and on
    every device, compared in integers. A miss is either reached as a block only (a jump target
    that is not taken for an entry) or unreached.
  * Discovery lists an entry it cannot lift among its functions. Such an entry has no
    code, so it counts as unreached, not found, and as no entry for precision. Every
    reachable address that fails to lift is counted (`; N lift failures` on each totals
    line) and listed, and there must be none in either configuration.
  * Precision is reported, not required. Each entry is correct (a function or runtime
    routine), structural (the entry point, 0, a real vector slot of the device) or false
    (in the trampolines, the target of an `rcall .+0`, inside a function, outside). There
    must be no entry at the target of an `rcall .+0` (a call to the next instruction).
  * Boundary metrics (`tests/recall_bounds.odin`) compare each discovered function's bytes
    with `[addr, addr + size)` of its symbol: true, false (shared when inside another
    function) and missed bytes, exact functions, and a boundary F1 that counts only exact
    functions as matched. In each configuration, overall and on every device, 95% of the
    direct functions must be exact, and the only ones that may not be are `dense` in
    switch_dense: losing the split at tail calls costs only 18 functions, which 95% would allow. On the attiny85 it must be exact, too, but
    at -O0: the table there is made of `rjmp`, so it is code.
    The other numbers are only reported: one large function with a jump table moves the byte
    counts a lot, and the F1 also counts every false entry.
  * Under the device configuration the `.hex` must give the same functions (entries and
    bytes), block starts and lift failures as the `.elf` without symbols: leaving out
    the symbol seeds equals stripping the file.
  * Known limits: code inside a direct function counts as reached even in a jump-table
    case, so a function called only from a case counts as a miss if the jump stays unknown (none
    today; `__mulhi3` in attiny85 `switch_dense-Os` is found through its jump table). An ISR
    reached only through its vector slot `jmp` would count as direct, but discovery makes
    the slot the entry and the ISR a block (the corpus has no ISRs).
  * Measured: all 1335 functions found in both configurations, 9 of them (`is_odd` at
    -O2/-O3/-Os) and 8 runtime routines (`__usmulhisi3_tail`) through a guess. Entry
    precision is 97.4% (`device`) and 90.5% (`elf`, which takes atmega2560's trampoline
    stubs for vectors).
  * Boundaries, the same in both configurations: 1324 of the 1335 functions are exact
    (99.2%), with runtime routines 1605 of 1671; byte precision 99.0%, byte recall 99.3%.
    Boundary F1 is 96.3% (`device`) and 92.7% (`elf`). The 66 functions that are not exact:

    | cause | functions | false bytes | missed bytes |
    |---|---:|---:|---:|
    | `dense` (switch_dense) on atmega328p and atmega2560: the symbol has the jump table in it, which is data (40 bytes each), and `jmp __tablejump2__` is followed, as nothing but `dense` goes there | 10 | 140 | 400 |
    | `dense` on attiny85 at -O0: the cases behind `push; push; ret` are not reached | 1 | | 342 |
    | `__ashrdi3` falls through into `__lshrdi3`, code that both share | 15 | 810 | |
    | `__mulsi3` on attiny85 falls through into `__mulsi3_helper`, which nothing else enters: one function with two symbols | 10 | 460 | |
    | `__divmodhi4`, `__divmodsi4`: a part they `rcall` (`__divmodhi4_neg2`, `__divmodsi4_neg2`) is a function of its own | 30 | | 300 |

    Only `dense` is C code; for its cases at -O0 see "Unknown exits" under "Open questions and risks" in `ROADMAP.md`.
    The libgcc rows are differences between symbols and control flow, not errors of the analysis.

The corpus is C sources only (`corpus/src`, `corpus/manifest.txt`). `corpus/build.sh` builds
them at -O0/1/2/3/s for atmega328p, atmega2560 and attiny85 into `corpus/out/` (git-ignored).
The tool versions are pinned in `corpus/build.sh`, which refuses other versions unless
`HOLODEC_CORPUS_ANY_TOOLCHAIN=1` and records them in `corpus/out/TOOLCHAIN.txt`; `--check`
builds twice and requires identical files. The harness is `tools/oracle/avr_oracle.c`
(`make -C tools/oracle`, self-test `tools/oracle/selftest.sh`). Both need Linux or WSL with
`gcc-avr avr-libc binutils-avr libsimavr-dev libelf-dev`; the harness also needs a C compiler
and make (`build-essential` on CI), and the corpus build's pin check also expects
`libsimavr-dev`.

The oracle tests skip when `HOLODEC_ORACLE` is unset, and the corpus tests when `corpus/out`
is absent. When `HOLODEC_ORACLE` is set and the harness can't start, they fail. To run all:

```
make -C tools/oracle && corpus/build.sh        # Linux or WSL, from the repository root
HOLODEC_ORACLE=build/oracle/avr_oracle odin test tests -vet -strict-style           # Linux
HOLODEC_ORACLE="wsl -e build/oracle/avr_oracle" odin test tests -vet -strict-style  # Windows, bash
```

CI runs this in the `oracle` job on ubuntu-24.04 (`.github/workflows/ci.yml`), with
`corpus/build.sh --check`. `tools/oracle/ci_check_log.sh` then fails the job if an oracle or
corpus test skipped instead of running, or the recall evaluation did not score every build
and its function boundaries.
With `HOLODEC_RECALL_REPORT=<path>` the recall evaluation also writes its numbers, misses,
lift failures, indirect-only functions, false entries and boundary errors as Markdown to
`<path>` (the directory must exist); the `oracle` job writes `build/recall.md`, appends it to the
step summary and uploads it with the logs on failure.

## AVR modelling assumptions

Listed at the top of `avr/arch.odin`. The ones a reader is most likely to trip over:

* code addresses are byte addresses; the hardware PC counts words;
* return addresses are 2 or 3 bytes as the profile says (`-pc3` forces 3);
* relative jumps, calls and branches wrap at the flash size, rounded up to a power of two
  (`avr.code_wrap`), as on the hardware: avr-gcc relies on it on 8 KiB devices, where an
  `rcall` near the start of `.text` reaches libgcc at the end of flash. A generic core (an
  ELF without `-device`) wraps at the largest flash of its class: right for the largest
  devices, and on a smaller one the wrapped target lies beyond the image either way. Without
  a flash size (no device, avr6, xmega6/7) they keep 24 bits. `jmp`/`call`, `ijmp`/`icall`,
  `eijmp`/`eicall` and `ret`/`reti` targets do not wrap, nor do the fall-through and skip
  addresses and pushed return addresses after the last word of flash;
* the I/O map comes from the profile. I/O register n is at data address `io_base + n`:
  0x20 on classic cores, where r0..r31 are also at data 0x00-0x1F, and 0 on XMEGA/AVRxt,
  which have no register window;
* constant-address data accesses to the register window and to SPL/SPH/SREG/RAMPZ/EIND map
  to registers, but only for registers the profile has; an absent one is plain memory;
  pointer-based accesses do not map (simavr and the hardware reach the registers there).
  RAMPD is not modelled;
* every write to the I flag orders memory accesses in SSA form. That `sei` takes effect only after the next
  instruction is not modelled;
* the core check is off without a known device (no `-device`, no ELF core), so then every
  decodable instruction is lifted;
* avr-gcc keeps 0 in r1 whenever a function is entered or returns, and its startup code sets EIND to 0. Only jump tables use
  that, and only if they need it or get a better list with it (see "Jump tables"); the result says so. Hand-written code need not follow it, also
  if only the called function is hand-written, and at the entry of an interrupt handler r1 can be anything: gcc's own
  handlers clear it first, which the calculation sees;
* `ld r26, X+` and similar cases the manual calls undefined use "loaded value wins";
  `lpm r30, Z+`, `lpm r31, Z+` and the same `elpm` forms use "incremented pointer wins".
  Both follow simavr 1.6, so the differential test checks them, but not the hardware.

The differential test against simavr (`tests/oracle_step_test.odin`) lists the choice where
simavr differs (pointer accesses to registers) as a `Modelling_Choice` entry in
`tests/oracle_allow.odin`. The undefined ld/st and lpm/elpm cases have no entry, by design:
the lifter does what simavr does, so the two agree.

## Known bugs

* `reti` sets the I flag on every core (`avr/lift.odin`). On AVRxm and AVRxt cores the hardware does not: there it
  only ends the interrupt level. So on these the SSA form has a `set if.N = 0x1` before the return that is not
  real. Not fixed.
* `des` (XMEGA only) prints its operand in hex, `des 0x09`, where avr-objdump prints it in
  decimal, `des 9` (`avr/decode.odin` `format`). The corpus has no `des`, so
  `disassembly_matches_objdump` never reaches it. Not fixed.
