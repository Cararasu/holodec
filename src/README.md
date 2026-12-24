# holodec (Odin rewrite)

Layered decompiler. Layers 0 and 1 exist for classic AVR, plus the fact store that layer 2
builds on.

```
L0  loader   file -> memory map, entry points, symbols                 (Intel HEX, ELF32)
L1  blocks   (addr) -> decoded instruction + flat lifted IR, cached;
             recursive discovery of basic blocks from that IR and the facts
    ir       the flat IR, its builder, validator, printer and interpreter
    avr      AVR decoder, lifter, register file and device profiles
L2  facts    sourced facts (entries, no-return, jump targets, ...): conflict
             rule, read sets, project file
L2+          function composition, signatures, SSA, AST: not written yet
```

## Build and test

```
odin build src -out:build/holodec.exe -vet -strict-style
odin test tests -vet -strict-style

build/holodec.exe workingdir/fibrec.hex -ir
build/holodec.exe workingdir/fibrec.elf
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
  03/05); only when there are none is 0, the reset vector, added. `-no-default-entry` drops that
  0 but not the vector heuristic; `-entry=` and the vector heuristic are added in any case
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
  symbols only label the output.
* Known limitation: ELFs linked without a vector table whose `e_entry` is 0 although data is
  there (`notes.elf`, `prime.elf` start with the PROGMEM table `__c.2224`) decode that data as
  code and stop at "could not lift 0x000a". holodec follows `e_entry` as given; the functions
  themselves are found from their symbols (all 26 in `notes.elf`), and `-noentry=0` drops the
  bogus seed.

`holodec.exe` with no arguments prints the options: `-ir`, `-device=NAME`, `-no-isa-check`,
`-pc3`, `-rampz`, `-eind` and `-no-default-entry`, and the fact
flags `-entry=ADDR`, `-noentry=ADDR`, `-noreturn=ADDR`, `-no-heuristic`, `-facts`,
`-project=FILE`, `-save`. User facts are read from `<file>.holodec.json` if it exists and
written there (or to `-project=FILE`) only with `-save`. `-device` takes a device (`atmega328p`) or a
generic core (`avr5`), case-insensitive; an unknown name exits 2 and lists the known ones
(checked after the input file has loaded, so a missing file exits 1 first).
`-pc3`, `-rampz` and `-eind` override the chosen profile. When a device is known, the second
output line says which one: `; device atmega328p (avr5, from -device)`, plus any overrides.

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

The profile is chosen by `avr.resolve_config`: `-device` wins over the ELF `e_flags` core,
and with neither there is no device data (`UNKNOWN_PROFILE`, the classic layout). An avrtiny
ELF is fatal, even with `-device`; an unknown `e_flags` number warns and falls back to no
device data. `main` passes the `e_flags` for ELF input only; a HEX file gives no core.

From the profile come:

* the I/O map and return-address size (see the modelling assumptions below);
* the memory regions (`avr.memory_regions`): register alias, I/O, extended I/O and RAM in
  `dmem`. `arch.is_volatile` is true for I/O and for any address outside every region.
  avr1 has no RAM region, and `pmem` has no regions;
* the interrupt vectors (`avr.vector_table_entries`): the table is read only if address 0
  holds `jmp` or `rjmp`. With a vector count, slots 1 .. count-1 that hold `jmp`, `rjmp` or
  `reti` become `Binary_Entry` entries, up to the reset target. `jmp` counts only in 4-byte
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
of the winning `Function_Entry` fact, then `(Call_Target)` if a reachable call reaches the
address. The fact part is printed only when the winning fact says the address is an entry:
a winning "not an entry" (`-noentry`) removes the seed, so an address that is still called
shows only `(Call_Target)`. A block whose computed call has targets from a `Call_Target`
fact lists them on its edge line as `call 0x....`.

## Rules for layer 1

* Lifting an instruction depends only on its bytes, its address and the frontend config.
  Nothing from analysis flows in, so the result can be cached and tested on its own.
* The flat IR names registers explicitly and is **not** SSA. Temporaries are local to one
  instruction. Flags are separate 1-bit registers.
* Control flow (block boundaries, call targets) is read from the lifted IR, not from the decoder.
  `Flow_Hint.Call` is only a hint; "a call returns to the next instruction" is recorded as an
  assumed edge (`Call_Return`). `flow_of` is a pure function of the lifted IR.
* Discovery is a function of the lifted IR plus facts read through a recorded read set
  (`Discovery.reads`): `Function_Entry` facts give the seeds, a `No_Return` fact on the
  callee drops a call's `Call_Return` edge, and `Jump_Targets` / `Call_Target` facts add
  jump edges and call targets to computed jumps and calls. `flow_in` applies the
  `No_Return`, `Jump_Targets` and `Call_Target` facts on top of `flow_of` (the seeds come
  from `Function_Entry` facts in `discover_facts`). The `Store` of lifted instructions is
  never modified, so a changed fact means rerunning discovery over the cached lifted
  instructions; only newly reached addresses are lifted.
* Overlapping instructions (a jump into the second word of a two-word instruction) are both
  kept, since the store is keyed by address. `Discovery.overlaps` lists each pair (outer start,
  inner start) and the output prints one line per pair. Blocks are not split for it, so when
  overlapping chains rejoin at an address that is not a block leader, the same instruction
  is in two blocks. Later layers that assume one instruction per byte must check the list.
* Every lifted instruction passes `ir.validate`. A frontend bug shows up as an unliftable
  instruction with the reason, not as wrong IR.

## Facts

Package `facts` holds statements about the program that analyses read instead of hard-coding
assumptions (ROADMAP guiding rules 2 and 3). It imports only `arch` and `loader`; discovery in
`blocks` imports it, never the other way. A fact is a key (kind plus subject: global, code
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
retracts the old. Losing, disabled and retracted facts stay in the store, so `-facts` can say
`Function_Entry 0x0004: User says not an entry (command line); overrides Heuristic entry
(vector table)`.

**Turning facts off.** `disable`/`enable` switch one user fact. For any other source they act
on the pair (key, source), as a suppression: heuristics and metadata are recomputed with new
ids on every run, so the pair is what can be saved and applied to facts added later.
`set_source_enabled` hides a whole source (`-no-heuristic`). `retract` is permanent, for
replaced user facts and producer output.

**Read sets and staleness.** Analyses read facts only through `read` and `read_kind`, which
record what they saw in a `Read_Set`; `is_stale` then says whether a rerun could change the
result. A point read records the winner id, 0 for "no fact" (adding the first `No_Return`
for a callee must dirty its caller). Ids name immutable values, so a losing fact added under
the winner does not dirty the reader. An enumeration (`read_kind`, how discovery gets every
entry) records a per-kind version, so any change to that kind dirties it: coarse, but only
whole-program artifacts enumerate. If the store's generation has not moved since the last
clean check, `is_stale` answers without looking at the reads. `peek`, `peek_kind`, `winner`,
`get` and `facts_of` record nothing and are only for output, saving and the UI.

**Derived facts.** `add_derived` adds a fact tagged with its producer and refuses
(`.Self_Dependency`) a key the producer read or a kind it enumerated, because the producer
would be stale the moment it finished. `retract_by_producer` clears a producer's old output
before a rerun. Both are built and tested, but nothing produces facts until roadmap 2.2
(proven `No_Return`).

**Binary metadata.** `add_symbols` turns each code-space function symbol (ELF `STT_FUNC`)
into a named, sized `Function_Entry` (`Binary_Metadata`, note "symbol"), `add_entry_points`
the file's entry points (note "entry point"), and `add_reset_vector` address 0 (note "reset
vector"). `add_binary` calls the first
two, symbols first, so the named fact wins a tie. Symbols seed discovery by default. The
discovery-recall evaluation measures discovery against the symbols, so it must not call
`add_symbols`; it keeps the other two instead of disabling all of `Binary_Metadata`. Entry
lists from a frontend become facts through `blocks.add_entry_facts` (the vector-table guess
is `Heuristic`).

**Project file.** `<file.hex>.holodec.json`, or `-project=FILE`, holds the user facts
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
because a silent default would quietly change the analysis. `project_save` writes
`<path>.tmp` and renames it over the file, so a failed write keeps the old file.

**Command line.** `src/session.odin` builds the store in this order: project file, binary
metadata, reset vector (only when the file gives no entry point and without
`-no-default-entry`), vector-table heuristic, command-line flags. So saved suppressions
apply to the recomputed facts, and flags replace saved user facts on the same key. `-save`
writes only after discovery found at least one entry, so a run that exits with "no entry
points" changes no file.
`-entry=ADDR`, `-noentry=ADDR` (removes a seed; a called address still becomes a function)
and `-noreturn=ADDR` add `User` facts with note "command line"; `-no-heuristic` disables the
`Heuristic` source; `-facts` prints every key with its winner and the other facts;
`-project=FILE` names the project file (it must exist unless `-save` is given); `-save`
writes it. Nothing is written without `-save`: writing next to someone's binary by surprise
is worse than retyping a flag. A saved `-noentry` or `-no-heuristic` is undone only by
editing or deleting the file.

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
* `decode_matches_thesis_*`: disassembly matches the listings from the thesis, which came from
  an independent disassembler.
* Per-instruction tests with flag values from the AVR instruction set manual.
* `fibonacci_*_runs_correctly`: the compiled functions from `workingdir/` are executed through
  the lifted IR and compared with the C source (iterative n = 0..40, recursive n = 0..15);
  `fibonacci_recursive_runs_from_elf` does the same for the 16-bit one in `fibrec.elf`.
* `media_unit_fw_*` (`tests/perf_test.odin`): every reached address is lifted exactly once and
  a second discovery lifts nothing. Lift plus discovery of `media_unit_fw.hex` (6902
  instructions, 906 blocks, 211 function entries) has a budget of 50 ms in an `-o:speed` build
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
* `oracle_corpus_functions_agree`: call mode. Every function of `corpus/manifest.txt`, at every
  level on every device, with 20 random inputs (`HOLODEC_ORACLE_CALLS`). Both sides run from
  reset to `main`, set the arguments as avr-gcc passes them, then run until the function
  returns. Result, step count, registers, SREG, SP, `.data`/`.bss` and the stack are compared.
  A failed call is bisected to the first step where the two differ.
* `disassembly_matches_objdump`: every `corpus/out/*/*.lst` (`avr-objdump -d -z`) against
  `avr.format`, line by line, after the seven normalisation rules of `objdump_rules` in
  `tests/objdump_test.odin`: `Whitespace`, `Comment`, `Relative`, `Hex_Case`, `Invalid_Word`,
  `Zero_Target` and `Data_Dump`. PROGMEM data that objdump dumps instead of disassembling is
  checked by its bytes only. Lines we knowingly print differently are listed there as expected
  mismatches.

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
corpus test skipped instead of running.

## AVR modelling assumptions

Listed at the top of `avr/arch.odin`. The ones a reader is most likely to trip over:

* code addresses are byte addresses; the hardware PC counts words;
* return addresses are 2 or 3 bytes as the profile says (`-pc3` forces 3);
* the I/O map comes from the profile. I/O register n is at data address `io_base + n`:
  0x20 on classic cores, where r0..r31 are also at data 0x00-0x1F, and 0 on XMEGA/AVRxt,
  which have no register window;
* constant-address data accesses to the register window and to SPL/SPH/SREG/RAMPZ/EIND map
  to registers, but only for registers the profile has; an absent one is plain memory.
  Pointer-based accesses do not map (simavr and the hardware reach the registers there).
  RAMPD is not modelled;
* the core check is off without a known device (no `-device`, no ELF core), so then every
  decodable instruction is lifted;
* `ld r26, X+` and similar cases the manual calls undefined use "loaded value wins".
  So do `lpm r30, Z+`, `lpm r31, Z+` and the same `elpm` forms, where simavr 1.6 lets the
  incremented pointer win.

The differential test against simavr (`tests/oracle_step_test.odin`) lists the choices where
simavr differs (pointer accesses to registers, `lpm`/`elpm` Z+ into r30/r31) as
`Modelling_Choice` entries in `tests/oracle_allow.odin`. `ld r26, X+` and the similar ld/st
cases have no entry, by design: simavr also lets the loaded value win, so the two agree.

## Known bugs

* Relative jumps and calls (`rjmp`, `rcall`, `brXX`) do not wrap at the end of flash. The
  lifter keeps 24 bits of the target (`avr/decode.odin` `jump_target`); the hardware and
  simavr wrap modulo the flash size, and avr-gcc relies on that on 8 KiB devices: in
  `corpus/out/attiny85/arith64-O0`, `rcall .-3980` at 0x2be reaches `__ashldi3` at 0x1334,
  while the IR jumps to 0xfff334. Found by the call mode (`tests/oracle_call_test.odin`):
  the 60 calls of `a64_add_sub`, `a64_mul` and `a64_mul_const` there are `Known_Bug`
  entries of `oracle_call_allow_list` in `tests/oracle_allow.odin`. The objdump cross-check
  (`tests/objdump_test.odin`) lists the same bug as expected mismatches in
  `objdump_expected_mismatches`: the 11 relative jumps and calls whose target wraps, in
  attiny85 arith64-O0 and in the PROGMEM data that objdump disassembles in each device's
  globals-O0. The fix needs the flash size in `avr.Config` (device profiles).
* `des` (XMEGA only) prints its operand in hex, `des 0x09`, where avr-objdump prints it in
  decimal, `des 9` (`avr/decode.odin` `format`). The corpus has no `des`, so
  `disassembly_matches_objdump` never reaches it. Not fixed.
