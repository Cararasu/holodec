# holodec (Odin rewrite)

Layered decompiler. Only layers 0 and 1 exist so far, for classic AVR.

```
L0  loader   file -> memory map, entry points, symbols                 (Intel HEX, ELF32)
L1  blocks   (addr) -> decoded instruction + flat lifted IR, cached;
             recursive discovery of basic blocks from that IR
    ir       the flat IR, its builder, validator, printer and interpreter
    avr      AVR decoder, lifter, register file and device profiles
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
  0 but not the vector heuristic; `-entry=` and the vector heuristic are always added. With no
  entries at all holodec exits with "no entry points; give -entry=ADDR".
* Symbols from `.symtab` go to `Binary.symbols` with size, kind (`Function`, `Object`, `Other`
  for untyped labels such as avr-libc's asm routines) and binding. Unnamed, ABS, common and
  undefined symbols, all other types (section, file, TLS, ...) and values outside both
  windows are dropped. In the output a block start with a symbol gets its name (one per
  address: `Function`, `Object`, `Other`, then sized, then global, then the earlier one in
  `.symtab`), and a header line counts how many function symbols discovery found as
  entries. **Symbols do not seed discovery yet**; they become `Binary_Metadata`
  facts with the fact store.
* Known limitation: ELFs linked without a vector table whose `e_entry` is 0 although data is
  there (`notes.elf`, `prime.elf` start with the PROGMEM table `__c.2224`) decode that data as
  code and stop at "could not lift 0x000a". holodec follows `e_entry` as given; the functions
  are found once symbols seed discovery, or with `-entry=`.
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
address. Either part can be missing. A block whose computed call has targets from a
`Call_Target` fact lists them on its edge line as `call 0x....`.

## Rules for layer 1

* Lifting an instruction depends only on its bytes, its address and the frontend config.
  Nothing from analysis flows in, so the result can be cached and tested on its own.
* The flat IR names registers explicitly and is **not** SSA. Temporaries are local to one
  instruction. Flags are separate 1-bit registers.
* Control flow (block boundaries, call targets) is read from the lifted IR, not from the decoder.
  `Flow_Hint.Call` is only a hint; "a call returns to the next instruction" is recorded as an
  assumed edge (`Call_Return`).
* Overlapping instructions (a jump into the second word of a two-word instruction) are both
  kept, since the store is keyed by address. `Discovery.overlaps` lists each pair (outer start,
  inner start) and the output prints one line per pair. Blocks are not split for it, so when
  overlapping chains rejoin at an address that is not a block leader, the same instruction
  is in two blocks. Later layers that assume one instruction per byte must check the list.
* Every lifted instruction passes `ir.validate`. A frontend bug shows up as an unliftable
  instruction with the reason, not as wrong IR.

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

Still missing: differential testing against a real simulator (e.g. simavr), so that the
per-instruction expectations no longer depend on reading the manual by hand.

## AVR modelling assumptions

Listed at the top of `avr/arch.odin`. The ones a reader is most likely to trip over:

* code addresses are byte addresses; the hardware PC counts words;
* return addresses are 2 or 3 bytes as the profile says (`-pc3` forces 3);
* the I/O map comes from the profile. I/O register n is at data address `io_base + n`:
  0x20 on classic cores, where r0..r31 are also at data 0x00-0x1F, and 0 on XMEGA/AVRxt,
  which have no register window;
* constant-address data accesses to the register window and to SPL/SPH/SREG/RAMPZ/EIND map
  to registers, but only for registers the profile has; an absent one is plain memory.
  Pointer-based accesses do not map. RAMPD is not modelled;
* the core check is off without a known device (no `-device`, no ELF core), so then every
  decodable instruction is lifted;
* `ld r26, X+` and similar cases the manual calls undefined use "loaded value wins".
