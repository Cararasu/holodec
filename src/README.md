# holodec (Odin rewrite)

Layered decompiler. Only layers 0 and 1 exist so far, for classic AVR.

```
L0  loader   file -> memory map, entry points, symbols                 (Intel HEX, ELF32)
L1  blocks   (addr) -> decoded instruction + flat lifted IR, cached;
             recursive discovery of basic blocks from that IR
    ir       the flat IR, its builder, validator, printer and interpreter
    avr      AVR decoder, lifter and register file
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
prints the options (`-ir`, `-pc3`, `-rampz`, `-eind`, `-entry=ADDR`, `-no-default-entry`).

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

* `every_opcode_lifts_to_valid_ir`: all 65536 first words are decoded, lifted and validated.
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
* return addresses are 2 bytes unless `-pc3`;
* constant-address data accesses below 0x20 and to SPL/SPH/SREG map to registers;
  pointer-based accesses do not;
* `ld r26, X+` and similar cases the manual calls undefined use "loaded value wins".
