# holodec (Odin rewrite)

Layered decompiler. Only layers 0 and 1 exist so far, for classic AVR.

```
L0  loader   file -> memory map, entry points, symbols                 (Intel HEX)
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
```

`holodec.exe` with no arguments prints the options (`-pc3`, `-rampz`, `-eind`, `-entry=ADDR`).

## Rules for layer 1

* Lifting an instruction depends only on its bytes, its address and the frontend config.
  Nothing from analysis flows in, so the result can be cached and tested on its own.
* The flat IR names registers explicitly and is **not** SSA. Temporaries are local to one
  instruction. Flags are separate 1-bit registers.
* Control flow (block boundaries, call targets) is read from the lifted IR, not from the decoder.
  `Flow_Hint.Call` is only a hint; "a call returns to the next instruction" is recorded as an
  assumed edge (`Call_Return`).
* Every lifted instruction passes `ir.validate`. A frontend bug shows up as an unliftable
  instruction with the reason, not as wrong IR.

## How the semantics are checked

* `every_opcode_lifts_to_valid_ir`: all 65536 first words are decoded, lifted and validated.
* `decode_matches_thesis_*`: disassembly matches the listings from the thesis, which came from
  an independent disassembler.
* Per-instruction tests with flag values from the AVR instruction set manual.
* `fibonacci_*_runs_correctly`: the compiled functions from `workingdir/` are executed through
  the lifted IR and compared with the C source (iterative n = 0..40, recursive n = 0..15).

Still missing: differential testing against a real simulator (e.g. simavr), so that the
per-instruction expectations no longer depend on reading the manual by hand.

## AVR modelling assumptions

Listed at the top of `avr/arch.odin`. The ones a reader is most likely to trip over:

* code addresses are byte addresses; the hardware PC counts words;
* return addresses are 2 bytes unless `-pc3`;
* constant-address data accesses below 0x20 and to SPL/SPH/SREG map to registers;
  pointer-based accesses do not;
* `ld r26, X+` and similar cases the manual calls undefined use "loaded value wins".
