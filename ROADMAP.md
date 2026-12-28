# holodec roadmap

Working plan for the Odin rewrite. It builds on what the thesis taught: accuracy needs testing,
assumptions must be explicit and revocable, and later layers must be able to feed facts back to
earlier ones.

Status as of 2026-12-25: phases 0 and 1 (except the optional DWARF item of 1.4), most of 2.1
(fact store), 2.2 (function composition), 2.3 (session library and project file) and 2.4 (JSON export and
website) done; layers 0 to 2 work for classic AVR (`src/`, 512 tests passing).

---

## Guiding rules

These apply to every phase. A feature that breaks one of them is not done.

1. **Every layer can be executed.** Flat IR, SSA and AST each get an interpreter. The test
   programs (starting with the Fibonacci binaries) are run at every layer and must give the
   same results as the C source. This is how "correct" is checked instead of claimed.
2. **Lower layers never change once built; facts flow back.** L1 (lifted instructions) is never
   modified. Everything above is derived from it plus a set of facts, and can be thrown away
   and rebuilt.
3. **Every fact has a source:** `Proven`, `Binary_Metadata`, `Calling_Convention`,
   `Heuristic` or `User`. Output can show which results depend on non-proven facts. Turning
   an assumption off must be possible and must make the dependent results go away.
4. **Measure, don't anecdote.** Every phase ends with exit criteria checked by a test or a
   metric over a corpus, not by reading two outputs.
5. **AVR first, all the way to readable output, before the second architecture.** One
   architecture end to end teaches more than two half-finished ones.
6. **The library does the work; the CLI and the website are thin wrappers (from 2.3 on).**
   Library code returns errors: it never prints and never ends the process. Whatever one
   wrapper can do, the other can do through the same call.

---

## Phase 0: Housekeeping (small)

- [x] Commit the WIP on `rebuild` (the ~80 C++ changes) as a checkpoint, then commit `src/`,
      `tests/`, `ROADMAP.md` separately.
- [x] Move `main/`, `main2/`, `main3/`, `cyaml/`, `CMakeLists.txt`, `holodec.sln` etc. into
      `legacy/` (or delete them on this branch; they stay in history). Keep `workingdir/`.
      (The capstone submodule stays at the root; its checkout has local changes.)
- [x] Replace the old `README.md` with a short description of the new design; link
      `src/README.md` and this roadmap.
- [x] CI: GitHub Actions running `odin build src -vet -strict-style` and `odin test tests` on
      Windows and Linux. Pin the Odin nightly version used. (Pinned to release `dev-2026-12a`; was `dev-2026-10` until 2026-12-25.)
      Since 2026-12-26 it runs only when started by hand; the tests are run locally instead.
- [x] `ols.json` for the Odin language server in VS Code.

**Exit:** CI is green on a clean checkout. (Done: first run green on ubuntu-latest and
windows-latest.)

---

## Phase 1: Make layer 1 trustworthy (AVR)

Today the per-instruction expectations come from reading the manual by hand. This phase
replaces that with an independent oracle and adds the inputs later phases need.

### 1.1 Toolchain and corpus
- [x] Install `avr-gcc`, `avr-objdump` and `simavr` (easiest in WSL; MSYS2 also packages
      avr-gcc). (Ubuntu 24.04 packages in WSL and on CI, pinned in `corpus/build.sh`; the
      harness uses the simavr library, `libsimavr-dev`.)
- [x] `corpus/`: small C programs (the thesis examples, plus loops, switch statements,
      function pointers, structs, 8/16/32/64-bit arithmetic, division helpers, varargs).
      A script builds each at `-O0 -O1 -O2 -Os` for 2–3 devices (e.g. atmega328p,
      atmega2560) as ELF with debug info plus a stripped `.hex`.
- [x] Keep the corpus build reproducible (script + pinned toolchain version); commit sources,
      not necessarily binaries. (Sources only; `corpus/build.sh --check` builds twice on CI.)

### 1.2 Differential testing against simavr
- [x] A small C harness on simavr's library: set registers, SREG, SP and a memory window,
      execute exactly one instruction, dump the state. Called from Odin as a subprocess
      (start with JSON lines; `foreign import` later if needed).
- [x] Per opcode class, generate random machine states (biased toward edge values: 0x00,
      0x7F, 0x80, 0xFF, carry in/out) and compare simavr's result with `ir.execute`.
- [x] Run it over every decodable opcode word (except the exclusions listed in src/README.md),
      not just a hand-picked list.
- [x] Fix every mismatch, or record it as a documented modelling choice (e.g. the undefined
      `ld r26, X+` cases). (The relative-jump wrap found by the call mode is fixed: relative
      targets wrap at the device's flash size, `avr.code_wrap`.)
- [x] Cross-check the decoder text against `avr-objdump` for the whole corpus.

**Exit:** 0 unexplained mismatches over N≥1000 random states per opcode class; disassembly
matches `avr-objdump` for every corpus binary. (Single-step part met: 0 unexplained mismatches
with N = 1000 per class on atmega328p and atmega2560; the corpus disassembles with 0
mismatches and no expected ones. Met.)

### 1.3 Device profiles
- [x] Replace `avr.Config` booleans with device profiles in a data file: flash size, return
      address bytes, RAM start/end, which of RAMPZ/EIND/RAMPD exist, the I/O map, and the
      interrupt vector count and size.
- [x] Mark I/O ranges as **volatile memory regions** (needed by the optimiser in phase 5).
- [x] `-device=atmega328p` on the CLI; infer a default from the ELF `e_flags` where possible.
      (`fibrec.elf` prints `; device avr2 (avr2, from ELF)`; `-device` wins over the ELF.)

### 1.4 ELF loader
- [x] Small ELF32 reader: program headers to segments, section headers, `.symtab`.
      (AVR ELFs map `.data` to 0x800000+; translate to `dmem` and the load address in flash.)
      (Done: `.data` is in both.)
- [x] Symbols become `Binary_Metadata` facts (function names and sizes). This is the ground
      truth for evaluating function discovery.
- [ ] Optional: read DWARF just enough for function parameters/return types, as ground truth
      for phase 4. Keep it test-only; the decompiler itself must not depend on it.

### 1.5 Robustness and performance
- [x] Vector table entries from the device profile instead of the "jumps before reset"
      heuristic (keep the heuristic for unknown devices).
- [x] Don't always add address 0 as an entry when the file format says otherwise; add
      `-no-default-entry`.
- [x] Measure lifting and discovery time on `media_unit_fw.hex`; set a budget (e.g. under
      50 ms) and keep it in CI. (Done: 6902 instructions, 893 blocks, 198 function entries
      from 127 initial entries; ~13-14 ms median with `-o:speed`; in the default build
      ~40 ms alone, up to ~65 ms within the parallel test run. The CI job `lift-budget` runs
      the timing test with `-o:speed` and fails if the fastest of 5 runs exceeds 50 ms; the
      default test run keeps the lift-once guard, a 2000 ms bound and a 3000 ms bound on ten
      copies of the firmware, see "Perf bound in CI" below.)
- [x] Decide what happens on overlapping instructions (already representable: instructions are
      keyed by address); add a test with a deliberately overlapping jump. (Done: both are kept
      and listed in `Discovery.overlaps`; see `src/README.md`.)

**Phase 1 exit:** the oracle tests pass, the corpus disassembles identically to objdump, and
discovered function entries reach ≥95% recall against ELF symbols for non-indirect code.
(Met. Recall, measured by `tests/recall_test.odin` over the 240 corpus builds without symbol
seeds: 1335/1335 both with the device profile and with the ELF core only. At the end of phase 1
it was 1326 (99.3%); the 9 misses were `is_odd` at -O2/-O3/-Os, reached only by a tail call,
which 2.2 now guesses. The 90 functions reached only through pointers are left out. avr-libc
and libgcc routines are reported apart: 327 of the 328 called ones are found. Entry precision is
reported, not required: 97.4%, 90.5% without `-device` (84.1% and 78.7% at the end of phase 1,
before calls to the next instruction stopped making entries); see "Open questions and risks".)

---

## Phase 2: Fact store, function composition (layer 2) and session library

### 2.1 Fact store
- [x] `facts` package. A fact has a subject (code address, function, call site, register or
      memory location), a kind, a value, a source, and an id.
      First kinds: `Function_Entry`, `No_Return`, `Jump_Targets`, `Call_Target`,
      `Call_Contract` (phase 4), `Location_Value` (e.g. avr-gcc's `r1 == 0`), `Stack_Delta`.
- [x] Conflict rule: `User` > `Proven` > `Binary_Metadata` > `Calling_Convention` > `Heuristic`.
      Keep losing facts too, so the UI can show "the heuristic said X, you overrode it".
- [ ] Dependency tracking: every derived artifact (function CFG, SSA, AST) records the fact
      ids it read. Changing a fact marks exactly those artifacts dirty. Start simple: a
      generation counter per function plus a read set.
      (Read sets with winner ids, per-kind versions and a generation fast path exist.
      Discovery and every function record one, and only the functions a change affects are
      built again. Not ticked: the SSA and AST artifacts come with later phases.)
- [x] Serialization: user facts are saved in a project file next to the binary, so
      decisions survive restarts.

### 2.2 Function composition
- [x] A function = entry plus the blocks reachable from it without crossing a call edge.
- [x] Blocks reachable from two entries (shared epilogues, code after a `jmp` into another
      function): detect tail calls (a jump to a known entry), otherwise allow a block to belong
      to several functions.
      (Done. A constant unconditional jump to an address that is no known entry can be a tail
      call too: `functions.update` then guesses an entry there, a `Heuristic` fact that
      `-noentry=ADDR`, `-no-guess` or `-no-heuristic` turns off. The jump must be the only way
      in, and the code there must lie outside the function, never come back and release no stack
      it did not push. Exact rules: `propose` in `src/functions/tail_guess.odin`.)
- [x] No-return detection: a function with no reachable return (e.g. `_exit`'s infinite loop)
      produces a `No_Return` fact (Proven), which removes the assumed `Call_Return` edges at its
      call sites, which can remove blocks. This is the first real feedback loop: test it.
      (Done: `tests/no_return_test.odin`.)
- [x] Call graph plus strongly connected components (needed for recursion in phase 4).
- [x] Re-run discovery from new facts without lifting again (L1 cache).

Decided in 2.1: the fact store also holds derived facts, tagged with their producer, so one
conflict rule and one explanation cover them (a user can override a proven `No_Return`).
`add_derived` refuses keys the producer read and kinds it enumerated. Mutual cases (F calls
G, G's `No_Return` depends on F) go through an explicit SCC fixed-point driver, not through
dirty marking. A reverse index from facts to their readers is built only if 2.2
measures a need; until then `is_stale` scans each read set. (Measured: no need, see "Reverse
index" below.)

**Exit (2.2):** function boundaries in the corpus match ELF symbols (report
precision/recall); setting or removing a `No_Return` fact rebuilds only the affected
functions (test).
(Met. Boundaries, measured by `tests/recall_test.odin` over the 240 corpus builds without
symbol seeds: 1324 of the 1335 non-indirect functions have exactly the bytes of their symbol
(99.2%; the test requires 95%, also per device, and allows no other than `dense` to differ).
Together with the libgcc and avr-libc routines it is 1605 of 1671, with 99.0% byte precision
and 99.3% byte recall. These numbers are the same with the device profile and with the ELF core
only. Boundary F1, which also counts false entries, is 96.3% and 92.7%. The 11 C functions that
do not match are `dense` in switch_dense: ten have their jump table inside, which is data, and one reaches its cases
by `push; push; ret`. (Before the jump tables of phase 3 it was 1320, and all 15 `dense`.) The
other 55 are libgcc routines; `src/README.md` has the table of causes, and none is a bug in the
analysis. Rebuilding: `no_return_change_rebuilds_only_affected_functions` in
`tests/rebuild_test.odin`.)

### 2.3 Session library and project file
Comes right after 2.2, so that every later phase builds on it.
- [x] Move `src/session.odin` out of the CLI into its own package: open a binary, query,
      change a fact, update, save. (`src/session/`; it returns its errors.)
- [x] The CLI only parses arguments, calls the session and prints.
- [x] One project file with the binary in it: a zip (`<file>.holodec`) with the binary, its
      hash, the device and its overrides, the options and the user's facts. It is enough on its
      own, so no path is stored. Command-line flags win over the file; a binary with another
      hash is an error, unless `-replace-binary` is given. The old JSON files (version 1) still
      load.
- [x] The file holds decisions, never results: results are recomputed. If later phases get
      too slow for that, they can keep results under `cache/` in the zip, which every changing
      save drops, or in a separate file that is safe to delete.
- [x] A save compares the file with what the session last read or wrote, by content and under a
      lock, so that the CLI and a running server cannot overwrite each other's changes
      unnoticed (on a local disk and by the same path, see "Open questions and risks"). The
      revision number in the file is for the messages; alone it is not enough, as a zip tool or
      `git checkout` can bring other content with the same one.

**Exit (2.3):** a test opens a binary, changes a fact, updates, saves and reopens through the
library alone, with the same result; no `os.exit` and no printing outside the CLI; a save on
top of a newer revision is refused (test).
(Met, by these tests in `tests/session_test.odin` and `tests/project_file_test.odin`:
`session_change_update_save_reopen`, which reopens the project without the binary beside it;
`library_does_not_print_or_exit`; `session_refuses_to_save_over_a_newer_revision` and
`project_file_concurrent_saves_lose_nothing`. Also `session_refuses_a_changed_binary` for another
build of the binary, and `session_save_keeps_unknown_files` for files of others in the project.)

### 2.4 JSON export and read-only website
- [x] JSON export of blocks, functions and the call graph. Later layers are added in their
      own phase. (`-json=FILE`, `src/export/`.)
- [x] A local HTTP server as a second program on the session library: function list,
      disassembly, call graph, facts with their sources. It keeps one session in memory.
      (`holodec-web`, `src/web/`. The call graph is shown as callers and calls.)
- [x] It listens on the local machine only and rejects requests that come from other
      websites (check `Host` and `Origin`).
- [x] Use Odin's own `core:http/server`. It listens on 127.0.0.1 by default, but does not check
      `Host` and `Origin`: that is ours. Handlers run on several threads unless `thread_count`
      is 1, and a session is for one thread at a time.
- [x] A function drawn as a graph whose blocks can be moved. The project file keeps the positions
      (`layout.json`). The website writes these layouts only, no facts and nothing else.

**Exit (2.4):** the website shows the same functions and blocks as the CLI for a corpus
binary (both compared with the JSON export in a test); a request with a foreign `Origin` is
rejected (test).
(Met: `web_shows_what_the_cli_shows` and `web_refuses_foreign_requests` in
`tests/web_test.odin`. In CI `tools/web/check_page.py` also compares what a browser shows, the graphs too, with the export.)

---

## Phase 3: SSA construction (layer 3)

- [x] First: a simpler IR per instruction. `add` and `sub` take an optional carry-in, `carry t, n` and
      `overflow t` give the flags of the operation that made `t`, and results go straight into
      registers. `cpi` went from 23 operations to 7, the whole corpus to less than half.
- [x] SSA data structure: per function, an arena (`virtual.Arena`) so rebuilding means
      `free_all`. Blocks with phis listed separately and terminators on the block, as the
      `main2` sketch already had.
- [x] Construction with Braun et al. 2013 ("Simple and Efficient Construction of SSA Form")
      straight from the flat IR, including removal of trivial phis.
- [x] Variables: each root register and flag. Sub-registers (needed for x86 later) as reads
      and writes of root pieces; design it now even if AVR doesn't need it.
- [x] Memory: start with one SSA memory value per space; prepare the region split (phase 5).
- [x] Call sites with a conservative contract: every register and memory space in and out.
- [x] **SSA interpreter.** Run the Fibonacci tests (and later the whole corpus) through SSA.
      Calls are executed by interpreting the callee's SSA (or by falling back to flat IR).
- [x] SSA validator: dominance of definitions, phi argument count equals predecessor count,
      widths.
- [x] **Places:** a table from every register write (instruction, register), function entry and
      call result to its SSA value, also for copies and constants, and for every value the
      instructions it comes from. Passes change values only through one `replace` that carries
      this along; the validator checks that no place is lost.
- [x] `-ssa` in the CLI. The website shows it, too, as a view of a function beside the listing and
      the graph. Phase 5 makes it readable.
- [x] Jump tables: recognised on SSA, they give `Jump_Targets` facts, which flow back into L2.
      (Package `tables`. In 14 of the 15 builds of switch_dense all 20 targets are found; the 15th has
      no computed jump, see "Unknown exits" below.)

**Exit:** every corpus test program gives identical results when executed from SSA as from
flat IR.
(Met: `ssa_calls_agree_<device>` in `tests/ssa_call_test.odin`, 7200 calls per device and each of
the 80 programs per device from reset until `main` returns. With simavr,
`oracle_corpus_functions_agree` compares the same calls with it, too. Only the cases of `dense` in
switch_dense on attiny85 at -O0 run from the flat IR, as they are reached by `push; push; ret`.)

---

## Phase 4: Signatures and inter-procedural analysis

This was the thesis's hardest unsolved part. The design change: contracts live on call sites
(and on functions as defaults), start conservative, and are refined by facts with sources.

- [ ] Contract per location: inputs `used | unused`; outputs `preserved | clobbered |
      written | delta(+k)`; memory regions `read | written | untouched`.
- [ ] **Bottom-up over SCCs of the call graph** (Van Emmerik's preservation analysis):
      callee-saved registers, stack-pointer delta, parameters (live at entry). Recursion and
      mutual recursion are handled by iterating within an SCC to a fixed point, which the thesis
      could not do.
- [ ] **Top-down:** which return values are used by any caller. Only valid under a
      closed-world assumption, so this produces facts with source `Heuristic`, and indirect
      calls break it.
- [ ] Calling-convention profiles as data, e.g. avr-gcc: args r25..r8, return r25:r22..,
      call-saved r2–r17, r28, r29, `r1 == 0` at call boundaries, `r0` scratch.
      Facts with source `Calling_Convention`, switchable per function.
- [ ] Indirect calls get the ABI contract (marked assumed), until resolved.
- [ ] User overrides of a contract, which mark callers dirty and rebuild them.
- [ ] Group byte registers into wider parameters (r25:r22 as one 32-bit argument) when every
      use treats them together: dataflow evidence (`Proven`), otherwise ABI (`Calling_Convention`).

**Exit:** on the corpus, signature accuracy against DWARF (parameter count and width, return
width) is reported per optimisation level, separately for proven-only and with ABI facts.
Turning ABI facts off still gives correct (if noisier) output.

---

## Phase 5: Optimisation passes

Every rule must preserve executable semantics: after each pass, the SSA interpreter must
still pass the corpus tests.

### 5.1 Conservative (no assumptions)
- [ ] Dead code elimination, copy propagation, constant folding (reuse `ir.eval_*`).
- [ ] Peephole framework. Each rule has a unit test that evaluates before and after on
      random inputs (exhaustively for widths ≤ 8 bits).
- [ ] Rules carried over from the thesis, re-done with tests:
      append/split simplification, flag patterns to comparisons (unsigned and signed `<`,
      `<=`, ...), multi-byte arithmetic fusion (add/adc chains into one 32-bit add, sub/sbc,
      cp/cpc chains into one compare), `x - 0xFFFFFFFF` to `x + 1`.

### 5.2 With assumptions (tagged)
- [ ] Stack frame not aliasable (source `Heuristic`): split memory into stack slots and
      promote them to variables. Spills and saved registers disappear.
- [ ] Volatile regions from the device profile are never optimised; everything else can be.
- [ ] `r1 == 0` (avr-gcc) as a `Calling_Convention` fact.
- [ ] Two SSA variants, conservative and with assumptions. Every expression in the second
      records which facts it relies on and which conservative expression it came from.

**Exit:** the iterative Fibonacci in SSA is reduced to 32-bit operations with no flag or
byte-split noise, with assumptions on; with assumptions off it is correct but longer.
Both variants pass the corpus execution tests.

### 5.3 Possible values (after 5.1 and 5.2)
- [ ] Value range analysis on the simplified SSA: for every value its lowest and highest value, the step
      between them and the bits that are known. It is computed, not tried out, so it also works for 32 and
      64 bits. Behind a check a value has fewer possible values, so the result belongs to a place, not only
      to the variable.
- [ ] Each result says what it rests on (proven, or the assumptions it needs) and which check narrowed it. It
      is computed again when needed and never saved. It is part of the JSON export.
- [ ] Computed jumps that phase 3 does not recognise use it.
- [ ] A way that never runs is cut off: if the possible values, or a constant from 5.1, decide a branch, the
      other way out of it is no part of the function any more.

**Exit (5.3):** in the corpus execution tests, no value ever lies outside its computed range; for 8-bit
values, the ranges agree with trying all inputs.

---

## Phase 6: Leaving SSA and building the AST (layer 4)

- [ ] SSA destruction with parallel copies on phi edges plus interference-based coalescing
      (Sreedhar et al. 1999 "Method I"; Boissinot et al. 2009). Regression test: the
      `first`/`second` swap in the iterative Fibonacci loop that the thesis output lost.
- [ ] Control-flow structuring based on "No More Gotos" (Yakdan et al., NDSS 2015), which the
      thesis implementation was based on; gotos only as a last resort, counted.
- [ ] AST: statements, expressions, typed variables (width and signedness from the operations
      that use them; real type recovery comes later).
- [ ] Expression simplification on the AST (not while printing).
- [ ] **AST interpreter**, same corpus tests again.
- [ ] Variables: groups of SSA values joined by phis, through spill slots and through calls that
      preserve the register, with pieces for multi-byte ones. One register can hold several, and
      one can move between registers.
- [ ] Variable naming: parameters `arg_N`, return `result`, locals by role; user renames are
      facts. A name or type is saved with the places the variable is written at (function,
      instruction, register, bits), never with a value number. A name at one place applies to all
      connected ones, unless the user splits them. Functions that share code have their own names.
      A copy `b = a` comes back if both are named or live at the same time.

**Exit:** both Fibonacci functions print as code a reader recognises as the C source, the
AST interpreter agrees with the binary on the corpus, and the goto count is reported.

---

## Phase 7: Output and interaction (layer 5)

- [ ] Pseudo-C printer. Results that depend on non-proven facts are marked (e.g. a comment
      or highlight naming the assumption).
- [ ] CLI commands: `list`, `show <function>`, `fact set/unset ...`; each re-runs only what is
      dirty.
- [ ] Hovering over a value or variable in the website shows which values it can have at this place and why
      (from 5.3).
- [ ] Complete the JSON export started in 2.4 (contracts, SSA, AST), for external tools and
      for diffing outputs between versions.
- [ ] Editing in the website (2.4): facts first, then whatever each phase adds (signatures,
      names). Every edit goes through the session library, is saved, and rebuilds only what
      is dirty.
- [ ] C interface to the library (shared library, opaque handles), so that programs in other
      languages can link against it. Last, because it is hard to change once others use it.

**Exit:** changing a call-site signature, from the CLI or the website, rebuilds the affected
callers and the printed code changes accordingly, with no full restart; a small C program
opens a binary and lists its functions through the C interface (test).

---

## Phase 8: Second architecture (x86-32/64)

Start only after phase 6 works for AVR.

- [ ] Prerequisite: operands wider than 64 bits (SSE/AVX). Replace `u64` values with a wide
      value type in IR, interpreter and folding (`core:math/big` or a fixed 512-bit type).
- [ ] **Requirement: instructions are data, loaded at run time.** Fixing or adding an instruction
      (decoding and semantics) needs no recompile, and users can add their own, e.g. for custom
      chips. Loaded descriptions are checked like all input: a mistake is an error with its
      place in the file, never wrong IR. A project must notice when the descriptions changed.
- [ ] Decision point: how to write the semantics. The requirement rules out (c) as the only way.
      Options: (a) capstone for decoding plus semantics in our own spec language;
      (b) Ghidra SLEIGH specs through a C shim around libsla (Odin can't call C++);
      (c) hand-written Odin builder code as for AVR.
      Recommendation: (a) or (b); hand-writing x86 semantics is where the thesis bugs were.
      Whichever is chosen, it is checked against **Unicorn**, the same way phase 1 checks AVR
      against simavr.
- [ ] If (a): the spec language. It produces exactly the `ir.Builder` calls the AVR lifter makes
      today; port AVR to it as the first test, and check the generated IR is identical. Measure
      lifting speed against the Odin code.
- [ ] Sub-registers with `zero_extends_parent` (already in `arch.Register`), flags as separate
      registers, segment registers.
- [ ] Builtins: named operations with declared inputs, outputs and memory effects and their own
      evaluator, for instructions that would only be noise as plain arithmetic: crypto (AES, SHA,
      CRC32, carry-less multiply) and string instructions. `repne scasb` lifts to a general memory
      scan; that it is a `strlen` (al = 0, no limit) is recognised later, on SSA. On AVR only `des`
      would need one.
- [ ] Loaders: ELF64 and PE.
- [ ] Calling conventions: SysV x86-64, Microsoft x64, cdecl/stdcall.
- [ ] Stack-pointer delta analysis becomes essential (x86 `ret` is just a load and a jump).
- [ ] Jump tables with 32-bit and 64-bit indexes: package `tables` tries all values of an index, which only
      works for small ones. It has to use the ranges of 5.3 instead.

**Exit:** x86-64 corpus (gcc and clang, -O0..-O2) passes the same layer-by-layer execution tests.

---

## Phase 9: Evaluation and further work

- [ ] Benchmark report generated from the corpus: function boundary F1, signature accuracy,
      execution equivalence, readability (lines, gotos, variable count), per optimisation level.
- [ ] Comparison with Ghidra (which supports AVR8) on the same corpus and metrics.
- [ ] Computed jumps that neither phase 3 nor the ranges of 5.3 recognise: full value-set analysis on SSA.
- [ ] Type recovery (structs, pointers, arrays), in the spirit of TIE / Mycroft.
- [ ] Scripting or plugin interface for custom passes and facts.

---

## Order of the next concrete steps

Steps 1 to 7 are done.

1. Phase 0 completely (commit, legacy move, CI).
2. 1.1 toolchain and a first corpus of ~10 programs.
3. 1.4 ELF loader (gives ground truth early).
4. 1.2 simavr harness: the biggest increase in confidence per effort.
5. 2.1 fact store, then 2.2 function composition with the `No_Return` feedback loop.
6. 2.3 session library and project file, then 2.4 JSON export and the read-only website.
7. Phase 3, with the SSA interpreter written alongside the SSA builder, not after it.
   Editing in the website grows along with the phases; the C interface comes last (phase 7).

## Open questions and risks

- **Odin and C++:** SLEIGH, and most existing lifters, are C++. Option (b) in phase 8 needs a C
  shim; budget for it or choose (a).
- **Interpreter speed:** fuzzing and corpus execution at three layers need a fast enough
  interpreter. Measure in phase 1; if needed, compile the flat IR of a block into a compact
  bytecode.
- **Closed-world analysis:** top-down return-value pruning is wrong whenever an indirect caller
  is missed. Keeping it as a `Heuristic` fact (shown, revocable) is the mitigation.
- **Calls to the next instruction:** `rcall .+0` is how avr-gcc reserves stack, so such a call
  makes no function entry. A real function that is called only from directly before it is then
  part of its caller unless a symbol or `-entry` names it. None in the corpus (268 such calls
  reached in 240 builds). The recall evaluation fails if such a call makes an entry again.
- **Convergence of `functions.update`:** argued, not proven. If claims and guesses come back to
  an earlier state, it falls back to the results without derived facts and warns
  (`.Not_Converged`); known only for facts that contradict each other or the code. Tests with
  random programs and fact changes, and one on `media_unit_fw.hex`, compare each update with a
  fresh analysis.
- **Contradicting facts in a long session:** while a `User` fact contradicts another
  (`-noreturn` plus `-noentry` on one address) or a no-return claim is suppressed, every update
  after a fact change retracts all derived facts, adds them again and builds most functions
  again. On `media_unit_fw.hex` that is 2 to 14 ms per change, depending on the function, instead
  of 0.3 ms; at most the cost of a first analysis. The store does not keep growing:
  `session.update` replaces it now and then.
- **Wrong tail-call guesses:** code outside the function that only one jump reaches and that
  restores nothing (an epilogue that is only `ret`) looks like a function. All 17 guesses in the
  240 corpus builds are symbols; hand-written assembly is untested.
- **Missed tail calls:** no guess for a target that sets up a frame through SP (needs the stack
  analysis of phase 4), for `brXX .+2; rjmp T`, for one whose code has a computed jump, or from functions that
  start with a jump or can leave to an unknown address. So a function with a switch that is only tail-called stays a
  part of its caller.
- **Two guesses for one entry:** if two functions tail-call it, the printed note names the jump
  whose fact is older, so it can depend on earlier changes. Nothing else does.
- **Shared code makes functions too wide:** a branch or fall-through into another entry is
  followed, e.g. the startup code of `fibrec.elf` includes `fibonacci`. In the corpus this
  concerns no C function, only libgcc's `__ashrdi3`, which falls through into `__lshrdi3` (15
  cases, 810 bytes in 240 builds). `__mulsi3` with `__mulsi3_helper` (10 cases on attiny85, 460
  bytes) looks the same in the numbers but is one function: nothing else enters the helper, only
  the symbols split them.
- **Unknown exits:** an unresolved `ijmp` (also `-mcall-prologues`) or a lift failure blocks
  no-return claims and guesses. That costs some, it makes no wrong ones. But a jump through
  `push; push; ret` counts as a return, so such a function is closed and may guess a tail call
  to its own code: in `cpi; brcs L; ldi; rjmp D; L: push; push; ret; ...; D: add; ret`, `D`
  becomes a function. None in the corpus. The switch of `dense` at -O0 on attiny85 is of that kind, so its cases
  (342 bytes) are missing from the function, and nothing reports it.
- **Jump tables behind shared code that is not straight:** a jump to `__tablejump2__` has its own
  targets, as the code there is straight up to its `ijmp`. If the shared code has a branch, or is
  reached by one or by running into it, the one fact on its jump holds the targets of all who come
  there, if none of them has a list for its own jump to that code. A constant jump behind such a
  branch is also shared by all of them. It gets a fact only if the list of one function has all
  targets, as for one switch that others enter in the middle, and else all of it stays unknown.
  With the one list for all each function gets the cases of the others, too, which makes them too large,
  and one of these cases can look like a tail call to the code after its own switch, which makes a
  function of that. avr-gcc's own shared code is not like that; hand-written code can be. As the
  time grows with the square of the functions, there is a limit (`MAX_SHARED`), and beyond it none
  of these switches is resolved. It works one round late, as it counts what is known before a run,
  so made-up programs can take minutes and gigabytes before they get there. A `Jump_Targets` fact
  with the function in its key would be the way out.
- **A way to a switch that never runs:** gcc copies checks, and one of the copies can lead to
  `__tablejump2__` although it never runs there. It has no answer, so the function stays open,
  although its switches have their lists. Value ranges can close it, by cutting off such ways (5.3).
  If several of these ways meet at the `ijmp`, it can get a list, and the function is closed. That
  list can be longer than those of the switches. Only seen in made-up programs, see `src/README.md`.
- **Tables contained in each other:** if several functions share a jump behind a branch in shared
  code, and all cases of one table are also cases of another one, that looks like one switch that
  some enter in its middle, and one function gets the cases of the other. The addresses that were
  read from the table would tell them apart: `find` knows them, but its `Result` does not have them.
  Not known from a compiler.
- **A mask after a sum:** `inc r24; andi r24, 3` has four values, but the mask counts as a part of
  the calculation there, and without a check the jump is refused as `Unlimited`, also behind a
  branch on `r24 == r22`, which says nothing about the length. Only a jump that stays unknown.
- **An index that is checked on each way:** for a `switch` in a loop gcc -O2 copies the check to
  the end of the loop, and the ways meet only behind it, right before the jump. The search for
  tables wants one check that holds for all ways, so the jump stays unknown. Value ranges would
  find it: the range of the phi is that of its ways together.
- **Trampolines taken for vectors:** in a mega2560 ELF file without `-device` the linker's
  trampolines (`jmp` to a case) follow the vectors and look like more of them. Each case becomes a
  function, all of them share the rest of the switches, and with 20 or more switches in one
  function the limit for shared jumps leaves all unknown. The symbol `__trampolines_start` says
  where they begin.
- **Jump tables that are not found:** a switch over one byte with more than 127 cases, one whose range the compiler knew
  without a check (`x % 5`), one that is also behind a check of something that is read with its index (`if (ok[x])`), one over a
  `uint32_t`, and two switches in one function that share a jump behind code that is not straight. The jump stays
  unknown, which is reported. `src/README.md`, "Jump tables", has all limits.
- **Time for deeply nested jump tables:** every switch that is only reached through a case of another one takes a run of
  the whole analysis more, up to 63 deep. Beyond that the program gets no jump table at all. The time is also quadratic in
  the switches of one function. And every change of a fact finds all tables anew.
- **`Proven` means proven from the facts in effect:** a no-return claim can rest on a jump table, which always assumes
  something (its source is `Calling_Convention`, or even `Heuristic`), or on a wrong `User` fact about a jump, and does not say so. Accepted
  for now. A source or a note that carries the weakest assumption on would need the claims to know which facts they
  rest on.
- **r1 and EIND after a call:** jump tables that need it take them to be 0 there, as avr-gcc's convention says. If the
  called function is hand-written and leaves something else, the list is wrong. The source is `Calling_Convention`, and
  the note says `r1 = 0 after calls`. The contracts of phase 4 can check it.
- **Jump tables that are too long:** package `tables` cannot see where a table ends, only what limits the index. If a
  condition or a mask is weaker than the table is long, the entries behind it count, too. That goes for an index that is
  computed from parts and then checked (`switch (lo * 4 + hi)`), too, which is taken as one number whatever it is made of.
  They are noticed only if one cannot be lifted or a target lies in the bytes that were read. So no list is `Proven`: the
  source is `Calling_Convention`, and the note says that the index is taken to be limited to the length. If no check names an
  end, as for `x > 0` over a signed byte, the source is `Heuristic`, and the note says that, too.
- **Checks that a jump table does without:** a check against something unknown (`if (x < y)`) cannot be tried out. If the other
  checks are a limit, the list is what these leave, with the source `Heuristic` and a note that names the check. It is too
  long if that one was tighter: 26 % of the lists in random programs that are made for it, see `src/README.md`. The
  ranges of 5.3 can say more about y.
- **Only "does not return" is claimed:** a function that returns gets no fact, so the analysis
  cannot overrule a wrong "does not return" from a source below `Proven`. None adds one today;
  revisit with an ABI or heuristic producer (`abort`, `exit`).
- **Copies of shared code:** each function builds its own blocks for the code it shares. The
  vector slots of one table often share their target's code, so there is a copy per slot.
- **Wrong frames in the SSA interpreter (from phase 4 on):** which waiting frame goes on after a return is a
  heuristic by return address and stack pointer. It changes no result today, as every value after a call comes
  from the machine. Once contracts let forms keep values over calls, a program can get those of another frame,
  e.g. in a recursion that saves its return address and takes arguments off, or after a register call that returned
  elsewhere (more examples in `src/README.md`, "Running it"). So phase 4 needs a rule of its own first. Idea:
  compare the kept registers with the machine when a frame goes on.
- **Self-modifying code / `spm`:** out of scope; `spm` is an opaque intrinsic and the output
  should say so. Jump tables are read from the file even if the program could change them.
- **simavr 1.6 as the oracle:** old (2018), but it is what Ubuntu 24.04 ships; not built from
  source. Its bugs look like lifter bugs, so they become `Oracle_Bug` entries in
  `tests/oracle_allow.odin` that cite the manual. One so far: a taken skip over `adiw`/`sbiw`
  with K mod 16 = 12..15 skips 4 bytes, as if the next word were `jmp`/`call`.
- **Undefined-behaviour modelling choices** (`ld r26, X+` and the like, `lpm/elpm r30/r31, Z+`)
  are not checked against hardware (src/README.md "AVR modelling assumptions").
- **Code targets beyond the flash size:** absolute targets at or beyond the end of flash
  (`jmp`/`call`, `ijmp`/`icall`, `eijmp`/`eicall`, `ret`/`reti`) are compared, but the lifter and
  simavr both leave them unwrapped, while the hardware wraps at the flash size. So they are not
  checked against hardware. Profiles now give the flash size; wrapping them is still open.
- **Relative-jump wrap is not single-stepped:** single steps keep the PC 4 KiB from the ends of
  flash, so the wrap of `rjmp`/`rcall`/`brXX` at the end of flash is covered only by the call
  mode, the objdump check and `tests/wrap_test.odin`. An explicit single-step wrap probe is
  still to add.
- **Peripheral I/O is not checked:** I/O instructions on addresses simavr hooks are not
  single-stepped, and `lds`/`sts` never use them. Pointer and stack accesses to them are
  refused by the harness and never single-stepped either. The lifter treats them as plain
  memory. Revisit when profiles mark volatile regions (1.3, phase 5).
- **Odin version:** the code is developed on release `dev-2026-12a`, which CI pins too. The
  oracle client uses `core:os` process and pipe calls, which may differ between releases; CI is
  the check.
- **XMEGA-only `des`:** decoded, but not lifted and not single-stepped, and its operand is
  spelled differently from objdump (src/README.md "Known bugs").
- **Scope creep:** types, a GUI and the second architecture are the usual time sinks. Each
  starts only after its prerequisite phase meets its exit criteria. The website (2.4) starts
  read-only and small, and must not hold up phase 3.
- **Perf bound in CI:** the 2000 ms timing test on `media_unit_fw.hex` only catches slowdowns
  above roughly 30-50x (cubic cost). Quadratic cost is caught by a synthetic input built in
  the test: ten relocated copies of the firmware (69020 instructions) must lift and discover
  within 3000 ms in the default build (measured 510-660 ms; a linear-scan store lookup took
  10.5-12 s, a pairwise overlap check ran into the 60 s timeout). The margin is only ~3-6x
  each way: a runner more than ~4x slower than the development machine would fail it, and a
  quadratic term that costs less than ~4x at 69020 instructions passes. A 60 s runner timeout
  fails the six perf tests on a hang (forced thread kill, which in rare cases, e.g. while a
  lock is held, may still not let the runner finish). Two other tests have such a
  timeout, the rest have none; the CI job timeouts (20 min on `build-and-test`, 15 min on
  `lift-budget`) are the real backstop. The `lift-budget` job checks the 50 ms
  `-o:speed` budget on wall-clock time (fastest of 5 runs, ~10-11 ms locally), so a
  much slower shared runner could fail it.
- **Cost of the function analysis:** `functions.update` from nothing, lifting included, takes
  ~30 ms on `media_unit_fw.hex` with `-o:speed` (lift and discovery alone ~11 ms; ~100 ms in the
  default build): 199 functions, 4 passes, 3 discovery runs. Ten copies take ~470 ms (1.2-3.3 s
  in the default build). A changed `No_Return` fact costs ~7-11 ms and builds 4 functions; about
  70% of it are two runs of discovery over the whole program, from cached lifts. That grows with
  the program (~90 ms on ten copies, measured once by hand), so incremental discovery is what to
  look at if updates get too slow.
  No test holds these times, only the bounds of 2000 ms and, for ten copies, 12 s in the default
  build; a cost quadratic in the number of functions passes them. The work on ten copies is
  counted: it must take as many passes and discovery runs as one copy, and exactly ten times as
  many builds and searches for guesses.
- **Reverse index (decided: not built):** an index from facts to their readers would save the
  `is_stale` scan over all read sets. With `-o:speed` that takes 0.01-0.02 ms for the 199
  functions and 0.03-0.11 ms with the solutions and proposals. An update after a changed
  `No_Return` fact scans in each of its two passes, 1-2% of its time. After a fact that nobody
  has read it is ~13% of 0.25-0.35 ms. On ten copies one scan took 0.8 of ~90 ms (measured once by
  hand). Measure again (`media_unit_fw_analysis_time` logs it) when SSA and AST artifacts have
  read sets too, or when discovery is incremental.
- **AVR external memory (accepted):** generic profiles end RAM at 0xFFFF, and without a
  device RAM is 0x200-0xFFFF. External memory (XMEM/EBI) and the flash that AVRxt maps into
  data space therefore count as non-volatile RAM.
- **Flash volatility (accepted):** `pmem` has no regions, so `is_volatile` is true for every
  flash address until phase 5 adds a flash region kind.
- **Vector slots (accepted):** with a device profile, any `rjmp`, `jmp` or `reti` in a slot
  below the reset target becomes an entry. In an assembly image that puts code there, that
  code is marked as an entry.
- **Wrong `-device` (accepted):** the core check turns good code into lift failures. The
  reason names the core and the device, and `-no-isa-check` is the escape.
- **The zip package is new:** `core:archive/zip` came with Odin `dev-2026-12a`. Our tests cover what
  we rely on: locks, truncated files, files of others in the zip, recovery after a killed save.
  Recheck when the Odin version changes, also the field `Writer.old`, which has no documentation and
  which the comparison under the lock reads.
- **Our own lock file on Windows:** `core:archive` gives up its lock there just before the rename,
  which lost a save in a test. So a save also holds `<path>-lock`. That lock goes by the path: if two
  programs reach one project through a short 8.3 name or a link, they do not see each other's, and
  one save can be lost. If a later Odin keeps its lock, ours can go.
- **Network drives** may not honour the locks, so if two people save to one project on a share, one
  save can be lost.
- **A project that another program keeps open** cannot be saved on Windows: the save fails after 1 s,
  and nothing is written.
- **Programs that ignore our locks:** on Linux locks are only advice, so what zip tools, git and
  editors change between the comparison and the rename of a save is lost. On Windows the project is
  closed to all others until just before the rename; only what they change in that short gap is lost.
- **Symlinks:** the first save through a symlink makes a regular file in its place, and the file it
  pointed to keeps the old state.
- **A killed save** can leave `<path>-temp` and `<path>-journal`. The next save cleans up, but until
  then a copy of the project without its journal may be unreadable.
- **The firmware travels with the project,** also into public repositories and bug reports. Only the
  documentation warns of it. `-export` gives the decisions alone.
- **One damaged file loses everything:** binary and decisions are in one zip. A save never writes over
  a damaged one; the backup is a copy of the project, or `-export` for facts, suppressions and disabled
  sources (not for device and options).
- **Hostile decisions:** a `decisions.json` may have at most 262144 values, checked before it is parsed.
  One made for it still takes up to about 250 MB and one to two seconds (half a second optimized), and
  such a project can be very small. A server that opens projects of strangers needs its own limits for
  memory and time.
- **Hostile binaries:** the names in an ELF are limited, as many symbols can share a long one. Two things
  are not. Overlapping functions each have a copy of what they share, so the update, `/api/program` and the
  export grow with the square of the code: a file of 35 KB with 2000 function symbols on a run of 2000
  `rcall`s takes 10 s and 1.3 GB to update, and gives 192 MB from `/api/program` (debug build). And memory
  that a file only declares is analysed: an ELF of 265 bytes with 8 MiB (`p_memsz`) of flash is lifted as
  4 million `nop`s, in 20 s and 1 GB. Accepted, as users open only files of their own choice. A server
  that opens files of strangers needs limits for memory and time.
- **Other users of the same computer** can open the website while `holodec-web` runs, and so can their
  programs: the checks keep out only other websites. They see the firmware and can move the blocks of a drawn
  graph, but change nothing else. The fix would be a secret in the address, which breaks bookmarks. Accepted,
  as only one user logs in for now.
- **Converted line ends:** git with `core.autocrlf` changes the bytes of a `.hex`, so the same firmware
  is refused as another build. The project opens without the file, and `-replace-binary` helps, too. If
  that becomes a nuisance, compare the loaded segments as well.
- **Notes and names are printed verbatim:** notes in the entry labels, `-functions` and `-facts`,
  entry names in `-facts`, and symbol names in the function and block labels and in
  `-functions`. In a note from a project file a `)` makes the label ambiguous, and a newline in
  a note or a name breaks the line it is printed on.
- **Coarse enumeration versions:** any change to a fact of one kind dirties every reader that
  enumerated that kind (today: all of discovery). Fine for whole-program artifacts; the
  functions of 2.2 use point reads only.
- **Only typed function symbols seed discovery:** `facts.add_symbols` skips `Object` and
  untyped (`Other`) symbols, so local labels and PROGMEM tables are not entries. avr-libc's
  assembler routines are untyped too; they are found only when something calls them.
- **libgcc inner labels as entries:** `__divmodhi4_neg1/_neg2` and `__divmodsi4_neg2` are
  real `rcall` targets inside libgcc routines (`__divmodhi4`, `__divmodsi4`), so they become
  entries: all 45 false entries with the device profile. The `_neg2` parts are then missing
  from the routine around them (300 bytes in 30 routines). Reported, not fixed.
- **Trampolines taken for vector slots without `-device`:** on atmega2560 the `.trampolines`
  `jmp` stubs (for `gs()` pointers and jump-table labels in fnptr and switch_dense) lie before
  the reset target, so the generic "jumps before reset" heuristic makes the stubs entries
  (130 stub entries over the 10 atmega2560 fnptr and switch_dense builds). They are the whole
  drop in entry precision from 97.4% to 90.5%, and in boundary F1 from 96.3% to 92.7%. A device
  profile avoids them; a fix would go into `src/avr/frontend.odin`.
- **Odin `core:encoding/json` quirks:** the project parser works around an unchecked integer
  parse (wraps on overflow) and `\u` escapes of a lone surrogate, which become U+FFFD. Rechecked
  with `dev-2026-12a`: both are still there. That release limits the nesting depth and refuses
  malformed `\u` escapes by itself; the parser's own checks for them stay. Recheck when the Odin
  version changes.
