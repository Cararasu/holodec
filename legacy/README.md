# Legacy C++ code

Kept for reference only; it is not built or maintained.

- `main/`: the decompiler described in the master thesis (2018–2019).
- `main2/`, `main3/`, `cyaml/`, `CMakeLists.txt`: unfinished C++ rewrites (2019–2026).
- `libs/`, `include/`: vendored capstone and ELFIO headers used by the above.
- Text files: design notes from that time (IR spec, calling conventions, peephole examples).

The build files were written for the old layout and expect `capstone/` next to them, so they
will not build from here without adjusting paths. The capstone submodule itself stayed at the
repository root.

The active code is in `../src` (Odin). See `../ROADMAP.md`.
