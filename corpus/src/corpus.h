/* Shared by the corpus programs (see corpus/manifest.txt).
 *
 * Every function under test is TESTED: not inlined, so it survives at every
 * optimisation level, and not cloned, so it keeps its name (gcc would
 * otherwise emit e.g. `f.constprop.0` or `f.isra.0` at -O2 and above).
 * Inputs come from volatile globals and results go to volatile globals, so
 * the calls in main cannot be folded away. No I/O. */
#ifndef CORPUS_H
#define CORPUS_H

#include <stdint.h>

#define TESTED __attribute__((noinline, noclone))

#endif
