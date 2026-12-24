/* Recursive fibonacci, thesis example.
 *
 * RECONSTRUCTION: the original fibrec.c is lost. This was rebuilt from the
 * thesis listing (FIBREC_LISTING in tests/decode_test.odin) and the
 * disassembly of workingdir/fibrec.hex (avr-gcc 4.8.2): fibonacci takes and
 * returns a uint32_t, returns 0 for 0 and 1 for 1, and otherwise adds the two
 * recursive calls. The original printed the result with printf("Result %u");
 * here it goes to a volatile global. The original main passed only r25:r24
 * (= 100) and printed a 16-bit result, so it probably called fibonacci
 * through a mismatched or implicit (int) declaration. */
#include "corpus.h"

volatile uint32_t in_n = 20;
volatile uint32_t out_r;

TESTED uint32_t fibonacci(uint32_t n)
{
	if (n == 0)
		return 0;
	if (n == 1)
		return 1;
	return fibonacci(n - 1) + fibonacci(n - 2);
}

int main(void)
{
	out_r = fibonacci(in_n);
	return 0;
}
