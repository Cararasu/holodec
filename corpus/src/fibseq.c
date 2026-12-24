/* Iterative fibonacci, thesis example.
 *
 * RECONSTRUCTION: the original fibseq.c is lost. This was rebuilt from the
 * thesis listing (FIBSEQ_LISTING in tests/decode_test.odin) and the
 * disassembly of workingdir/fibseq.hex (avr-gcc 4.8.2): fibonacci takes and
 * returns a uint32_t, returns 0 for 0 and 1 for 1, and otherwise starts a
 * counter at 1 with the running values 0 and 1, adding them until the
 * counter reaches n. It returns fib(n), as tests/fib_test.odin checks for
 * that binary. The original called fibonacci(1000000000) and printed the
 * result with printf("Result %u"); here the input and the result are
 * volatile globals. */
#include "corpus.h"

volatile uint32_t in_n = 40;
volatile uint32_t out_r;

TESTED uint32_t fibonacci(uint32_t n)
{
	uint32_t a = 0, b = 1, c, i = 1;

	if (n == 0)
		return 0;
	if (n < 2)
		return 1;
	do {
		c = a + b;
		i++;
		a = b;
		b = c;
	} while (i != n);
	return c;
}

int main(void)
{
	out_r = fibonacci(in_n);
	return 0;
}
