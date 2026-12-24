/* A variadic function: avr-gcc passes all variadic arguments on the stack.
 * The fixed-argument wrappers are what the manifest lists for call mode. */
#include <stdarg.h>
#include "corpus.h"

volatile int16_t in_a = 1, in_b = -20, in_c = 300, in_d = 4000, in_e = -5;
volatile int16_t out_r;

TESTED int16_t sum(int16_t n, ...)
{
	va_list ap;
	uint16_t s = 0;

	va_start(ap, n);
	while (n-- > 0)
		s += (uint16_t)va_arg(ap, int);
	va_end(ap);
	return (int16_t)s;
}

TESTED int16_t sum3(int16_t a, int16_t b, int16_t c)
{
	return sum(3, a, b, c);
}

TESTED int16_t sum5(int16_t a, int16_t b, int16_t c, int16_t d, int16_t e)
{
	return sum(5, a, b, c, d, e);
}

int main(void)
{
	out_r = sum3(in_a, in_b, in_c);
	out_r = sum5(in_a, in_b, in_c, in_d, in_e);
	return 0;
}
