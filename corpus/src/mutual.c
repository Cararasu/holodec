/* Mutual recursion: even/odd, and Hofstadter's female and male sequences
 * (F(n) = n - M(F(n-1)), M(n) = n - F(M(n-1))). */
#include "corpus.h"

volatile uint16_t in_n = 25;
volatile uint16_t out_r;

TESTED uint8_t is_odd(uint16_t n);

TESTED uint8_t is_even(uint16_t n)
{
	return n == 0 ? 1 : is_odd(n - 1);
}

TESTED uint8_t is_odd(uint16_t n)
{
	return n == 0 ? 0 : is_even(n - 1);
}

TESTED uint8_t hof_m(uint8_t n);

TESTED uint8_t hof_f(uint8_t n)
{
	return n == 0 ? 1 : (uint8_t)(n - hof_m(hof_f(n - 1)));
}

TESTED uint8_t hof_m(uint8_t n)
{
	return n == 0 ? 0 : (uint8_t)(n - hof_f(hof_m(n - 1)));
}

int main(void)
{
	out_r = is_even(in_n);
	out_r = hof_f((uint8_t)in_n);
	out_r = hof_m((uint8_t)in_n);
	return 0;
}
