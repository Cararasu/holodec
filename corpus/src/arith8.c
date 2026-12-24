/* 8-bit arithmetic: + - *, constant and variable shifts, and signed and
 * unsigned compares. Operands promote to the 16-bit int, so products are
 * computed in unsigned to avoid signed overflow; sums and shifts fit. */
#include "corpus.h"

volatile uint8_t in_a = 0x9C, in_b = 0x2B;
volatile uint8_t in_n = 3;
volatile uint8_t out_r;

TESTED uint8_t a8_add_sub(uint8_t a, uint8_t b)
{
	return (uint8_t)((uint8_t)(a + b) ^ (uint8_t)(a - b));
}

TESTED uint8_t a8_mul(uint8_t a, uint8_t b)
{
	return (uint8_t)((unsigned)a * b);
}

TESTED uint8_t a8_mul_const(uint8_t a)
{
	return (uint8_t)(a * 10u + 7u);
}

TESTED uint8_t a8_shifts(uint8_t a, uint8_t n)
{
	n &= 7;
	return (uint8_t)((uint8_t)(a << n) | (uint8_t)(a >> n) | (uint8_t)(a << 3) | (uint8_t)(a >> 5));
}

TESTED int8_t a8_sar(int8_t a, uint8_t n)
{
	return (int8_t)(a >> (n & 7));
}

TESTED uint8_t a8_cmp_signed(int8_t a, int8_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | (a < 0) << 6);
}

TESTED uint8_t a8_cmp_unsigned(uint8_t a, uint8_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a > 100u) << 5);
}

TESTED int8_t a8_minmax(int8_t a, int8_t b, int8_t c)
{
	int8_t lo = a < b ? a : b;
	int8_t hi = a > b ? a : b;
	return c < lo ? lo : c > hi ? hi : c;
}

int main(void)
{
	out_r = a8_add_sub(in_a, in_b);
	out_r = a8_mul(in_a, in_b);
	out_r = a8_mul_const(in_a);
	out_r = a8_shifts(in_a, in_n);
	out_r = (uint8_t)a8_sar((int8_t)in_a, in_n);
	out_r = a8_cmp_signed((int8_t)in_a, (int8_t)in_b);
	out_r = a8_cmp_unsigned(in_a, in_b);
	out_r = (uint8_t)a8_minmax((int8_t)in_a, (int8_t)in_b, (int8_t)out_r);
	return 0;
}
