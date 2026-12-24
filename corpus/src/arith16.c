/* 16-bit arithmetic: + - *, constant and variable shifts, and signed and
 * unsigned compares. Signed overflow is avoided by computing in unsigned. */
#include "corpus.h"

volatile uint16_t in_a = 0x9C35, in_b = 0x2B71;
volatile uint8_t in_n = 3;
volatile uint16_t out_r;

TESTED uint16_t a16_add_sub(uint16_t a, uint16_t b)
{
	return (uint16_t)((uint16_t)(a + b) ^ (uint16_t)(a - b));
}

TESTED uint16_t a16_mul(uint16_t a, uint16_t b)
{
	return (uint16_t)(a * b);
}

TESTED uint16_t a16_mul_const(uint16_t a)
{
	return (uint16_t)(a * 10u + 7u);
}

TESTED uint16_t a16_shifts(uint16_t a, uint8_t n)
{
	n &= 15;
	return (uint16_t)((uint16_t)(a << n) | (uint16_t)(a >> n) | (uint16_t)(a << 3) | (uint16_t)(a >> 9));
}

TESTED int16_t a16_sar(int16_t a, uint8_t n)
{
	return (int16_t)(a >> (n & 15));
}

TESTED uint8_t a16_cmp_signed(int16_t a, int16_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | (a < 0) << 6);
}

TESTED uint8_t a16_cmp_unsigned(uint16_t a, uint16_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a > 100u) << 5);
}

TESTED int16_t a16_minmax(int16_t a, int16_t b, int16_t c)
{
	int16_t lo = a < b ? a : b;
	int16_t hi = a > b ? a : b;
	return c < lo ? lo : c > hi ? hi : c;
}

int main(void)
{
	out_r = a16_add_sub(in_a, in_b);
	out_r = a16_mul(in_a, in_b);
	out_r = a16_mul_const(in_a);
	out_r = a16_shifts(in_a, in_n);
	out_r = (uint16_t)a16_sar((int16_t)in_a, in_n);
	out_r = a16_cmp_signed((int16_t)in_a, (int16_t)in_b);
	out_r = a16_cmp_unsigned(in_a, in_b);
	out_r = (uint16_t)a16_minmax((int16_t)in_a, (int16_t)in_b, (int16_t)out_r);
	return 0;
}
