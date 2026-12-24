/* 32-bit arithmetic: + - *, constant and variable shifts, and signed and
 * unsigned compares. Signed overflow is avoided by computing in unsigned. */
#include "corpus.h"

volatile uint32_t in_a = 0x9C35A1F0, in_b = 0x2B710C3E;
volatile uint8_t in_n = 3;
volatile uint32_t out_r;

TESTED uint32_t a32_add_sub(uint32_t a, uint32_t b)
{
	return (uint32_t)((uint32_t)(a + b) ^ (uint32_t)(a - b));
}

TESTED uint32_t a32_mul(uint32_t a, uint32_t b)
{
	return (uint32_t)(a * b);
}

TESTED uint32_t a32_mul_const(uint32_t a)
{
	return (uint32_t)(a * 10u + 7u);
}

TESTED uint32_t a32_shifts(uint32_t a, uint8_t n)
{
	n &= 31;
	return (uint32_t)((uint32_t)(a << n) | (uint32_t)(a >> n) | (uint32_t)(a << 3) | (uint32_t)(a >> 17));
}

TESTED int32_t a32_sar(int32_t a, uint8_t n)
{
	return (int32_t)(a >> (n & 31));
}

TESTED uint8_t a32_cmp_signed(int32_t a, int32_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | (a < 0) << 6);
}

TESTED uint8_t a32_cmp_unsigned(uint32_t a, uint32_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a > 100u) << 5);
}

TESTED int32_t a32_minmax(int32_t a, int32_t b, int32_t c)
{
	int32_t lo = a < b ? a : b;
	int32_t hi = a > b ? a : b;
	return c < lo ? lo : c > hi ? hi : c;
}

int main(void)
{
	out_r = a32_add_sub(in_a, in_b);
	out_r = a32_mul(in_a, in_b);
	out_r = a32_mul_const(in_a);
	out_r = a32_shifts(in_a, in_n);
	out_r = (uint32_t)a32_sar((int32_t)in_a, in_n);
	out_r = a32_cmp_signed((int32_t)in_a, (int32_t)in_b);
	out_r = a32_cmp_unsigned(in_a, in_b);
	out_r = (uint32_t)a32_minmax((int32_t)in_a, (int32_t)in_b, (int32_t)out_r);
	return 0;
}
