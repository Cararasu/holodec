/* 64-bit arithmetic: + - *, constant and variable shifts, and signed and
 * unsigned compares. Signed overflow is avoided by computing in unsigned. */
#include "corpus.h"

volatile uint64_t in_a = 0x9C35A1F0DEADBEEF, in_b = 0x2B710C3E12345678;
volatile uint8_t in_n = 3;
volatile uint64_t out_r;

TESTED uint64_t a64_add_sub(uint64_t a, uint64_t b)
{
	return (uint64_t)((uint64_t)(a + b) ^ (uint64_t)(a - b));
}

TESTED uint64_t a64_mul(uint64_t a, uint64_t b)
{
	return (uint64_t)(a * b);
}

TESTED uint64_t a64_mul_const(uint64_t a)
{
	return (uint64_t)(a * 10u + 7u);
}

TESTED uint64_t a64_shifts(uint64_t a, uint8_t n)
{
	n &= 63;
	return (uint64_t)((uint64_t)(a << n) | (uint64_t)(a >> n) | (uint64_t)(a << 3) | (uint64_t)(a >> 33));
}

TESTED int64_t a64_sar(int64_t a, uint8_t n)
{
	return (int64_t)(a >> (n & 63));
}

TESTED uint8_t a64_cmp_signed(int64_t a, int64_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | (a < 0) << 6);
}

TESTED uint8_t a64_cmp_unsigned(uint64_t a, uint64_t b)
{
	return (uint8_t)((a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a > 100u) << 5);
}

TESTED int64_t a64_minmax(int64_t a, int64_t b, int64_t c)
{
	int64_t lo = a < b ? a : b;
	int64_t hi = a > b ? a : b;
	return c < lo ? lo : c > hi ? hi : c;
}

int main(void)
{
	out_r = a64_add_sub(in_a, in_b);
	out_r = a64_mul(in_a, in_b);
	out_r = a64_mul_const(in_a);
	out_r = a64_shifts(in_a, in_n);
	out_r = (uint64_t)a64_sar((int64_t)in_a, in_n);
	out_r = a64_cmp_signed((int64_t)in_a, (int64_t)in_b);
	out_r = a64_cmp_unsigned(in_a, in_b);
	out_r = (uint64_t)a64_minmax((int64_t)in_a, (int64_t)in_b, (int64_t)out_r);
	return 0;
}
