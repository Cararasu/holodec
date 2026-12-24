/* Division and remainder through libgcc (__udivmodqi4, __udivmodhi4,
 * __divmodhi4, __udivmodsi4, __divmodsi4; sdiv8 promotes to int, so it uses
 * __divmodhi4). Division by zero and INT_MIN / -1 are undefined in C, so they
 * are guarded. */
#include "corpus.h"

volatile uint32_t in_a = 1000000, in_b = 37;
volatile uint32_t out_r;

TESTED uint8_t udiv8(uint8_t a, uint8_t b)
{
	return b ? (uint8_t)(a / b + a % b) : 0xFF;
}

TESTED int8_t sdiv8(int8_t a, int8_t b)
{
	if (b == 0 || (a == INT8_MIN && b == -1))
		return 0;
	return (int8_t)(a / b - a % b);
}

TESTED uint16_t udiv16(uint16_t a, uint16_t b)
{
	return b ? (uint16_t)(a / b ^ a % b) : 0xFFFF;
}

TESTED int16_t sdiv16(int16_t a, int16_t b)
{
	if (b == 0 || (a == INT16_MIN && b == -1))
		return 0;
	return (int16_t)(a / b + a % b);
}

TESTED uint32_t udiv32(uint32_t a, uint32_t b)
{
	return b ? a / b + a % b : 0xFFFFFFFF;
}

TESTED int32_t smod32(int32_t a, int32_t b)
{
	if (b == 0 || (a == INT32_MIN && b == -1))
		return 0;
	return a % b;
}

/* Division by constants: gcc turns these into multiplications and shifts. */
TESTED uint16_t div_const(uint16_t a)
{
	return (uint16_t)(a / 10 + a % 7 + a / 3);
}

int main(void)
{
	out_r = udiv8((uint8_t)in_a, (uint8_t)in_b);
	out_r = (uint32_t)sdiv8((int8_t)in_a, (int8_t)in_b);
	out_r = udiv16((uint16_t)in_a, (uint16_t)in_b);
	out_r = (uint32_t)sdiv16((int16_t)in_a, (int16_t)in_b);
	out_r = udiv32(in_a, in_b);
	out_r = (uint32_t)smod32((int32_t)in_a, (int32_t)in_b);
	out_r = div_const((uint16_t)in_a);
	return 0;
}
