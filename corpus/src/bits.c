/* Bit fields and single-bit tests and moves, which avr-gcc compiles to
 * sbrc/sbrs, bst/bld, andi/ori and swap. */
#include "corpus.h"

struct flags {
	uint8_t ready : 1;
	uint8_t mode : 3;
	uint8_t level : 4;
};

struct flags status;

volatile uint8_t in_a = 0x5A, in_b = 0x0F, in_c = 9;
volatile uint16_t in_w = 0x1234;
volatile uint16_t out_r;

TESTED uint8_t set_status(uint8_t ready, uint8_t mode, uint8_t level)
{
	status.ready = ready & 1;
	status.mode = mode & 7;
	status.level = level & 15;
	return (uint8_t)(status.ready + status.mode * 2 + status.level * 16);
}

TESTED uint8_t bump_mode(void)
{
	status.mode++;
	return status.mode;
}

TESTED uint8_t test_bit(uint8_t x)
{
	if (x & 0x10)
		return x | 1;
	return x & 0xFE;
}

TESTED uint8_t move_bit(uint8_t src, uint8_t dst)
{
	if (src & (1 << 3))
		dst |= 1 << 5;
	else
		dst &= (uint8_t)~(1 << 5);
	return dst;
}

TESTED uint8_t swap_nibbles(uint8_t x)
{
	return (uint8_t)(x << 4 | x >> 4);
}

TESTED uint16_t reverse16(uint16_t x)
{
	uint16_t r = 0;
	for (uint8_t i = 0; i < 16; i++) {
		r = (uint16_t)(r << 1 | (x & 1));
		x >>= 1;
	}
	return r;
}

int main(void)
{
	out_r = set_status(in_a, in_b, in_c);
	out_r = bump_mode();
	out_r = test_bit(in_a);
	out_r = move_bit(in_a, in_b);
	out_r = swap_nibbles(in_a);
	out_r = reverse16(in_w);
	return 0;
}
