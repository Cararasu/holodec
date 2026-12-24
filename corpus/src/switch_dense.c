/* A dense switch that avr-gcc compiles to a jump table: a table of code
 * addresses read by __tablejump2__ on devices with JMP/CALL, a table of rjmp
 * reached by ijmp on the attiny85 (from -O1). avr-gcc wants at least 17 cases
 * with JMP/CALL (8 without), and the cases compute different expressions so
 * the switch cannot become a table of constants. */
#include "corpus.h"

volatile uint8_t in_op = 3;
volatile int16_t in_a = 1000, in_b = 7;
volatile int16_t out_r;

TESTED int16_t dense(uint8_t op, int16_t a, int16_t b)
{
	uint16_t ua = (uint16_t)a, ub = (uint16_t)b;

	switch (op) {
	case 0: return (int16_t)(ua + ub);
	case 1: return (int16_t)(ua - ub);
	case 2: return a & b;
	case 3: return a | b;
	case 4: return a ^ b;
	case 5: return (int16_t)(ua << 1);
	case 6: return (int16_t)(ub >> 1);
	case 7: return (int16_t)(0u - ua);
	case 8: return ~b;
	case 9: return (int16_t)(ua * 3u);
	case 10: return a < b ? a : b;
	case 11: return a > b ? a : b;
	case 12: return (int16_t)(ua + 100u);
	case 13: return (int16_t)(ub - 100u);
	case 14: return a == b;
	case 15: return (int16_t)((ua << 8) | (ub >> 8));
	case 16: return (int16_t)(ua & 0x0FF0u);
	case 17: return (int16_t)(ub | 0x8001u);
	case 18: return b < 0 ? (int16_t)(0u - ub) : b;
	case 19: return (int16_t)(ua >> 4);
	default: return -1;
	}
}

int main(void)
{
	out_r = dense(in_op, in_a, in_b);
	return 0;
}
