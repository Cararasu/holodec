/* for, while and do-while loops, nested loops with break and continue, and an
 * early return out of a search loop. */
#include "corpus.h"

int16_t table[8] = { 5, -3, 12, 0, 7, -9, 12, 1 };

volatile uint16_t in_a = 10, in_b = 4;
volatile int16_t in_key = 7;
volatile uint16_t out_r;

TESTED uint16_t sum_to(uint16_t n)
{
	uint16_t s = 0;
	for (uint16_t i = n; i != 0; i--)
		s += i;
	return s;
}

TESTED uint8_t count_ones(uint16_t x)
{
	uint8_t c = 0;
	while (x) {
		c += x & 1;
		x >>= 1;
	}
	return c;
}

TESTED uint16_t collatz_steps(uint16_t x)
{
	uint16_t steps = 0;
	if (x == 0)
		return 0;
	do {
		if (x & 1)
			x = 3 * x + 1;
		else
			x >>= 1;
		steps++;
	} while (x != 1 && steps < 200);
	return steps;
}

TESTED uint16_t nested(uint8_t rows, uint8_t cols)
{
	uint16_t acc = 0;
	for (uint8_t r = 0; r < rows; r++) {
		if (r == 5)
			continue;
		for (uint8_t c = 0; c < cols; c++) {
			if (c > r)
				break;
			acc += (uint16_t)r * 3 + c;
		}
	}
	return acc;
}

TESTED int8_t find_index(int16_t key)
{
	for (int8_t i = 0; i < 8; i++)
		if (table[i] == key)
			return i;
	return -1;
}

int main(void)
{
	out_r = sum_to(in_a);
	out_r = count_ones(in_a);
	out_r = collatz_steps(in_a);
	out_r = nested(in_a, in_b);
	out_r = (uint16_t)find_index(in_key);
	return 0;
}
