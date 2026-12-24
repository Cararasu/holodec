/* Sparse switches: avr-gcc compiles them to trees of compares. */
#include "corpus.h"

volatile uint16_t in_k = 100;
volatile uint8_t out_r;

TESTED uint8_t sparse(uint16_t k)
{
	switch (k) {
	case 3: return 10;
	case 17: return 20;
	case 100: return 30;
	case 1000: return 40;
	case 4096: return 50;
	case 30000: return 60;
	case 65535: return 70;
	default: return (uint8_t)(k & 7);
	}
}

/* Shared case labels and a fall-through. */
TESTED uint8_t classify(uint8_t c)
{
	uint8_t r = 0;

	switch (c) {
	case 0:
	case 1:
		r = 1;
		break;
	case 2:
		r = 2;
		/* fall through */
	case 3:
		r += 4;
		break;
	case 10:
	case 20:
		r = 8;
		break;
	case 200:
		r = 9;
		break;
	default:
		r = 16;
	}
	return r;
}

int main(void)
{
	out_r = sparse(in_k);
	out_r = classify((uint8_t)in_k);
	return 0;
}
