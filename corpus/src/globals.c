/* Initialised data (.data), zeroed data (.bss), and constants in flash
 * (PROGMEM) read with pgm_read_byte/pgm_read_word, so lpm runs. */
#include <avr/pgmspace.h>
#include "corpus.h"

uint16_t counter = 1234;
uint8_t history[16];
uint8_t head;

static const uint8_t squares[32] PROGMEM = {
	0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100, 121, 144, 169, 196, 225,
	0, 33, 68, 105, 144, 185, 228, 17, 64, 113, 164, 217, 16, 73, 132, 193,
};

static const uint16_t primes[8] PROGMEM = { 2, 3, 5, 7, 11, 13, 1021, 65521 };

static const char name[] PROGMEM = "holodec";

volatile uint8_t in_k = 5;
volatile uint16_t out_r;

TESTED uint8_t square_lookup(uint8_t i)
{
	return pgm_read_byte(&squares[i & 31]);
}

TESTED uint16_t prime_lookup(uint8_t i)
{
	return pgm_read_word(&primes[i & 7]);
}

TESTED uint8_t name_length(void)
{
	uint8_t n = 0;
	while (pgm_read_byte(&name[n]))
		n++;
	return n;
}

TESTED void record(uint8_t v)
{
	history[head & 15] = v;
	head++;
	counter += v;
}

TESTED uint16_t checksum(void)
{
	uint16_t s = counter;
	for (uint8_t i = 0; i < 16; i++)
		s = (uint16_t)((s << 1 | s >> 15) ^ history[i]);
	return s;
}

int main(void)
{
	out_r = square_lookup(in_k);
	out_r = prime_lookup(in_k);
	out_r = name_length();
	record(in_k);
	out_r = checksum();
	return 0;
}
