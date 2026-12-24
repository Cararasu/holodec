/* Struct members at different offsets, arrays of structs, struct copies and
 * a struct passed and returned by value. */
#include "corpus.h"

struct point {
	int16_t x, y;
};

struct rec {
	uint8_t tag;
	struct point p;
	uint32_t weight;
};

struct rec recs[4] = {
	{ 1, { 3, -4 }, 100000 },
	{ 2, { -7, 8 }, 5 },
	{ 3, { 0, 1 }, 70000 },
	{ 4, { 120, -120 }, 1 },
};

volatile uint8_t in_i = 1, in_j = 2;
volatile int16_t in_dx = 5, in_dy = -6;
volatile int32_t out_r;

TESTED int32_t rec_score(uint8_t i)
{
	const struct rec *r = &recs[i & 3];
	return (int32_t)r->p.x * r->p.y + (int32_t)r->weight + r->tag;
}

TESTED void rec_swap(uint8_t i, uint8_t j)
{
	struct rec t = recs[i & 3];
	recs[i & 3] = recs[j & 3];
	recs[j & 3] = t;
}

TESTED struct point point_add(struct point a, struct point b)
{
	struct point r = { (int16_t)((uint16_t)a.x + (uint16_t)b.x), (int16_t)((uint16_t)a.y + (uint16_t)b.y) };
	return r;
}

TESTED void rec_move(uint8_t i, int16_t dx, int16_t dy)
{
	struct point d = { dx, dy };
	recs[i & 3].p = point_add(recs[i & 3].p, d);
}

int main(void)
{
	out_r = rec_score(in_i);
	rec_swap(in_i, in_j);
	rec_move(in_i, in_dx, in_dy);
	return 0;
}
