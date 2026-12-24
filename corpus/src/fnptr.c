/* Calls through function pointers: icall (eicall on the atmega2560) from
 * apply, whose result is used after the call, and a tail call by ijmp (eijmp)
 * from apply_unop at -O2 and above. One table lives in .data; the other
 * pointer is a volatile global, so gcc cannot resolve the call. */
#include "corpus.h"

typedef int16_t (*binop)(int16_t, int16_t);

static int16_t op_add(int16_t a, int16_t b) { return (int16_t)((uint16_t)a + (uint16_t)b); }
static int16_t op_sub(int16_t a, int16_t b) { return (int16_t)((uint16_t)a - (uint16_t)b); }
static int16_t op_and(int16_t a, int16_t b) { return a & b; }
static int16_t op_max(int16_t a, int16_t b) { return a > b ? a : b; }

binop ops[4] = { op_add, op_sub, op_and, op_max };

static int16_t twice(int16_t x) { return (int16_t)((uint16_t)x << 1); }
static int16_t negate(int16_t x) { return (int16_t)(0u - (uint16_t)x); }

int16_t (*volatile unop)(int16_t) = twice;

volatile uint8_t in_op = 1, in_sel = 0;
volatile int16_t in_a = 300, in_b = 45;
volatile int16_t out_r;

TESTED int16_t apply(uint8_t op, int16_t a, int16_t b)
{
	return (int16_t)((uint16_t)ops[op & 3](a, b) + 1u);
}

TESTED int16_t apply_unop(uint8_t sel, int16_t x)
{
	unop = (sel & 1) ? negate : twice;
	return unop(x);
}

int main(void)
{
	out_r = apply(in_op, in_a, in_b);
	out_r = apply_unop(in_sel, in_a);
	return 0;
}
