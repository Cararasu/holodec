
#include <iostream>
#include <cstdint>
#include <vector>

/*
"[a-zA-Z]+" -> predefined operation
#t"[0-9]+" -> temporary
#a"[0-9]+" -> argument
$"[a-zA-Z]+" -> register/memspace
$"[a-zA-Z]+"(...) -> builtin

// interact with length of arguments
append(a1, a2) or a1:a2
size(a1)     -> number of bytes
bsize(a1)    -> number of bits

// comparison operations(default type is "u")
lt[t](a1, a2) or a1 <[t] a2
le[t](a1, a2) or a1 <=[t] a2
gt[t](a1, a2) or a1 >[t] a2
ge[t](a1, a2) or a1 >=[t] a2
eq(a1, a2) or a1 == a2
ne(a1, a2) or a1 <> a2
or(a1, a2) or a1 || a2
and(a1, a2) or a1 && a2

// bitwise operations
bor(a1, a2) or a1 | a2
band(a1, a2) or a1 & a2
bxor(a1, a2) or a1 ^ a2
bnot(a1)
shl(count, value)
shr(count, value)
rol(count, value)
ror(count, value)

// arithmetic operations
add[t](a1, a2) or a1 +[t] a2
sub[t](a1, a2) or a1 -[t] a2
mul[t](a1, a2) or a1 *[t] a2
div[t](a1, a2) or a1 /[t] a2
mod[t](a1, a2) or a1 %[t] a2
neg[t](a1)

// flag operations
overflow(a1) ->
carry(a1)    ->

// recursively call other instruction
rec["instr"](a1, a2, ...)

// conditional execution
a1 ? a2 = a3 + a4
skip() -> skip rest of instruction

// jump to a different location
jmp(addr) or $rip = addr

// memory operations
st(mem, addr, value) -> load from memory(memory space, address, value)
ld(mem, addr, len) -> load from memory(memory space, address, length)
*/

typedef uint32_t HId;

enum SSAExprType {
	eExprType_Invalid,
	
	eExprType_Label,
	eExprType_Undef,
	eExprType_Nop,
	eExprType_Value,
	
	eExprType_Op,
	eExprType_LoadAddr,
	eExprType_Flag,
	eExprType_Builtin,
	eExprType_Split,
	eExprType_Append,
	eExprType_Cast,

	eExprType_Input,
	eExprType_Output,

	eExprType_Call,
	eExprType_Return,
	eExprType_Syscall,
	eExprType_Trap,

	eExprType_Phi,
	eExprType_Assign,

	eExprType_Branch,

	eExprType_Store,
	eExprType_Load,

};
enum SSAOpType {
	eOpType_Invalid,
	eOpType_Add,
	eOpType_Sub,
	eOpType_Mul,
	eOpType_Div,
	eOpType_Mod,

	eOpType_And,
	eOpType_Or,
	eOpType_Not,

	eOpType_Eq,
	eOpType_Ne,
	eOpType_Lower,
	eOpType_Le,
	eOpType_Greater,
	eOpType_Ge,

	eOpType_BAnd,
	eOpType_BOr,
	eOpType_BXor,
	eOpType_BNot,

	eOpType_Shr,
	eOpType_Shl,
	eOpType_Ror,
	eOpType_Rol,
};
enum SSAType {
	eType_UInt,
	eType_Int,
	eType_Float,
	eType_Pc,
	eType_Memaccess,
};
enum SSAFlagType {
	eFlagType_Unknown,
	eFlagType_C,
	eFlagType_O,
	eFlagType_U,
};
enum SSALocation{
	eLocation_None,
	eLocation_Reg,
	eLocation_Mem,
};

enum SSAArgType{
	eArgType_Undef,
	eArgType_Block,
	eArgType_Id,
};

struct ArgStck {
	HId id;//id of the stack
	HId index;//index into the stack or 0 for whole stack
};
bool inline operator==(ArgStck& lhs, ArgStck& rhs){
	return lhs.id == rhs.id && lhs.index == rhs.index;
}
bool inline operator!=(ArgStck& lhs, ArgStck& rhs){
	return !(lhs == rhs);
}

struct ArgMem { //segment::[base + index*scale + disp]
	HId segment;
	HId base;
	HId index;
	int64_t scale;
	int64_t disp;
};
bool inline operator==(ArgMem& lhs, ArgMem& rhs){
	return lhs.segment == rhs.segment && lhs.base == rhs.base && lhs.index == rhs.index && lhs.scale == rhs.scale && lhs.disp == rhs.disp;
}
bool inline operator!=(ArgMem& lhs, ArgMem& rhs){
	return !(lhs == rhs);
}
enum IRArgTypes{
	IR_ARGTYPE_UNKNOWN = 0,
	IR_ARGTYPE_REG,
	IR_ARGTYPE_STACK,
	IR_ARGTYPE_MEM,
	IR_ARGTYPE_VALUE,

	IR_ARGTYPE_ID,
	IR_ARGTYPE_SSAID,
	IR_ARGTYPE_ARG,
	IR_ARGTYPE_TMP,
	IR_ARGTYPE_IP,
	IR_ARGTYPE_MEMOP,
};
struct IRReference{
	HId id;
	uint32_t index;
};

struct IRArgument {
	IRArgTypes type = IR_ARGTYPE_UNKNOWN;
	enum SSAType argtype = eType_UInt;
	union {
		int64_t sval;
		uint64_t uval;
		double fval;
		ArgMem mem;
		IRReference ref;
	};
	uint32_t offset = 0, size = 0;
};

enum IRExprType {
	IR_EXPR_INVALID = 0,
	IR_EXPR_UNDEF,
	IR_EXPR_NOP,

	IR_EXPR_ASSIGN,//attaches IR val to a reg/arg/tmp/stack

	IR_EXPR_IF,
	IR_EXPR_JMP,//jump depending on value
	IR_EXPR_OP,
	// Call - Return
	IR_EXPR_CALL,  // a call to a function
	IR_EXPR_RETURN,  // a return
	IR_EXPR_SYSCALL,  // a syscall
	IR_EXPR_TRAP,  // a trap

	IR_EXPR_BUILTIN,  // call a builtin(invalidates all previous variables and creates a new def)
	IR_EXPR_EXTEND,  // zero extend a value
	IR_EXPR_SPLIT,  // access to part of a variable
	IR_EXPR_APPEND,  // combine variables
	IR_EXPR_CAST,  // cast to other type

	IR_EXPR_MEM,  // addr = base, index, scale, disp, ?segment?
	// Memory
	IR_EXPR_STORE, //mem = mem, addr, value
	IR_EXPR_LOAD, //value = mem, addr

	//IR only
	IR_EXPR_PUSH,
	IR_EXPR_POP,
	
	IR_EXPR_VALUE,
	IR_EXPR_REC,
	IR_EXPR_REP,
	IR_EXPR_SIZE,
	IR_EXPR_BSIZE,
	IR_EXPR_SEQUENCE,//only for ir gets resolved in ir generation

	IR_EXPR_FLAG,
};

struct IRExpression {
	HId id;
	IRExprType type = IR_EXPR_INVALID;
	uint32_t size = 0;
	SSAType exprtype = eType_UInt;
	struct { //196 bit
		union { //64 bit
			SSAFlagType flagType;
			HId index;
			SSAOpType opType;
			HId builtinId;
			HId instrId;
		};
	} mod;
	//HLocalBackedList<SSAArgument, IR_LOCAL_USEID_MAX> subExpressions;
	std::vector<IRArgument> subExpressions;

	bool operator!() {
		return type == IR_EXPR_INVALID;
	}
	operator bool() {
		return type != IR_EXPR_INVALID;
	}
};

const char irstr[] = R"(
bsize(#a1) == bsize(#a2);
)";
const char examplestr[] = R"(
_condition: bsize(#a1) == bsize(#a2);
_ir:
    $zf = #a1 == #a2;
    #a1 = #a1 +[s] #a2;

    $vf = overflow(#a1);
    $cf = carry(#a1);
    $hf = carry(#a1[0,4]);
    $nf = #a1 <[s] 0;
    $sf = $nf <> $vf;
)";

const char examplestr2[] = R"(
_arguments: 3
_condition: 
    #t1 = bsize(#a1) == #bsize(#a2);
    #t2 = (bsize(#a1) + bsize(#a2)) == bsize(#a3);
    #t1 == #t2;
_ir:
    $zf = #a1:#a2 == #a3;
    #t1 = #a1:#a2 + #a3;

    $vf = overflow(#t1);
    $cf = carry(#t1);
    $hf = carry(#t1[,4]);
    $nf = #t1 <[s] 0;
    $sf = $nf <> $vf;

    #a1 = #t1[,bsize(#a1)];
    #a2 = #t1[bsize(#a1),];
)";

#include <cyaml/cyaml.h>
#include <string.h>

enum HDResult {
	eHDResult_Success = 0,
	eHDResult_Error = -1,
	eHDResult_Error_EOF = -2,
};

struct InstrIR {
	const char* ir_string;
	size_t ir_string_length;
};

struct InstrIRParser {
	struct InstrIR* ir;
	size_t cursor;
};

char
InstrIR_pop_char(struct InstrIRParser* parser) {
	return parser->ir->ir_string[parser->cursor++];
}

char
InstrIR_peek_char(struct InstrIRParser* parser) {
	return parser->ir->ir_string[parser->cursor];
}

void
InstrIR_push_back_char(struct InstrIRParser* parser) {
	parser->cursor--;
}

void
InstrIR_consume_whitespaces(struct InstrIRParser* parser) {
	while (parser->cursor < parser->ir->ir_string_length) {
		char c = InstrIR_pop_char(parser);
		fprintf(stderr, "%zu, %c\n", parser->cursor, c);
		if (c != ' ' && c != '\t')
		{
			InstrIR_push_back_char(parser);
			break;
		}
	}
}

#define PARSE_STR_FUNC(STR) \
if (strncasecmp(##STR, str, chars_left) == 0) {\
	return eHDResult_Success;\
}

#define PARSE_STR_FUNC_TYPED() 

#define PARSE_STR_OPERATOR()

enum InstrIROperator {
	eInstrIROperator_Invalid = 0,

	eInstrIROperator_Append,
	eInstrIROperator_Size,
	eInstrIROperator_BSize,

	eInstrIROperator_Lt,
	eInstrIROperator_Le,
	eInstrIROperator_Gt,
	eInstrIROperator_Ge,

	eInstrIROperator_Add,
	eInstrIROperator_Sub,
	eInstrIROperator_Mul,
	eInstrIROperator_Div,
	eInstrIROperator_Mod,
	eInstrIROperator_Neg,

	eInstrIROperator_Eq,
	eInstrIROperator_Ne,
	eInstrIROperator_Or,
	eInstrIROperator_And,
	
	eInstrIROperator_BOr,
	eInstrIROperator_BAnd,
	eInstrIROperator_BXor,
	eInstrIROperator_BNot,
	
	eInstrIROperator_Shl,
	eInstrIROperator_Shr,
	eInstrIROperator_Rol,
	eInstrIROperator_Ror,
	
	eInstrIROperator_Overflow,
	eInstrIROperator_Carry,
	
	eInstrIROperator_Condition = -1,
	eInstrIROperator_Assign = -2,
};

enum InstrIRExpressionType {

	eInstrIRExpressionType_Recursive, // needs str + args
	eInstrIRExpressionType_Builtin, // needs str + args
	eInstrIRExpressionType_Operator,
	eInstrIRExpressionType_Skip,
	eInstrIRExpressionType_Jmp,
	eInstrIRExpressionType_Load, // memory, address, value
	eInstrIRExpressionType_Store, // memory, address, length

// conditional execution
// a1 ? a2 = a3 + a4
// #skip -> skip rest of instruction

// jump to a different location
// jmp(addr) or $rip = addr

};

enum InstrIROperator
InstrIR_next_binary_operator(struct InstrIRParser* parser) {

	InstrIR_consume_whitespaces(parser);
	
	char c = InstrIR_pop_char(parser);
	if (c == '?') {
		return eInstrIROperator_Condition;
	}
	else if (c == ':') {
		return eInstrIROperator_Append;
	}
	else if (c == '<') {
		char c = InstrIR_pop_char(parser);
		if (c == '>')
			return eInstrIROperator_Ne;
		if (c == '=')
			return eInstrIROperator_Le;
		InstrIR_push_back_char(parser);
		return eInstrIROperator_Lt;
	}
	else if (c == '>') {
		char c = InstrIR_pop_char(parser);
		if (c == '=')
			return eInstrIROperator_Ge;
		InstrIR_push_back_char(parser);
		return eInstrIROperator_Gt;
	}
	else if (c == '|') {
		// | ||
	}
	else if (c == '&') {
		// & &&
	}
	else if (c == '^') {
		// ^
	}
	else if (c == '=') {
		// ==
	}
	else if (c == '+') {
		// +
	}
	else if (c == '-') {
		// -
	}
	else if (c == '*') {
		// *
	}
	else if (c == '/') {
		// /
	}
	else if (c == '%') {
		// %
	}

	
	return eHDResult_Success;
}

int
InstrIR_next_token(struct InstrIRParser* parser) {

	InstrIR_consume_whitespaces(parser);
	
	char c = InstrIR_pop_char(parser);

	return eHDResult_Success;
}

int
InstrIR_next_token(struct InstrIRParser* parser) {

	InstrIR_consume_whitespaces(parser);

	char c = InstrIR_pop_char(parser);
	fprintf(stderr, "%zu, %c\n", parser->cursor, c);
	if (c == ' ' || c == '\t')
		continue;
	c = tolower(c);
	if (c == '#')
	{
		c = InstrIR_pop_char(parser);
		c = tolower(c);
		if (c == 't') {
			// Temporary
		}
		else if (c == 'a') {
			// Argument
		}
		else {
			// error
		}
	}
	else if (c == '$') {
		// builtin/register/memspace
	}
	else if (c == '?') {
		// conditional
	}
	else if (c == ':') {
		// append
	}
	else if (c == '<') {
		// < <= <>
	}
	else if (c == '>') {
		// > >=
	}
	else if (c == '|') {
		// | ||
	}
	else if (c == '&') {
		// & &&
	}
	else if (c == '^') {
		// ^
	}
	else if (c == '=') {
		// ==
	}
	else if (c == '+') {
		// +
	}
	else if (c == '-') {
		// -
	}
	else if (c == '*') {
		// *
	}
	else if (c == '/') {
		// /
	}
	else if (c == '%') {
		// %
	}
	else if (c >= 'a' && c <= 'z') {
		// "[a-zA-Z]+" -> predefined operation
		InstrIR_push_back_char(parser);

		const char* str = &parser->ir->ir_string[parser->cursor];
		size_t chars_left = parser->ir->ir_string_length - parser->cursor;
		if (strncasecmp("append", str, chars_left) == 0) {
			
		} else if (strncasecmp("size", str, chars_left) == 0) {
			
		} else if (strncasecmp("bsize", str, chars_left) == 0) {
			
		} 
		// Typed
		else if (strncasecmp("lt", str, chars_left) == 0) {
			
		} else if (strncasecmp("le", str, chars_left) == 0) {
			
		} else if (strncasecmp("gt", str, chars_left) == 0) {
			
		} else if (strncasecmp("ge", str, chars_left) == 0) {
			
		} else if (strncasecmp("add", str, chars_left) == 0) {
			
		} else if (strncasecmp("sub", str, chars_left) == 0) {
			
		} else if (strncasecmp("mul", str, chars_left) == 0) {
			
		} else if (strncasecmp("div", str, chars_left) == 0) {
			
		} else if (strncasecmp("mod", str, chars_left) == 0) {
			
		} else if (strncasecmp("neg", str, chars_left) == 0) {
			
		}
		// Non typed
		else if (strncasecmp("eq", str, chars_left) == 0) {
			
		} else if (strncasecmp("ne", str, chars_left) == 0) {
			
		} else if (strncasecmp("or", str, chars_left) == 0) {
			
		} else if (strncasecmp("and", str, chars_left) == 0) {
			
		} else if (strncasecmp("bor", str, chars_left) == 0) {
			
		} else if (strncasecmp("band", str, chars_left) == 0) {
			
		} else if (strncasecmp("bxor", str, chars_left) == 0) {
			
		} else if (strncasecmp("bnot", str, chars_left) == 0) {
			
		} else if (strncasecmp("shl", str, chars_left) == 0) {
			
		} else if (strncasecmp("shr", str, chars_left) == 0) {
			
		} else if (strncasecmp("rol", str, chars_left) == 0) {
			
		} else if (strncasecmp("ror", str, chars_left) == 0) {
			
		} else if (strncasecmp("overflow", str, chars_left) == 0) {
			
		} else if (strncasecmp("carry", str, chars_left) == 0) {
			
		}
		else if (strncasecmp("skip", str, chars_left) == 0) {
			
		} else if (strncasecmp("jmp", str, chars_left) == 0) {
			
		} else if (strncasecmp("st", str, chars_left) == 0) {
			
		} else if (strncasecmp("ld", str, chars_left) == 0) {
			
		}
		// special recursive call
		else if (strncasecmp("rec", str, chars_left) == 0) {
			
		}
		return eHDResult_Error;
	}
	return eHDResult_Error;
	return eHDResult_Success;
}

int
InstrIR_parse_expr(struct InstrIRParser* parser) {

	if (parser->cursor >= parser->ir->ir_string_length)
		return eHDResult_Error_EOF;

	InstrIR_next_token(parser);
	if (InstrIR_next_contitional(parser) == eHDResult_Success) {
		InstrIR_next_token(parser);
	}
	InstrIR_next_equals(parser);

	InstrIR_next_token(parser);
	// Token [ ? Token ] = Expression

	return InstrIR_next_token(parser);

	return eHDResult_Success;
}

int
InstrIR_parse(struct InstrIR* ir) {
	struct InstrIRParser parser = (struct InstrIRParser) {
		.ir = ir,
		.cursor = 0,
	};

	while (InstrIR_parse_expr(&parser) == eHDResult_Success);
	return eHDResult_Success;
}


int
main() {
    std::cout << "Hello World!" << std::endl;
    std::cout << examplestr << std::endl;
    std::cout << examplestr2 << std::endl;

	struct InstrIR ir = (struct InstrIR) {
		.ir_string = irstr,
		.ir_string_length = strlen(irstr),
	};
	InstrIR_parse(&ir);


}

/*
DataSegment
	DataSource, offset
	Patches

MappedData -> DataSegment -> DataSource


Architecture identification: Type-String, base-bit-size
	endianess

	default compiler-profile


Function
	id
	name
	description

	signature -> some datatype

	referenced stacks -> some datatype

	conservative SSA-From
	aggressive SSA-From
	conservative AST
	aggressive AST



TODO change registers to register file implementation

registerfile
	...

	explicit-writes -> every write is displayed as a write of that register
	explicit-reads -> every read is displayed as a read of that register

	implicit-writes -> no write is displayed
	implicit-reads -> no read is displayed

	volatile -> reads or writes can not be optimized away

	general registers -> -

	debug registers -> explicit-writes, explicit-reads, volatile
	segment registers -> explicit-writes, implicit-reads, volatile
	flag registar -> implicit-writes, explicit-reads

	register
		...
memoryspace


layer 0:
	file parser

	File -> FileParser -> Binary
layer 1:
	linear sweep + recursive basic block disassembler
	and address queue
	Datastructure
		basic blocks
		types
		locations
	controlled by IR-translation but does not create IR

	Binary -> BasicBlockAnalyser -> BasicBlocks
layer 2:
	function compositor
layer 3:
	SSA-generation
layer 3.3:
	conservative optimization passes
layer 3.5:
	SSA-copy
layer 3.7:
	aggressive optimization passes
layer 4:
	AST-generation
layer 4.5:
	AST-optimization
layer 5:
	pseudo code

$rip = 0x111

#[a-zA-Z]* -> predefined operation
#[0-9]* -> temporary
$[a-zA-Z]* -> register or builtin
$[0-9]* -> argument

§[0-9]* -> label



		HIdList<Stack> stacks;
		HIdList<Memory> memories;
		//a list of all builtin functions that can not be represented with the ir
		HIdList<Builtin> builtins;
		HIdList<CallingConvention> callingconventions;


		//is filled at init
		HUniqueList<HId> instrIds;
		HIdMap<HId, InstrDefinition> instrdefs;
		//is filled at init with the instructions
		HSparseIdList<IRExpression> irExpressions;




$trap()

struct AsmBasicBlock {
	DynArray<Instruction> instructions;
	DynArray<ABBTarget> targets;
	bool unconditional_jump;
	u32 call_certainty;
	u32 return_certainty;
	u32 branch_certainty;
};
*/
