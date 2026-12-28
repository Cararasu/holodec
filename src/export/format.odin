// Package export writes what a session has found as JSON, for other programs and for the website. The
// format is described in src/README.md, "JSON export". There is one writer: a part for one request is
// made by the same procs and has the same types as in the whole document.
//
//	data, err := export.to_json(s, {})                      // the whole document
//
//	part, found := export.function_part(s, 0x0610, {}, arena) // one function
//	Answer :: struct {                                      // a program can put its own fields beside it
//		holodec_export: int,
//		state:          int,
//		using _:        export.Function_Part,
//	}
//	err := export.write(&sb, Answer{export.VERSION, 3, part})
package export

import "../arch"
import "../blocks"
import "../facts"
import "../ir"
import "../loader"
import "../ssa"

// Goes up when a field changes its meaning or goes away, not for new fields or a new Warning_Kind.
VERSION :: 1

// The names of the fields are those in the JSON, and so are the names of the enum values: renaming one
// changes the format (export_enum_names and export_document in tests/export_test.odin notice it).
// Addresses and all other 64-bit numbers are strings, see address and number. A Maybe without
// "omitempty" is null if there is nothing to say.

Document :: struct {
	holodec_export:   int, // VERSION
	program:          Program,
	warnings:         []Warning,
	functions:        []Function,
	call_graph:       Call_Graph,
	listing:          Listing,
	instructions:     []Instruction,
	facts:            []Fact_Group,
	suppressed:       []Suppressed,
	disabled_sources: []Source,
	symbols:          []Symbol,
}

// In a struct with a field called facts, that name is not the package.
@(private)
Source :: facts.Source

// The parts. They do not say VERSION: that belongs first in whatever they are put into.

// What does not depend on the size of the code, and the functions without their blocks.
Program_Part :: struct {
	program:    Program,
	warnings:   []Warning,
	functions:  []Function,
	call_graph: Call_Graph,
	symbols:    []Symbol,
}

Function_Part :: struct {
	function:     Function,
	instructions: []Instruction, // of its own blocks
}

Listing_Part :: struct {
	listing:      Listing,
	instructions: []Instruction, // of these blocks
	next:         Maybe(string), // the start of the first block after these, null at the end
}

Facts_Part :: struct {
	facts:            []Fact_Group,
	suppressed:       []Suppressed,
	disabled_sources: []Source,
}

// Not in the document, which would be many times as large with it for all functions.
Ssa_Part :: struct {
	ssa: Ssa,
}

Program :: struct {
	binary:    Binary,
	device:    Device,
	options:   []string, // as in a project, see session.option_names
	memory:    []Memory, // what the file has loaded
	regions:   []Region, // what the device has at data addresses
	elf:       Maybe(Elf), // null for other files
	counts:    Counts,
	converged: bool, // false exactly if there is the warning Not_Converged
}

Binary :: struct {
	name:   string, // without a folder
	format: loader.Format,
	sha256: string,
}

Device :: struct {
	name:      string,
	core:      string,
	from:      Maybe(string), // see origin_names; null if nothing says which device it is
	overrides: []Override,
}

Override :: struct {
	flag: string, // of the command line
	from: string, // "given" or "project"
}

Memory :: struct {
	space:      string,
	start, end: string, // end exclusive, here and in all other ranges
	perms:      []loader.Perm,
}

Region :: struct {
	space:      string,
	start, end: string,
	kind:       arch.Region_Kind,
}

Elf :: struct {
	machine: int,
	flags:   string,
	skipped: []Elf_Skipped,
}

// See loader.Elf_Skipped.
Elf_Skipped :: struct {
	addr:     string, // as in the ELF, not in a memory space of ours
	size:     string,
	physical: bool,
}

Counts :: struct {
	functions:      int,
	guessed:        int,
	listing_blocks: int,
	instructions:   int, // those in the document, not all that were ever lifted
	recursive_sccs: int,
}

Warning_Kind :: enum u8 {
	Not_Converged,
	No_Entries,
	Shared_Jumps, // tables.Updater.too_much_shared
	Lift_Failed,
	Overlap,
	Skipped_Segment,
	Device,
	Project_Note,
}

Warning :: struct {
	kind: Warning_Kind,
	addr: Maybe(string), // the code address it is about
	text: string,
}

Function :: struct {
	entry:        string,
	name:         Maybe(string),
	reasons:      []Reason,
	guessed:      bool,
	ranges:       [][2]string,
	returns:      bool,
	no_return:    Maybe(No_Return),
	unknown_exit: bool,
	calls:        []Call,
	callers:      []Caller,
	scc:          int, // index in call_graph.sccs
	block_count:  int, // how many own blocks it has, also where `blocks` is left out
	// The function's own blocks, not those of the listing. Left out where nobody asked for them; a
	// function whose entry could not be lifted has an empty list.
	blocks:       Maybe([]Block) `json:"blocks,omitempty"`,
}

Reason_Kind :: enum u8 {
	Fact,           // the winning Function_Entry fact
	No_Return_Fact, // the user has a No_Return fact on it
	Call_Target,    // a reachable call
}

Reason :: struct {
	kind:   Reason_Kind,
	source: Maybe(facts.Source) `json:"source,omitempty"`, // this and note only of facts
	note:   Maybe(string)       `json:"note,omitempty"`,
}

// The winning No_Return fact. value == false: it says that the function returns.
No_Return :: struct {
	value:  bool,
	source: facts.Source,
	note:   string,
}

Call :: struct {
	site, target: string,
	tail:         bool,
}

Caller :: struct {
	site, function: string,
	tail:           bool,
}

// Callees first: an SCC comes after all others that it calls.
Call_Graph :: struct {
	sccs: []Scc,
}

Scc :: struct {
	functions: []string,
	recursive: bool,
}

Listing :: struct {
	blocks: []Block, // of the discovery
}

// A plain run of instructions, each one starting where the one before it ends.
Block :: struct {
	start, end:   string,
	instructions: int,
	edges:        []Edge,
	calls:        []string,
	is_return:    bool,
	indirect:     bool, // has a jump or call whose targets are not all known
	lift_failed:  bool, // runs into code that could not be lifted
	// Its last instruction jumps to this address, into straight code that ends with a computed jump. The
	// edges are where that one goes if control comes from here. Other blocks can go through the same
	// code to elsewhere, and for them it runs, but it is not part of a function because of that. Not
	// there for all other blocks.
	through:      Maybe(string)   `json:"through,omitempty"`,
	// Only in the listing: the functions it belongs to. None for code that is only reached by way of others with
	// `through`.
	functions:    Maybe([]string) `json:"functions,omitempty"`,
	// Only in the listing, and only there if it is true: it is in no function, as all who come here have
	// `through`. If it is `indirect`, each of them says where its jump goes.
	run_through:  Maybe(bool)     `json:"run_through,omitempty"`,
}

Edge :: struct {
	kind:                 blocks.Edge_Kind,
	target:               string,
	// The first in a function's own block, the second in the listing, see tail_call_names.
	tail_call:            Maybe(bool)   `json:"tail_call,omitempty"`,
	tail_call_in_listing: Maybe(string) `json:"tail_call_in_listing,omitempty"`,
}

Instruction :: struct {
	addr: string,
	size: int,
	text: string,
	ir:   Maybe([]string) `json:"ir,omitempty"`, // see Options.ir
}

// The fields of a key are named as in decisions.json (facts/project.odin), and left out if they do
// not apply. A register or space that the architecture does not have (session.set_fact accepts it) is
// named by its number, as in the text: "reg 200", "space 9".
Key :: struct {
	kind:     facts.Kind,
	subject:  string, // see subject_names
	addr:     string    `json:"addr,omitempty"`,
	reg:      string    `json:"reg,omitempty"`,
	space:    string    `json:"space,omitempty"`,
	loc_addr: string    `json:"loc_addr,omitempty"`,
	loc_size: Maybe(u8) `json:"loc_size,omitempty"`,
}

// All facts on one key.
Fact_Group :: struct {
	using _: Key,
	facts:   []Fact,
}

Fact :: struct {
	source: facts.Source,
	state:  string, // see state_names
	wins:   bool,
	note:   string,
	value:  Value,
	text:   string, // the value as a sentence
}

// Named as in decisions.json, and only what the kind of the fact has.
Value :: struct {
	entry:     Maybe(bool)     `json:"entry,omitempty"`,
	name:      string          `json:"name,omitempty"`,
	size:      string          `json:"size,omitempty"`,
	no_return: Maybe(bool)     `json:"no_return,omitempty"`,
	targets:   Maybe([]string) `json:"targets,omitempty"`,
	complete:  Maybe(bool)     `json:"complete,omitempty"`,
	value:     string          `json:"value,omitempty"`,
	delta:     string          `json:"delta,omitempty"`, // decimal; a string, as it can have 64 bits
}

Suppressed :: struct {
	using _: Key,
	source:  facts.Source,
}

Symbol :: struct {
	name:   string,
	space:  string,
	addr:   string,
	size:   string,
	kind:   loader.Symbol_Kind,
	global: bool,
}

// The SSA form of one function: the lines that -ssa prints for it, without its head line. The same function
// has other numbers and names in the complete text and after a change of the facts or of holodec: they are
// only good for this one answer. Nothing may rely on which values and lines there are, but that the first line of a
// block is its head ("b1:  0x0010  from b0") and the last one says where it goes.
Ssa :: struct {
	entry:  string,
	error:  Maybe(string), // why there is no SSA form, never a lack of memory; blocks and values are null exactly then
	blocks: Maybe([]Ssa_Block), // [0] is entered first
	values: Maybe([]Ssa_Value), // every one that a line names, in the order of the text
}

Ssa_Block :: struct {
	number:       int, // its index in `blocks`, "b1" in the text
	kind:         ssa.Block_Kind,
	addr:         string,
	// Numbers of blocks, one for each edge in the order of the text. So one can be there twice.
	predecessors: []int,
	successors:   []int,
	lines:        []Ssa_Line,
}

Ssa_Line :: struct {
	addr:   Maybe(string), // the instruction it comes from; null if there is none, see ssa.Text_Line
	value:  Maybe(int),    // the one it defines, an index in Ssa.values
	pieces: []Ssa_Piece,   // together they are the line
	// What the line does. The last line has the one that ends the block. null for the head and for the list of the
	// values at the entry. A value is computed by the operation of the line that defines it.
	op:     Maybe(Ssa_Op),
	// `addr` is in shared code, and here it runs for the jump at this address, see Block.through. The
	// same instruction can have lines for several such jumps. Not there for all other lines.
	site:   Maybe(string) `json:"site,omitempty"`,
}

// The operation of a line as data. Which fields there are depends on `kind`; one that is not there says nothing.
Ssa_Op :: struct {
	kind:      Ssa_Op_Kind,
	// Indices in Ssa.values, in the order of ssa.Value or ssa.Terminator: a phi has one for each of the
	// block's `predecessors`, a load (memory, address), a store (memory, address, value), an ordered write
	// (value, then every space), a call or exit only its target: the rest is `state`. null for one that
	// the short text leaves out.
	args:      []Maybe(int),
	// Call and exits: what the registers and spaces hold there. The short text leaves some out.
	state:     Maybe([]Ssa_State)  `json:"state,omitempty"`,
	// How many arguments are left out: each null in `args`, and what is not in `state`. Not there if it is none,
	// as always in the complete text.
	left_out:  Maybe(int)          `json:"left_out,omitempty"`,
	// Extract: it takes `bits` bits from bit `offset` on. An ordered write with these two writes only that part of
	// its first argument. Carry: the carry out of the low `bits` bits.
	offset:    Maybe(int)          `json:"offset,omitempty"`,
	bits:      Maybe(int)          `json:"bits,omitempty"`,
	reg:       string              `json:"reg,omitempty"`,   // Ordered_Write: what it writes; Result: what it is
	space:     string              `json:"space,omitempty"`, // Load, Store; Result: what it is
	intrinsic: string              `json:"intrinsic,omitempty"`,
	result_of: Maybe(Ssa_Position) `json:"result_of,omitempty"`, // Result: the line of the call, intrinsic or ordered write
	// Switch: the address for each of the block's `successors`. One more successor is for any other address.
	cases:     Maybe([]string)     `json:"cases,omitempty"`,
	through:   Maybe(string)       `json:"through,omitempty"`, // Switch, Unknown_Jump: as Block.through
}

// Never .Op and .Exit, but what they are, and None only for a block that ends in nothing known.
Ssa_Op_Kind :: union {
	ssa.Kind,            // Phi, Call, Intrinsic, Ordered_Write, Result
	ir.Op_Code,
	ssa.Terminator_Kind, // Goto, Branch (successors: if the argument is not 0, else), Switch, No_Return
	ssa.Exit_Kind,
}

// One of the two names, as in Ssa_Value.
Ssa_State :: struct {
	reg:   string `json:"reg,omitempty"`,
	space: string `json:"space,omitempty"`,
	value: int, // index in Ssa.values
}

// Plain text is only a string.
Ssa_Piece :: union {
	string,
	Ssa_Value_Piece,
	Ssa_Block_Piece,
}

Ssa_Value_Piece :: struct {
	text:  string, // the name of the value, but a code address has four digits at least
	value: int,    // index in Ssa.values
}

Ssa_Block_Piece :: struct {
	text:  string,
	block: int, // its number
}

Ssa_Value :: struct {
	name:         string, // "r24.2", "t1", "dmem.1", or "0x10" for a constant
	kind:         ssa.Kind,
	reg:          Maybe(string), // the register it was first written to
	space:        Maybe(string), // it is the contents of this whole space
	bits:         Maybe(int),    // null for the contents of a space
	// Those that it comes from, sorted, each once. A value at the entry has none of its own, a phi or a
	// constant neither: only those of values that it has replaced.
	instructions: []string,
	// How many pieces name it, without its definition. The short text can leave out other uses.
	uses:         int,
	// The line that defines it; for a value at the entry the one that lists them. null for a constant, and in
	// the short text for a value at the entry.
	defined:      Maybe(Ssa_Position),
}

Ssa_Position :: struct {
	block: int,
	line:  int, // index in the lines of the block
}
