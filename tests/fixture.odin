// Tests for the layer-0/1 pipeline. Run with: odin test tests
package tests

import "core:fmt"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/ir"
import "../src/loader"

// A tiny program image plus everything needed to lift and execute it.
Fixture :: struct {
	bin:   loader.Binary,
	cfg:   avr.Config,
	fe:    blocks.Frontend,
	store: blocks.Store,
	m:     ir.Machine,
}

BASE :: u64(0x100)

fixture_init :: proc(f: ^Fixture, words: []u16, cfg := avr.DEFAULT_CONFIG, base := BASE) {
	data := make([]u8, len(words) * 2)
	for w, i in words {
		data[2 * i] = u8(w)
		data[2 * i + 1] = u8(w >> 8)
	}
	fixture_init_bytes(f, data, base, cfg)
}

// Takes ownership of `data` (allocated with context.allocator) as program memory at `base`.
fixture_init_bytes :: proc(f: ^Fixture, data: []u8, base: u64, cfg := avr.DEFAULT_CONFIG) {
	loader.add_segment(&f.bin.memory, loader.Segment{space = avr.PMEM, base = base, data = data, perms = {.Read, .Exec}})
	fixture_attach(f, cfg)
}

fixture_init_hex :: proc(f: ^Fixture, hex: string, cfg := avr.DEFAULT_CONFIG) -> bool {
	err: loader.Ihex_Error
	f.bin, err = loader.load_ihex(hex, avr.PMEM, {.Read, .Exec})
	fixture_attach(f, cfg)
	return err.kind == .None
}

fixture_init_elf :: proc(f: ^Fixture, data: []u8, cfg := avr.DEFAULT_CONFIG) -> bool {
	err: loader.Elf_Error
	f.bin, err = loader.load_elf(data, avr.elf_config())
	fixture_attach(f, cfg)
	return err.kind == .None
}

@(private = "file")
fixture_attach :: proc(f: ^Fixture, cfg: avr.Config) {
	f.cfg = cfg
	f.fe = avr.make_frontend(&f.cfg, &f.bin.memory)
	blocks.store_init(&f.store, &f.fe)
	ir.machine_init(&f.m, avr.architecture())
	f.m.backing = loader.memory_reader
	f.m.backing_user = &f.bin.memory
}

fixture_destroy :: proc(f: ^Fixture) {
	ir.machine_destroy(&f.m)
	blocks.store_destroy(&f.store)
	loader.binary_destroy(&f.bin)
}

// Adds a User Function_Entry fact for each address to the caller's store and discovers from
// all entry facts in it.
discover_from :: proc(t: ^testing.T, f: ^Fixture, fs: ^facts.Store, addrs: []u64, loc := #caller_location) -> blocks.Discovery {
	for addr in addrs {
		_, err := facts.set_user(fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true})
		testing.expectf(t, err == .None, "cannot add entry 0x%x: %v", addr, err, loc = loc)
	}
	return blocks.discover_facts(&f.store, fs)
}

// Lifts and executes the instruction at `addr`; returns where execution continues.
step :: proc(t: ^testing.T, f: ^Fixture, addr := BASE, loc := #caller_location) -> u64 {
	idx, ok := blocks.get(&f.store, addr)
	if !testing.expectf(t, ok, "could not lift 0x%x: %s", addr, blocks.instr(&f.store, idx).text, loc = loc) do return 0
	i := blocks.instr(&f.store, idx)
	next, err := ir.execute(&f.m, blocks.instr_ops(&f.store, idx), i.addr + u64(i.size))
	testing.expectf(t, err == .None, "execution error %v at 0x%x", err, addr, loc = loc)
	return next
}

set_r :: proc(f: ^Fixture, n: u8, v: u64) { ir.write_reg(&f.m, arch.Reg_Id(n), v) }
get_r :: proc(f: ^Fixture, n: u8) -> u64 { return ir.read_reg(&f.m, arch.Reg_Id(n)) }
set_sp :: proc(f: ^Fixture, v: u64) { ir.write_reg(&f.m, avr.SP, v) }
get_sp :: proc(f: ^Fixture) -> u64 { return ir.read_reg(&f.m, avr.SP) }
set_flag :: proc(f: ^Fixture, fl: avr.Flag, v: bool) { ir.write_reg(&f.m, avr.flag_reg(fl), v ? 1 : 0) }
get_flag :: proc(f: ^Fixture, fl: avr.Flag) -> bool { return ir.read_reg(&f.m, avr.flag_reg(fl)) != 0 }
poke :: proc(f: ^Fixture, addr: u64, v: u8) { ir.write_byte(&f.m, avr.DMEM, addr, v) }
peek :: proc(f: ^Fixture, addr: u64) -> u8 {
	v, _ := ir.read_byte(&f.m, avr.DMEM, addr)
	return v
}

// `want` lists flags as letters: upper case = set, lower case = clear, e.g. "CzNvsH".
// Flags not mentioned are not checked.
expect_flags :: proc(t: ^testing.T, f: ^Fixture, want: string, loc := #caller_location) {
	letters := "CZNVSHTI"
	got := strings.builder_make(context.temp_allocator)
	for c in want {
		lower := strings.to_lower(fmt.tprint(c), context.temp_allocator)
		pos := strings.index(strings.to_lower(letters, context.temp_allocator), lower)
		if pos < 0 do continue
		v := get_flag(f, avr.Flag(pos))
		strings.write_byte(&got, v ? letters[pos] : lower[0])
	}
	testing.expectf(t, strings.to_string(got) == want, "flags: got %s, want %s", strings.to_string(got), want, loc = loc)
}

// --- encoders, written from the AVR instruction set manual's opcode tables ---------------

enc_rr :: proc(base: u16, d, r: u16) -> u16 {
	return base | (r & 0x10) << 5 | (d & 0x1F) << 4 | (r & 0xF)
}
enc_ri :: proc(base: u16, d: u16, k: u16) -> u16 {
	return base | (k & 0xF0) << 4 | (d - 16) << 4 | (k & 0xF)
}
enc_one :: proc(low: u16, d: u16) -> u16 {
	return 0x9400 | d << 4 | low
}

ADD :: 0x0C00
ADC :: 0x1C00
SUB :: 0x1800
SBC :: 0x0800
CP  :: 0x1400
CPC :: 0x0400
EOR :: 0x2400
MUL :: 0x9C00
CPSE :: 0x1000

LDI  :: 0xE000
SUBI :: 0x5000
CPI  :: 0x3000

COM :: 0x0
NEG :: 0x1
INC :: 0x3
ASR :: 0x5
LSR :: 0x6
ROR :: 0x7
DEC :: 0xA
