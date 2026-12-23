package tests

import "core:testing"
import "../src/arch"
import "../src/avr"

@(private = "file")
Probe :: struct {
	addr:     u64,
	found:    bool,
	kind:     arch.Region_Kind,
	volatile: bool,
}

@(private = "file")
check_probes :: proc(t: ^testing.T, p: ^avr.Profile, probes: []Probe, loc := #caller_location) {
	list := avr.memory_regions(p)
	regions := avr.region_slice(&list)
	for pr in probes {
		r, found := arch.region_at(regions, avr.DMEM, pr.addr)
		testing.expectf(t, found == pr.found, "%s 0x%X: region found %v, want %v", p.name, pr.addr, found, pr.found, loc = loc)
		if found && pr.found {
			testing.expectf(t, r.kind == pr.kind, "%s 0x%X: kind %v, want %v", p.name, pr.addr, r.kind, pr.kind, loc = loc)
		}
		v := arch.is_volatile(regions, avr.DMEM, pr.addr)
		testing.expectf(t, v == pr.volatile, "%s 0x%X: volatile %v, want %v", p.name, pr.addr, v, pr.volatile, loc = loc)
	}
}

@(test)
regions_atmega328p :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("atmega328p")
	if !testing.expect(t, ok, "profile atmega328p not found") do return
	check_probes(t, &p, {
		{0x00, true, .Register_Alias, false},
		{0x1F, true, .Register_Alias, false},
		{0x20, true, .Io, true},
		{0x5F, true, .Io, true},
		{0x60, true, .Ext_Io, true},
		{0xFF, true, .Ext_Io, true},
		{0x100, true, .Ram, false},
		{0x8FF, true, .Ram, false},
		{0x900, false, {}, true},
	})
}

@(test)
regions_atmega8_has_no_ext_io :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("atmega8")
	if !testing.expect(t, ok, "profile atmega8 not found") do return
	check_probes(t, &p, {
		{0x5F, true, .Io, true},
		{0x60, true, .Ram, false},
		{0x45F, true, .Ram, false},
		{0x460, false, {}, true},
	})
	list := avr.memory_regions(&p)
	for r in avr.region_slice(&list) do testing.expectf(t, r.kind != .Ext_Io, "atmega8 has an Ext_Io region %v", r)
}

@(test)
regions_unknown_device_is_conservative :: proc(t: ^testing.T) {
	p := avr.UNKNOWN_PROFILE
	check_probes(t, &p, {
		{0x1F, true, .Register_Alias, false},
		{0x5F, true, .Io, true},
		{0x60, true, .Ext_Io, true},
		{0x1FF, true, .Ext_Io, true},
		{0x200, true, .Ram, false},
		{0xFFFF, true, .Ram, false},
	})
}

@(test)
regions_xmega_start_at_zero :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("xmega2")
	if !testing.expect(t, ok, "profile xmega2 not found") do return
	check_probes(t, &p, {
		{0x0000, true, .Io, true},
		{0x0005, true, .Io, true},
		{0x003F, true, .Io, true},
		{0x0040, true, .Ext_Io, true},
		{0x0FFF, true, .Ext_Io, true},
		// Between I/O and internal SRAM (EEPROM mapping on some parts): unknown.
		{0x1000, false, {}, true},
		{0x2000, true, .Ram, false},
	})
	list := avr.memory_regions(&p)
	for r in avr.region_slice(&list) do testing.expectf(t, r.kind != .Register_Alias, "xmega2 has a Register_Alias region %v", r)
}

// avr1 parts have no SRAM: nothing above the I/O is RAM, so it stays volatile.
@(test)
regions_avr1_has_no_ram :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("avr1")
	if !testing.expect(t, ok, "profile avr1 not found") do return
	check_probes(t, &p, {
		{0x1F, true, .Register_Alias, false},
		{0x5F, true, .Io, true},
		{0x60, false, {}, true},
		{0xFFFF, false, {}, true},
	})
	list := avr.memory_regions(&p)
	for r in avr.region_slice(&list) do testing.expectf(t, r.kind != .Ram, "avr1 has a Ram region %v", r)
}

// AVRxt maps signatures, fuses and EEPROM (0x1400) between I/O and SRAM; the lowest SRAM
// start over the avr-libc 2.2.1 xmega3 devices is 0x2800 (atmega4809).
@(test)
regions_xmega3_eeprom_is_not_ram :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("xmega3")
	if !testing.expect(t, ok, "profile xmega3 not found") do return
	check_probes(t, &p, {
		{0x0000, true, .Io, true},
		{0x1000, true, .Ext_Io, true},
		{0x10FF, true, .Ext_Io, true},
		{0x1100, false, {}, true},
		{0x1400, false, {}, true},
		{0x27FF, false, {}, true},
		{0x2800, true, .Ram, false},
	})
}

// Generic cores have an io_end past ram_start (avr3: I/O up to 0xFF, RAM from 0x60). The
// overlap counts as I/O, so a pointer into it is never optimised as plain RAM.
@(test)
regions_generic_io_wins_over_ram :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("avr3")
	if !testing.expect(t, ok, "profile avr3 not found") do return
	testing.expect(t, p.ram_start <= p.io_end, "avr3 no longer overlaps; pick another profile")
	check_probes(t, &p, {
		{0x60, true, .Ext_Io, true},
		{0xFF, true, .Ext_Io, true},
		{0x100, true, .Ram, false},
	})
}

// The regions do not trust the profile's invariants: the 64 I/O addresses are always I/O,
// and RAM never starts inside them.
@(test)
regions_tolerate_inconsistent_profile :: proc(t: ^testing.T) {
	p := avr.UNKNOWN_PROFILE
	p.io_end = 0x30
	p.ram_start = 0x40
	check_probes(t, &p, {
		{0x20, true, .Io, true},
		{0x5F, true, .Io, true},
		{0x60, true, .Ram, false},
	})
	list := avr.memory_regions(&p)
	for r in avr.region_slice(&list) do testing.expectf(t, r.kind != .Ext_Io, "unexpected Ext_Io region %v", r)
}

// Every profile: regions lie in dmem, are ordered and disjoint, and pmem gets none.
@(test)
regions_are_dmem_only :: proc(t: ^testing.T) {
	profiles, err := avr.embedded_profiles()
	testing.expectf(t, err == "", "devices.json: %s", err)
	all := make([dynamic]avr.Profile, context.temp_allocator)
	append(&all, avr.UNKNOWN_PROFILE)
	append(&all, ..profiles)
	for &p in all {
		list := avr.memory_regions(&p)
		regions := avr.region_slice(&list)
		testing.expectf(t, len(regions) > 0, "%s has no regions", p.name)
		for r, i in regions {
			testing.expectf(t, r.space == avr.DMEM, "%s: region %v not in dmem", p.name, r)
			testing.expectf(t, r.start <= r.end, "%s: empty region %v", p.name, r)
			if i > 0 do testing.expectf(t, regions[i - 1].end < r.start, "%s: regions %v and %v overlap or are out of order", p.name, regions[i - 1], r)
		}
		for addr in ([?]u64{0x0000, 0x001F, 0x0020, 0x0100, 0x2000, 0xFFFF}) {
			_, found := arch.region_at(regions, avr.PMEM, addr)
			testing.expectf(t, !found, "%s: pmem 0x%X has a region", p.name, addr)
		}
	}
}
