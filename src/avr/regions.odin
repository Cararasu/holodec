package avr

import "../arch"

// I/O numbers 0..63 reach data io_base..io_base+0x3F; the rest up to io_end is extended I/O,
// reachable only with lds/sts.
@(private = "file")
IO_COUNT :: 0x40

// At most register alias, I/O, extended I/O and RAM. A fixed array, so nothing needs freeing.
Region_List :: struct {
	items: [4]arch.Memory_Region,
	count: int,
}

region_slice :: proc(l: ^Region_List) -> []arch.Memory_Region {
	return l.items[:l.count]
}

// The data-space regions of a profile, disjoint and in address order. The 64 I/O addresses
// are always emitted whole, even if io_end says less, and RAM never starts inside I/O:
// generic profiles have a generous io_end that may reach past their ram_start, and treating
// RAM as volatile only costs optimisation. Addresses between the regions and above ram_end
// get no region, so arch.is_volatile treats them as volatile.
memory_regions :: proc(p: ^Profile) -> (l: Region_List) {
	add :: proc(l: ^Region_List, start, end: u64, kind: arch.Region_Kind) {
		if start > end do return
		l.items[l.count] = {space = DMEM, start = start, end = end, kind = kind}
		l.count += 1
	}
	io_base, io_end := u64(p.io_base), u64(p.io_end)
	if p.regs_mapped do add(&l, 0x00, 0x1F, .Register_Alias)
	add(&l, io_base, io_base + IO_COUNT - 1, .Io)
	add(&l, io_base + IO_COUNT, io_end, .Ext_Io)
	// avr1 parts have no SRAM, so nothing above the I/O is RAM. Becomes the Sram core
	// feature once core_features exists (step 5).
	if p.core != .Avr1 {
		add(&l, max(u64(p.ram_start), io_base + IO_COUNT, io_end + 1), u64(p.ram_end), .Ram)
	}
	return
}
