// Package session is for programs built on holodec: what the command line does with a binary,
// without printing or ending the process. Open a binary, state or change facts, bring the results
// up to date, read them, and save the decisions:
//
//	s, err := session.open({binary_path = "fw.hex"})
//	if err.kind != .None {
//		defer session.error_destroy(&err)
//		...                                  // show err.text
//		return
//	}
//	defer session.close(s)
//	session.set_fact(s, facts.make_key(.No_Return, facts.function(0x106)), facts.No_Return_Info{no_return = true})
//	session.update(s)
//	...                                      // s.analysis, s.code, s.fs
//	save_err := session.save(s)
//
// A session is for one thread at a time; the caller locks. Several sessions are independent.
//
// Memory: what a session keeps is allocated with the allocator given to open, which must live until
// close. Only the texts and lists inside facts are not: they are in an arena of the fact store
// (facts.Store.arena), which gets its pages from the system. close frees both. It does not matter
// what context.allocator is in later calls, and no proc here leaves anything in the caller's
// context.temp_allocator.
package session

import "base:runtime"
import "core:archive"
import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:time"
import "../avr"
import "../blocks"
import "../facts"
import "../functions"
import "../loader"
import "../project"
import "../ssa"
import "../tables"

// The default of Session.growth_limit. A program that is analysed once never gets there.
GROWTH_LIMIT :: 4096

// The project of fw.hex is fw.hex.holodec.
PROJECT_SUFFIX :: ".holodec"

// The old JSON file of a project P is P.json, if P ends in PROJECT_SUFFIX.
@(private)
OLD_SUFFIX :: ".json"

// The coarsest file times in use (FAT) are 2 s apart, see Unchanged_File.
@(private = "file")
FILE_TIME_STEP :: 3 * time.Second

// How long state_changed tries again on Windows if the file looks as if it is just being replaced.
@(private = "file")
DENIED_WAIT :: 30 * time.Millisecond

// What to open: a binary, a project file (which has the binary in it), or both. The caller keeps all
// of it; the session has its own copies.
Open_Options :: struct {
	// The binary, or a project file: what a file is, its first bytes say and not its name. "": the
	// binary is in the project at state_path.
	binary_path:      string,
	// The bytes of the binary; nil: read binary_path. Any slice counts as given, also an empty one
	// (an empty upload is not a valid binary, and must not make open read a file). Bytes are always a
	// binary, never a project. With bytes, binary_path is only a name, for error texts and for the
	// project, and may be "". No file is looked for by that name: an upload called fw.hex must not pick
	// up a fw.hex.holodec that lies in the current folder. So without state_path there is no state
	// file then. More than project.BINARY_MAX bytes are refused, here and in a file, as no project could
	// hold them.
	binary:           Maybe([]u8),
	// The file with the saved decisions: a project (package project), or an old JSON file
	// (facts/project.odin), which can only be read. Not allowed if binary_path is a project.
	// "": binary_path if that is a project, else <binary_path>.holodec. If there is no such file, but
	// an old one with .json behind the name, that one is read, and save makes the project. The same
	// goes for a name given here, but only if it ends in .holodec.
	state_path:       string,
	state_must_exist: bool, // otherwise a missing state file is the same as an empty one
	// Use the given binary although the project has another one, with all saved decisions. The next save
	// puts it into the project, and the old one is gone.
	replace_binary:   bool,
	// See avr.resolve_config. "": the device in the project, else the core an ELF names, if any. A device
	// given here replaces the saved one and also the saved overrides.
	device:           string,
	overrides:        avr.Overrides, // added to the saved ones, unless a device is given
	options:          Options,       // added to the saved ones
	// Saved decisions to leave out, before anything else is added or chosen: so a device given here is
	// not lost with a forgotten one. If one of them is not saved, or there is no state file, open fails.
	// The next save takes them out of the file. What is forgotten need not be valid: .Device also helps
	// if this version does not know the saved device or an override, .All also with unknown options and
	// invalid decisions.
	forget:           []Forget,
	// How long open and save wait for a program that uses the file; nil: project.WAIT_MAX.
	lock_wait:        Maybe(time.Duration),
}

// An open binary with its facts and results. It is all there to be read between calls, with the
// procs of the packages below (functions.owners, facts.explain, blocks.instr, ...), but only the
// procs of this package may change it (growth_limit is the exception). Device, overrides and
// options are fixed until close. Never copy a Session: it holds pointers into itself.
//
// Pointers and slices into it, and ids from it, are valid until:
// - analysis, code, ssa_forms: the next update or import. The next update keeps the forms of functions it
//   does not build again;
// - fs: the next update, import or change of a fact. Facts are named by key and source here because a
//   Fact_Id lasts no longer either: update may move the decisions to a new store, where the same
//   id is another fact;
// - the rest: close.
//
// After a change and before the next update, analysis still has the results from before; after an
// import it is empty.
Session :: struct {
	bin:          loader.Binary,
	cfg:          avr.Config,      // fe points at cfg and at bin.memory, code points at fe
	fe:           blocks.Frontend,
	code:         blocks.Store,
	fs:           facts.Store,
	analysis:     functions.Analysis, // the results; empty before the first update
	tables:       tables.Updater,     // finds the jump tables in update
	// By entry, the functions whose SSA form somebody has asked for, see function_ssa. All of them are
	// current for `analysis`.
	ssa_forms:    map[u64]^ssa.Function,
	names:        map[u64]string,  // symbol names in program memory, see loader.symbol_names

	binary_path:  string,          // as given; "" for bytes without a name, and if the project has the binary
	binary_name:  string,          // what the binary is called in a project, see project.safe_binary_name
	binary_data:  []u8,            // the binary, byte for byte
	state_path:   string,          // the file save writes, "" if there is none
	state_from:   string,          // the file open has read, "" if there was none
	state_facts:  int,             // how many user facts open has taken from it
	imported:     bool,            // an import has replaced them since
	state_note:   string,          // what the user should know about these files, "" if nothing; see save
	state_is_old: bool,            // state_path is an old JSON file, so save refuses
	revision:     i64,             // of the project as last read or saved, 0 before there is one
	seen:         project.Seen,    // the same: what a save compares the file with
	unchanged:    Unchanged_File,  // for state_changed
	// Positions of blocks that are in no project yet, as the text of a layout.json; nil if there are none.
	// See set_function_layout.
	layout:       []u8,
	layout_note:  string,          // why they could not be saved there when a save or hand_over_layouts tried; "" without any
	binary_sha256: Maybe([32]u8),  // of binary_data, once it was needed
	lock_wait:    time.Duration,   // may be changed at any time
	// In effect: what open was given together with what the project had. save writes these three.
	device:       string,          // the profile's own name; "" if neither names one, also if an ELF does
	overrides:    avr.Overrides,
	options:      Options,
	// The part of them that open has taken from the project; the same after a save.
	state_device:    bool,
	state_overrides: avr.Overrides, // {} if a device was given
	state_options:   Options,
	device_note:  string,          // a warning about the choice of the device, "" if none

	// When update starts a new fact store, see has_outgrown.
	growth_limit: int,             // GROWTH_LIMIT; may be changed at any time
	fresh_facts:  Maybe(int),      // facts after the first update of this store, nil before it

	allocator:    mem.Allocator,
}

// What state_changed says about the state file, compared with what this session has read or saved last.
State_Check :: enum u8 {
	Same,       // also if there is nothing to compare, see state_changed
	Changed,    // other decisions, device, options or binary, or a project where there was none
	Gone,       // there was a project, and now there is no file
	Busy,       // another program is using it: ask again later
	Unreadable, // it may not be read, is damaged or is no project; open gives the reason. Damage to the
	            // binary in it alone is not seen, that is .Same
}

// Size and time of a state file whose contents were compared and found to be the same, so that
// state_changed need not read it again. The zero value is "not known".
//
// Two saves shortly after each other can leave the same time, and the size may be the same as well. So
// the file is read until it was found to be the same at least FILE_TIME_STEP after this time was first
// seen: what is written after that gets another time. This does not compare the clock of the
// computer with file times, which a network drive takes from another one.
Unchanged_File :: struct {
	size:       i64,
	modified:   time.Time,
	first_seen: Maybe(time.Tick),
	settled:    bool,
}

// Reads the state file and the binary, which may both be in one project, and collects the facts in
// this order: the saved decisions, then the entries of the file and the device (add_seeds). So saved
// suppressions and disabled sources apply to the entries. Nothing is analysed yet, as the caller may
// want to change facts first: the results are empty until update.
//
// On an error the session is nil and all that is left to free is the error, with error_destroy.
// If several inputs are bad, the state file is reported first, then the binary, then the device. But a
// binary that another program is using comes before the state file, as it may be a project itself.
//
// If the project was made with another binary than the given one, the error is .Binary_Changed, unless
// replace_binary is set: saved facts are addresses, and in another build they can point at other code.
// An old JSON file does not know its binary, so it is not checked.
open :: proc(o: Open_Options, allocator := context.allocator) -> (^Session, Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(allocator, &scratch)

	s := new(Session)
	s.allocator = allocator
	if err := open_into(s, o); err.kind != .None {
		close(s)
		return nil, err
	}
	return s, {}
}

// Frees the session. Changes that were not saved are lost. nil is fine.
close :: proc(s: ^Session) {
	if s == nil do return
	// open calls this for a session it has only half built. All parts it has not come to are
	// zero, and destroying a zero value does nothing.
	context.allocator = s.allocator
	drop_ssa_forms(s)
	delete(s.ssa_forms)
	functions.analysis_destroy(&s.analysis)
	facts.store_destroy(&s.fs)
	blocks.store_destroy(&s.code)
	delete(s.names) // its strings belong to bin
	loader.binary_destroy(&s.bin)
	delete(s.binary_path)
	delete(s.binary_name)
	delete(s.binary_data)
	delete(s.state_path)
	delete(s.state_from)
	delete(s.state_note)
	project.seen_destroy(&s.seen)
	delete(s.layout)
	delete(s.layout_note)
	delete(s.device)
	delete(s.device_note)
	free(s)
}

// --- changing facts ---------------------------------------------------------------------
// They name a fact by key and source. On an error nothing has changed. The results follow with the
// next update, the state file with the next save.

// Makes `value` the user fact on `key`, in place of the one there may be. The strings and slices
// in it are copied. An empty note comes back from the state file as facts.PROJECT_NOTE.
//
// Two things are accepted here, but make save fail until the fact is removed: a name or note
// that is not valid UTF-8 (replacing the fact helps as well), and a key with a register or memory
// space that the architecture (s.fe.arch) does not have.
set_fact :: proc(s: ^Session, key: facts.Key, value: facts.Value, note := "") -> facts.Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	_, err := facts.set_user(&s.fs, key, value, note)
	return err
}

// Takes back the user fact on `key`, also a disabled one. .Unknown_Fact if there is none.
remove_fact :: proc(s: ^Session, key: facts.Key) -> facts.Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	id, found := user_fact(&s.fs, key)
	if !found do return .Unknown_Fact
	return facts.retract(&s.fs, id)
}

// Switches what `source` says about `key` off or on again. The user's own fact must exist
// (.Unknown_Fact). For every other source this is a decision about facts to come as well, so it
// also works if there is none now: open and update make such facts anew. As in set_fact, a key with
// an unknown register or memory space is accepted, and save fails while it is switched off.
set_fact_enabled :: proc(s: ^Session, key: facts.Key, source: facts.Source, on: bool) -> facts.Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if source != .User {
		return on ? facts.unsuppress(&s.fs, key, source) : facts.suppress(&s.fs, key, source)
	}
	id, found := user_fact(&s.fs, key)
	if !found do return .Unknown_Fact
	return on ? facts.enable(&s.fs, id) : facts.disable(&s.fs, id)
}

// Switches all facts of a source off or on again.
set_source_enabled :: proc(s: ^Session, source: facts.Source, on: bool) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	facts.set_source_enabled(&s.fs, source, on)
}

// Does what a command-line flag says, see facts.fact_from_flag. The note of a fact is then
// facts.CLI_NOTE.
apply_flag :: proc(s: ^Session, f: facts.Cli_Flag) -> facts.Error {
	switch f.kind {
	case .Fact:
		return set_fact(s, f.key, f.value, facts.CLI_NOTE)
	case .Disable_Source:
		set_source_enabled(s, f.source, false)
	}
	return .None
}

// --- results and state file -------------------------------------------------------------

// Brings the results up to date with the facts. Without a change since the last update it does
// nothing. .Not_Converged and .Tables_Not_Converged are warnings, the results are valid; after .Fact there
// are none. See functions.update, and tables.update for the targets of computed jumps. A program without
// any entry is no error: the results are then empty.
//
// Facts that were taken back or replaced stay in the store and make every update slower. So when
// many have piled up (see has_outgrown), and only if there is something to do, update first puts the
// decisions into a new store. The results and the error are the same as without that, and nothing
// is lifted again, but
// - if two functions guess the same entry, the reason in the listing can change: the fact that came
//   first names it (see functions.update), and now that is the one a reopen gives;
// - user facts that were taken back or replaced are gone from s.fs, as after saving and reopening;
// - the analysis is a new one: analysis.built has all functions, and its counters (passes,
//   discoveries, proposed, Function.builds) start from zero.
update :: proc(s: ^Session) -> functions.Update_Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	// If that fails, which would be a bug in holodec, the old store is still right, only slower.
	if has_outgrown(s) do _ = rebuild_facts(s, &s.fs)
	err := tables.update(&s.tables, &s.analysis, &s.code, &s.fs)
	drop_old_ssa_forms(s)
	if s.fresh_facts == nil do s.fresh_facts = len(s.fs.facts)
	return err
}

// Writes the project to state_path: the binary, the user facts, the suppressions, the disabled
// sources, and the device, the overrides and the options in effect. A core that only an ELF names is
// a result and is not saved. If the file has all that already, nothing is written. Whoever gets the
// file gets the binary as well.
//
// The file must still be the one that this session has read or saved last (.State_Changed), so nobody
// loses the changes of others. `overwrite` saves anyway, over any project that can be read; what others
// have put into it is lost then, also their device, overrides and options, except for files in it that
// are not holodec's. If the file is gone, `overwrite` makes it again.
//
// On an error the file is unchanged, or as somebody else has made it, and the session can go on: the
// next save compares again.
//
// An old JSON file is never written: it stays beside the project that the first save makes, which
// state_note then says, or if it was named by state_path the error is .State_Old, see import_file.
// Every other save clears state_note.
//
// Positions of blocks that this session keeps in memory (see set_function_layout) go into the project right
// after that. If only this fails, the save has still worked: layout_note says so, and they stay in memory.
//
// It does not look at the results. A program that wants to refuse decisions that leave no entry
// checks that itself, after update.
save :: proc(s: ^Session, overwrite := false) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if s.state_path == "" do return no_state_file_error()
	if s.state_is_old do return old_state_error(s)
	decisions, err := facts.project_to_json(&s.fs, s.fe.arch, context.temp_allocator)
	if err.kind != .None do return state_error(s.state_path, err)

	first := !s.seen.exists
	c := project.Contents{revision = s.revision, binary_name = s.binary_name, binary = s.binary_data, decisions = decisions}
	put_options(s, &c)
	if write_err := project.write(s.state_path, &c, &s.seen, s.allocator, overwrite, s.lock_wait); write_err.kind != .None {
		return container_error(s.state_path, write_err, saving = true)
	}
	s.revision = c.revision
	s.unchanged = {}
	delete(s.state_note)
	s.state_note = ""
	if first && s.state_from != "" { // only an old JSON file is read without being the one to save to
		s.state_note = fmt.aprintf("wrote %s, so %s is no longer used", s.state_path, s.state_from)
	}
	if layout_err := save_layouts(s); layout_err.kind != .None {
		defer error_destroy(&layout_err)
		set_layout_note(s, layout_err.text)
	}
	return {}
}

// Whether others have changed, made or removed the project at state_path since this session has read or
// saved it. If so, a save would be refused; nothing in the session changes. Meant to be called every
// few seconds: as long as size and time of the file stay the same it is not opened, except in the first
// seconds. Otherwise only the manifest and the decisions are read and compared, as save does it. A save
// of another program that comes in that moment tries again. This proc does not wait for a lock, whatever
// lock_wait says. Only on Windows, where a file that is just being replaced looks like one that cannot be
// read, does it look again for up to DENIED_WAIT before it says so.
//
// Not noticed: changes to other files in the project, the positions of blocks among them, to the file of
// the binary, and to an old JSON file. Nor another project of the same size with the same time, from a
// tool that keeps file times (cp -p, or a program that syncs folders), once the file is no longer read
// each time.
// Without a state_path, or if that is an old JSON file, the answer is always .Same.
state_changed :: proc(s: ^Session) -> State_Check {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if s.state_path == "" || s.state_is_old do return .Same
	start := time.tick_now()
	was_denied := false
	for {
		check, denied := compare_state_file(s)
		was_denied ||= denied
		// On Windows a file that is just being replaced looks like one that may not be read. If it is gone
		// after that, the new one may still be on its way.
		again := denied || was_denied && check == .Gone
		if ODIN_OS != .Windows || !again || time.tick_since(start) >= DENIED_WAIT do return check
		time.sleep(5 * time.Millisecond)
	}
}

// --- private ----------------------------------------------------------------------------

@(private)
set_layout_note :: proc(s: ^Session, text: string) {
	delete(s.layout_note)
	s.layout_note = text == "" ? "" : strings.clone(text)
}

// One try of state_changed. `denied`: .Unreadable, but for a reason that a file has on Windows while it is
// being deleted or replaced: there is no permission to open it, or it is neither a file nor a folder, as
// os.stat found it but could not ask for its type any more. A folder or a damaged file is not `denied`.
@(private = "file")
compare_state_file :: proc(s: ^Session) -> (check: State_Check, denied: bool) {
	no_permission: os.Error = .Permission_Denied
	// Before the contents: if the file is replaced in between, the time is too old, and it is read again.
	info, stat_err := os.stat(project.full_path(s.state_path), context.temp_allocator)
	now := time.tick_now()
	if stat_err != nil {
		s.unchanged = {}
		if stat_err != os.General_Error.Not_Exist do return .Unreadable, stat_err == no_permission
		return s.seen.exists ? .Gone : .Same, false
	}
	u := &s.unchanged
	first_seen, known := u.first_seen.?
	if !known || u.size != info.size || u.modified != info.modification_time {
		u^, first_seen = {}, now
	}
	if u.settled do return .Same, false

	seen, err := project.read_seen(s.state_path, context.temp_allocator)
	#partial switch err.kind {
	case .None:
	case .Locked:
		return .Busy, false
	case .Not_Found:
		u^ = {}
		return s.seen.exists ? .Gone : .Same, false
	case:
		no_type := archive.Error(archive.General_Error.Unsupported_Entry)
		return .Unreadable, err.kind == .Read_Failed && (err.cause == archive.Error(no_permission) || err.cause == no_type)
	}
	if !project.seen_equal(&seen, &s.seen) {
		u^ = {}
		return .Changed, false
	}
	u^ = {
		size       = info.size,
		modified   = info.modification_time,
		first_seen = first_seen,
		settled    = time.tick_diff(first_seen, now) >= FILE_TIME_STEP,
	}
	return .Same, false
}

// The context for the body of a public proc: what is kept goes to the session's allocator, and
// scratch to an arena the proc frees at its end. The packages below leave scratch in
// context.temp_allocator, which nobody may ever free in a program that runs for long.
@(private)
enter :: proc(allocator: mem.Allocator, scratch: ^virtual.Arena) -> runtime.Context {
	c := context
	c.allocator = allocator
	c.temp_allocator = virtual.arena_allocator(scratch)
	return c
}

// Fills the zero session `s`. On an error `s` is left as far as it got, for close.
@(private = "file")
open_into :: proc(s: ^Session, o: Open_Options) -> Error {
	s.device = strings.clone(o.device)
	s.overrides = o.overrides
	s.options = o.options
	s.growth_limit = GROWTH_LIMIT
	s.lock_wait = o.lock_wait.? or_else project.WAIT_MAX
	facts.store_init(&s.fs)

	if err := load_files(s, o); err.kind != .None do return err

	name := s.binary_path
	if name == "" {
		name = "binary"
		if o.binary == nil do name = fmt.tprintf("%s: %s%s", s.state_path, project.BINARY_DIR, s.binary_name)
	}
	load_err: loader.Load_Error
	s.bin, load_err = loader.load(s.binary_data, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	if load_err != nil do return load_error(name, load_err, &s.bin)
	s.names = loader.symbol_names(&s.bin, avr.PMEM)

	// Only an ELF says which core it was built for; a HEX file passes nil. (A plain u32
	// would convert silently to Maybe(u32), and a zero would warn on every HEX file.)
	elf_flags: Maybe(u32)
	if s.bin.format == .Elf do elf_flags = s.bin.elf.flags
	source := s.state_device ? "project file device" : "-device"
	cfg, note, cfg_ok := avr.resolve_config(s.device, elf_flags, s.overrides, source)
	if !cfg_ok do return make_error(.Device, "%s", note)
	s.cfg = cfg
	if s.device != "" { // it may be written in another case
		delete(s.device)
		s.device = strings.clone(cfg.profile.name)
	}
	s.device_note = strings.clone(note)

	s.fe = avr.make_frontend(&s.cfg, &s.bin.memory)
	blocks.store_init(&s.code, &s.fe)

	if fact_err := add_session_seeds(s, &s.fs); fact_err != .None {
		err := make_error(.Fact, "internal error: cannot add the entries of %s as facts: %v", name, fact_err)
		err.fact = fact_err
		return err
	}
	start_analysis(s)
	return {}
}

// Adds the entries of the file and the device to `fs`, as the options say.
@(private = "file")
add_session_seeds :: proc(s: ^Session, fs: ^facts.Store) -> facts.Error {
	seeds := ALL_SEEDS
	if .No_Default_Entry in s.options do seeds -= {.Default_Entry}
	return add_seeds(fs, &s.bin, &s.cfg, seeds)
}

// Gives s.fs, which has the decisions and the seeds, a new analysis without results. Options for
// the analysis are set here.
@(private = "file")
start_analysis :: proc(s: ^Session) {
	functions.analysis_init(&s.analysis, &s.fs)
	s.analysis.no_guesses = .No_Guesses in s.options
	tables.updater_init(&s.tables, &s.fs)
	s.fresh_facts = nil
}

// Whether update should start a new store: it has something to do, and the store has grown by more
// than growth_limit and to more than twice its fresh size.
//
// Why twice: a rebuild costs about as much as a first analysis, and that grows with the fresh store.
// An update adds at most about as many facts as a first analysis, and only while solving everything
// again, which costs about the same. So spread over the updates in between, a rebuild adds a
// constant factor at most, also where the fresh store alone is larger than the limit.
@(private = "file")
has_outgrown :: proc(s: ^Session) -> bool {
	fresh, counted := s.fresh_facts.?
	if !counted || functions.is_up_to_date(&s.analysis, &s.fs) do return false
	return len(s.fs.facts) - fresh > max(s.growth_limit, fresh)
}

// Replaces the fact store by a new one with the decisions in `from` and the seeds, as open would
// make it from a state file with these decisions. The results are empty until the next update;
// lifted instructions stay. `from` may be s.fs. Another store stays the caller's.
//
// On an error the session is as it was: the new store is complete before the old one goes.
@(private)
rebuild_facts :: proc(s: ^Session, from: ^facts.Store) -> facts.Error {
	fs: facts.Store
	facts.store_init(&fs)
	err := facts.copy_decisions(&fs, from)
	if err == .None do err = add_session_seeds(s, &fs)
	if err != .None {
		facts.store_destroy(&fs)
		return err
	}
	drop_ssa_forms(s) // of functions that go now
	functions.analysis_destroy(&s.analysis) // it has ids of facts in the old store
	facts.store_destroy(&s.fs)
	s.fs = fs // may be moved: nothing points into a store but its readers
	start_analysis(s)
	return .None
}

// The user fact on `key` that is not retracted; there is at most one.
@(private = "file")
user_fact :: proc(fs: ^facts.Store, key: facts.Key) -> (id: facts.Fact_Id, found: bool) {
	for candidate in facts.facts_of(fs, key) {
		f := facts.get(fs, candidate) or_continue
		if f.source == .User && f.state != .Retracted do return f.id, true
	}
	return 0, false
}
