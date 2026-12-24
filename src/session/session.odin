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
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "../avr"
import "../blocks"
import "../facts"
import "../functions"
import "../loader"

// Decisions of the user that are no facts. They are not saved yet, see save.
Option :: enum u8 {
	No_Default_Entry, // do not assume an entry at 0 when the file gives none
	No_Guesses,       // do not guess entries from tail calls, see functions.Analysis.no_guesses
}

Options :: bit_set[Option; u8]

// The default of Session.growth_limit. A program that is analysed once never gets there.
GROWTH_LIMIT :: 4096

// What to open. Only a binary is needed, as a path or as bytes. The caller keeps all of it;
// the session has its own copies.
Open_Options :: struct {
	binary_path:      string,
	// The bytes of the binary; nil: read binary_path. Any slice counts as given, also an empty one
	// (an empty upload is not a valid binary, and must not make open read a file). With bytes,
	// binary_path is only a name, for error texts and for the default state path, and may be "".
	binary:           Maybe([]u8),
	// The file with the saved decisions, today a project file (facts/project.odin).
	// "": <binary_path>.holodec.json, or no state file if binary_path is "" too.
	state_path:       string,
	state_must_exist: bool, // otherwise a missing state file is the same as an empty one
	device:           string, // see avr.resolve_config; "": the core an ELF names, if any
	overrides:        avr.Overrides,
	options:          Options,
}

// An open binary with its facts and results. It is all there to be read between calls, with the
// procs of the packages below (functions.owners, facts.explain, blocks.instr, ...), but only the
// procs of this package may change it (growth_limit is the exception). Device, overrides and
// options are fixed until close. Never copy a Session: it holds pointers into itself.
//
// Pointers and slices into it, and ids from it, are valid until:
// - analysis, code: the next update;
// - fs: the next update or change of a fact. Facts are named by key and source here because a
//   Fact_Id lasts no longer either: update may move the decisions to a new store, where the same
//   id is another fact;
// - the rest: close.
//
// After a change and before the next update, analysis still has the results from before.
Session :: struct {
	bin:          loader.Binary,
	cfg:          avr.Config,      // fe points at cfg and at bin.memory, code points at fe
	fe:           blocks.Frontend,
	code:         blocks.Store,
	fs:           facts.Store,
	analysis:     functions.Analysis, // the results; empty before the first update
	names:        map[u64]string,  // symbol names in program memory, see loader.symbol_names

	binary_path:  string,          // as given, may be ""
	binary_data:  []u8,            // the binary, byte for byte
	state_path:   string,          // "" if there is no state file
	state_loaded: bool,            // open has read a state file
	state_facts:  int,             // how many user facts it had
	device:       string,          // these three as given to open, fixed until close
	overrides:    avr.Overrides,
	options:      Options,
	device_note:  string,          // a warning about the choice of the device, "" if none

	// When update starts a new fact store, see has_outgrown.
	growth_limit: int,             // GROWTH_LIMIT; may be changed at any time
	fresh_facts:  Maybe(int),      // facts after the first update of this store, nil before it

	allocator:    mem.Allocator,
}

// Reads the state file and the binary, and collects the facts in this order: the saved decisions,
// then the entries of the file and the device (add_seeds). So saved suppressions and disabled
// sources apply to the entries. Nothing is analysed yet, as the caller may want to change facts
// first: the results are empty until update.
//
// On an error the session is nil and all that is left to free is the error, with error_destroy.
// If several inputs are bad, the state file is reported first, then the binary, then the device.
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
	functions.analysis_destroy(&s.analysis)
	facts.store_destroy(&s.fs)
	blocks.store_destroy(&s.code)
	delete(s.names) // its strings belong to bin
	loader.binary_destroy(&s.bin)
	delete(s.binary_path)
	delete(s.binary_data)
	delete(s.state_path)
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
// nothing. .Not_Converged is a warning, the results are valid; after .Fact there are none. See
// functions.update. A program without any entry is no error: the results are then empty.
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
	err := functions.update(&s.analysis, &s.code, &s.fs)
	if s.fresh_facts == nil do s.fresh_facts = len(s.fs.facts)
	return err
}

// Writes the decisions to the state file, whatever it holds: the user facts, the suppressions and
// the disabled sources. The device, the overrides and the options are not saved yet. On an error
// an existing file is unchanged.
//
// It does not look at the results. A program that wants to refuse decisions that leave no entry
// checks that itself, after update.
save :: proc(s: ^Session) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if s.state_path == "" do return no_state_file_error()
	if err := facts.project_save(&s.fs, s.state_path, s.fe.arch); err.kind != .None {
		return state_error(s.state_path, err)
	}
	return {}
}

// --- private ----------------------------------------------------------------------------

// The context for the body of a public proc: what is kept goes to the session's allocator, and
// scratch to an arena the proc frees at its end. The packages below leave scratch in
// context.temp_allocator, which nobody may ever free in a program that runs for long.
@(private = "file")
enter :: proc(allocator: mem.Allocator, scratch: ^virtual.Arena) -> runtime.Context {
	c := context
	c.allocator = allocator
	c.temp_allocator = virtual.arena_allocator(scratch)
	return c
}

// Fills the zero session `s`. On an error `s` is left as far as it got, for close.
@(private = "file")
open_into :: proc(s: ^Session, o: Open_Options) -> Error {
	s.binary_path = strings.clone(o.binary_path)
	s.state_path = state_path_for(o)
	s.device = strings.clone(o.device)
	s.overrides = o.overrides
	s.options = o.options
	s.growth_limit = GROWTH_LIMIT
	facts.store_init(&s.fs)

	if err := load_state(s, o.state_must_exist); err.kind != .None do return err
	if err := get_binary(s, o.binary); err.kind != .None do return err

	name := s.binary_path != "" ? s.binary_path : "binary"
	load_err: loader.Load_Error
	s.bin, load_err = loader.load(s.binary_data, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	if load_err != nil do return load_error(name, load_err, &s.bin)
	s.names = loader.symbol_names(&s.bin, avr.PMEM)

	// Only an ELF says which core it was built for; a HEX file passes nil. (A plain u32
	// would convert silently to Maybe(u32), and a zero would warn on every HEX file.)
	elf_flags: Maybe(u32)
	if s.bin.format == .Elf do elf_flags = s.bin.elf.flags
	cfg, note, cfg_ok := avr.resolve_config(s.device, elf_flags, s.overrides)
	if !cfg_ok do return make_error(.Device, "%s", note)
	s.cfg = cfg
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
	functions.analysis_destroy(&s.analysis) // it has ids of facts in the old store
	facts.store_destroy(&s.fs)
	s.fs = fs // may be moved: nothing points into a store but its readers
	start_analysis(s)
	return .None
}

// The name of the state file, "" for none. The only place that knows the default.
@(private = "file")
state_path_for :: proc(o: Open_Options) -> string {
	if o.state_path != "" do return strings.clone(o.state_path)
	if o.binary_path != "" do return facts.project_path(o.binary_path)
	return ""
}

// Reads the decisions into the still empty fact store.
@(private = "file")
load_state :: proc(s: ^Session, must_exist: bool) -> Error {
	if s.state_path == "" do return must_exist ? no_state_file_error() : {}
	err := facts.project_load(&s.fs, s.state_path, avr.architecture())
	if err.kind == .Not_Found && !must_exist do return {}
	if err.kind != .None do return state_error(s.state_path, err)
	s.state_loaded = true
	s.state_facts = len(facts.user_facts(&s.fs, context.temp_allocator))
	return {}
}

// Puts the bytes of the binary into the session. The only place that knows where they can come
// from: the caller, then the file at the path.
@(private = "file")
get_binary :: proc(s: ^Session, given: Maybe([]u8)) -> Error {
	if data, ok := given.?; ok { // not data != nil: an empty slice can be nil
		s.binary_data = slice.clone(data)
		return {}
	}
	if s.binary_path == "" do return make_error(.No_Input, "no binary given")
	data, read_err := os.read_entire_file(s.binary_path, context.allocator)
	if read_err != nil {
		delete(data)
		err := make_error(.Binary_Unread, "cannot read %s: %v", s.binary_path, read_err)
		err.os_err = read_err
		return err
	}
	s.binary_data = data
	return {}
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
