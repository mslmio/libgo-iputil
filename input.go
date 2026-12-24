package iputil

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"unicode"
)

// Kind says what one token of input turned out to be.
type Kind int

const (
	// KindUnknown is a token that parsed as nothing this package recognizes.
	KindUnknown Kind = iota
	KindAddr
	KindPrefix
	KindRange
	KindASN
)

// Input is one classified token, with whichever typed field its Kind names
// already parsed. Text is the token as written, less any quotation marks
// Opts.LooseLists takes off it.
type Input struct {
	Text   string
	Kind   Kind
	Addr   netip.Addr
	Prefix netip.Prefix
	Range  Range
	ASN    uint32
}

// Opts controls where Scan looks for input.
//
// The zero value reads arguments only, which is the safe default: a command
// that did not ask for stdin should never block on a terminal.
type Opts struct {
	// Stdin reads standard input before the arguments, when it is a pipe or a
	// redirected file. A terminal is only read if Interactive is also set.
	Stdin bool
	// Files treats an argument naming a readable file as a list of tokens.
	Files bool
	// Interactive allows reading from a terminal, ending at the first blank
	// line, and prints a prompt saying so. Only for a command whose whole
	// purpose is to consume a list.
	Interactive bool
	// DashStdin makes Stdin wait to be asked once there are arguments: standard
	// input is then read where one of them is "-", as cat and grep do, a
	// terminal included, and not at all where none is. Without it `tool 1.1.1.1` waits for a pipe left open
	// to end, and in a shell loop takes the rest of the loop's own input.
	// With no arguments it changes nothing.
	DashStdin bool
	// LooseLists reads list files and standard input as people and spreadsheets
	// write them: a comma or a semicolon separates two tokens as a space does,
	// and quotation marks around a token are dropped. A "<start>,<end>" row is
	// then two addresses rather than the range between them, which only the
	// hyphen still writes. Arguments are read as ever.
	LooseLists bool
	// Skipped, where set, is told of what WalkAddrs and CollectAddrs pass over
	// in list files and standard input. An argument passed over is not counted:
	// the caller holds those, and can Classify them before it starts.
	Skipped *Skipped
}

// Skipped counts the tokens of a list that are no address, range or CIDR: a
// header, a comment, another column, a mistyped address.
type Skipped struct {
	Count int
	// First is the first of them, for a message that says what they look like.
	First string
}

// ListOpts is the usual setting for a command that takes addresses: arguments,
// piped stdin and files, but no prompting.
var ListOpts = Opts{Stdin: true, Files: true}

// Classify parses one token without consulting the filesystem.
func Classify(s string) Input {
	in := Input{Text: s, Kind: KindUnknown}
	if addr, err := ParseAddr(s); err == nil {
		in.Kind, in.Addr = KindAddr, addr
		return in
	}
	if r, err := ParseRange(s); err == nil {
		in.Kind, in.Range = KindRange, r
		return in
	}
	if p, err := Masked(s); err == nil {
		in.Kind, in.Prefix = KindPrefix, p
		return in
	}
	if n, err := ASN(s); err == nil {
		in.Kind, in.ASN = KindASN, n
		return in
	}
	return in
}

// Scan reads every token from stdin and the argument list, in that order, and
// hands each to fn already classified.
//
// Ordering is deliberate and matches what a pipeline expects: piped input is
// the bulk of the work and arguments are the additions to it. With
// Opts.DashStdin the "-" says where in the arguments stdin goes instead.
//
// An argument that parses as an address, range or CIDR is that, and only an
// argument that parses as none of them is considered a filename - so a file
// named "8.8.8.8" in the working directory cannot shadow the address.
func Scan(args []string, opts Opts, fn func(Input) error) error {
	return scan(args, opts, fn, fn)
}

// scan is Scan with the tokens of a list, a file's or stdin's, handed to a
// function of their own.
func scan(args []string, opts Opts, onArg, onListed func(Input) error) error {
	dash := opts.Stdin && opts.DashStdin
	if opts.Stdin && (!dash || len(args) == 0) {
		// A terminal with arguments already given is someone running a normal
		// command, not someone about to type a list.
		if err := scanStdin(opts, opts.Interactive && len(args) == 0, onListed); err != nil {
			return err
		}
	}
	for _, arg := range args {
		if dash && arg == "-" {
			if err := scanStdin(opts, true, onListed); err != nil {
				return err
			}
			continue
		}
		in := Classify(arg)
		if in.Kind == KindUnknown && opts.Files && FileExists(arg) {
			if err := scanFile(arg, opts, onListed); err != nil {
				return err
			}
			continue
		}
		if err := onArg(in); err != nil {
			return err
		}
	}
	return nil
}

// WalkAddrs expands everything Scan finds into individual addresses, in order.
//
// Nothing is materialized: a /8 argument calls fn 16.7 million times and
// allocates nothing, so the caller sets the memory bound by deciding what to do
// with each address. Tokens that parse as nothing are skipped, because a list
// file with a header line is a normal thing to be handed. Opts.Skipped says how
// many were.
func WalkAddrs(args []string, opts Opts, fn func(netip.Addr) error) error {
	walk := func(in Input) error {
		switch in.Kind {
		case KindAddr:
			return fn(in.Addr)
		case KindRange:
			return in.Range.All(fn)
		case KindPrefix:
			return RangeOf(in.Prefix).All(fn)
		default:
			return nil
		}
	}
	return scan(args, opts, walk, func(in Input) error {
		if opts.Skipped != nil && (in.Kind == KindUnknown || in.Kind == KindASN) {
			if opts.Skipped.Count == 0 {
				opts.Skipped.First = in.Text
			}
			opts.Skipped.Count++
		}
		return walk(in)
	})
}

// CollectAddrs is WalkAddrs into a slice, refusing to grow past limit.
//
// Pass a limit. The whole point of the streaming form above is that the inputs
// people type routinely exceed memory, and an unbounded collector next to it is
// the one that will be reached for by accident.
func CollectAddrs(args []string, opts Opts, limit int) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, 64)
	err := WalkAddrs(args, opts, func(addr netip.Addr) error {
		if len(out) >= limit {
			return fmt.Errorf("iputil: more than %d addresses in input", limit)
		}
		out = append(out, addr)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// scanStdin reads standard input when there is something there to read, and a
// terminal only where the caller says so.
func scanStdin(opts Opts, readTerminal bool, fn func(Input) error) error {
	// A service or a container run without stdin gets /dev/null, a character
	// device as a terminal is: there is nothing to read, and nobody to prompt.
	st, err := os.Stdin.Stat()
	if err != nil || isDevNull(st) {
		return nil
	}
	terminal := st.Mode()&os.ModeCharDevice != 0
	if terminal {
		if !readTerminal {
			return nil
		}
		fmt.Fprintln(os.Stderr, "reading input, one per line; end with a blank line")
		return scanLines(os.Stdin, true, opts.LooseLists, fn)
	}
	return scanLines(os.Stdin, false, opts.LooseLists, fn)
}

// scanFile reads a list file.
func scanFile(path string, opts Opts, fn func(Input) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return scanLines(f, false, opts.LooseLists, fn)
}

// scanLines splits a reader into whitespace-separated tokens, or as
// Opts.LooseLists says when loose is set.
//
// Line-oriented rather than word-oriented so a blank line stays visible, which
// is the only way an interactive session can say it is finished.
func scanLines(r io.Reader, stopOnBlank, loose bool, fn func(Input) error) error {
	sc := bufio.NewScanner(r)
	// A list line is short, but a file with no newline at all would otherwise
	// fail on the 64 KB default with "token too long", which reads like
	// corruption rather than formatting.
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		// TrimSpace keeps a byte order mark, which Excel and Windows PowerShell
		// write first in a UTF-8 file, so it would hide the first address.
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" {
			if stopOnBlank {
				return nil
			}
			continue
		}
		toks := strings.Fields(line)
		if loose {
			toks = looseFields(line)
		}
		for _, tok := range toks {
			if err := fn(Classify(tok)); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// looseFields splits a line as Opts.LooseLists says.
//
// The marks come off after the split, so a quoted cell holding two addresses,
// as a spreadsheet writes one with a comma in it, gives both.
func looseFields(line string) []string {
	toks := strings.FieldsFunc(line, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	kept := toks[:0]
	for _, tok := range toks {
		if tok = strings.Trim(tok, "\"'\u201c\u201d\u2018\u2019"); tok != "" {
			kept = append(kept, tok)
		}
	}
	return kept
}
