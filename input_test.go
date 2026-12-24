package iputil

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		in   string
		kind Kind
	}{
		{"8.8.8.8", KindAddr},
		{"2001:db8::1", KindAddr},
		{"8.8.8.0/24", KindPrefix},
		// Host bits set: still a CIDR to the classifier, so it routes to the
		// CIDR branch rather than being mistaken for a filename.
		{"8.8.8.1/24", KindPrefix},
		{"2001:db8::/32", KindPrefix},
		{"8.8.8.1-8.8.8.9", KindRange},
		{"8.8.8.1,8.8.8.9", KindRange},
		{"AS15169", KindASN},
		{"as15169", KindASN},
		{"AS", KindUnknown},
		{"ASfoo", KindUnknown},
		{"", KindUnknown},
		{"ips.txt", KindUnknown},
		{"8.8.8.8/33", KindUnknown},
		{"256.0.0.1", KindUnknown},
		{"fe80::1%eth0", KindUnknown},
	}
	for _, c := range cases {
		if got := Classify(c.in).Kind; got != c.kind {
			t.Errorf("Classify(%q) = %v, want %v", c.in, got, c.kind)
		}
	}
}

func TestWalkAddrsArgs(t *testing.T) {
	var got []string
	err := WalkAddrs([]string{"1.1.1.1", "10.0.0.0/30", "8.8.8.1-8.8.8.2", "junk"},
		Opts{}, func(a netip.Addr) error {
			got = append(got, a.String())
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"1.1.1.1",
		"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3",
		"8.8.8.1", "8.8.8.2",
	}
	assertAddrs(t, got, want)
}

// An argument that parses as an address must never be treated as a filename,
// even when a file of that name exists beside it.
func TestArgBeatsFileOfSameName(t *testing.T) {
	dir := t.TempDir()
	shadow := filepath.Join(dir, "8.8.8.8")
	if err := os.WriteFile(shadow, []byte("1.1.1.1\n2.2.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	var got []string
	err := WalkAddrs([]string{"8.8.8.8"}, Opts{Files: true}, func(a netip.Addr) error {
		got = append(got, a.String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAddrs(t, got, []string{"8.8.8.8"})
}

func TestWalkAddrsFile(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "ips.txt")
	// Several tokens per line, a blank line, and a header that parses as
	// nothing - all of which a handed-over list file really contains.
	body := "# addresses\n1.1.1.1 2.2.2.2\n\n10.0.0.0/31\n3.3.3.3\n"
	if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var got []string
	err := WalkAddrs([]string{list}, Opts{Files: true}, func(a netip.Addr) error {
		got = append(got, a.String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAddrs(t, got, []string{"1.1.1.1", "2.2.2.2", "10.0.0.0", "10.0.0.1", "3.3.3.3"})
}

// Excel's CSV UTF-8 and Windows PowerShell start a file with a byte order mark,
// and concatenating two such files puts the second one's at a line start.
func TestWalkAddrsFileByteOrderMark(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "ips.csv")
	body := "\xef\xbb\xbf1.1.1.1\r\n2.2.2.2\r\n\xef\xbb\xbf3.3.3.3\r\n"
	if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var got []string
	err := WalkAddrs([]string{list}, Opts{Files: true}, func(a netip.Addr) error {
		got = append(got, a.String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAddrs(t, got, []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"})
}

// Without Files set, a filename is just an unrecognized token.
func TestFilesOptRespected(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(list, []byte("1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := WalkAddrs([]string{list}, Opts{}, func(netip.Addr) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("read %d addresses with Files unset, want 0", n)
	}
}

// An error from fn stops the walk where it happened, which is what lets a
// caller bound an otherwise unbounded expansion.
func TestWalkAddrsStopsOnError(t *testing.T) {
	n := 0
	err := WalkAddrs([]string{"0.0.0.0/0"}, Opts{}, func(netip.Addr) error {
		n++
		if n == 5 {
			return os.ErrClosed
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected the error to surface")
	}
	if n != 5 {
		t.Errorf("stopped after %d, want 5", n)
	}
}

func TestCollectAddrsLimit(t *testing.T) {
	got, err := CollectAddrs([]string{"10.0.0.0/30"}, Opts{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d addresses, want 4", len(got))
	}
	if _, err := CollectAddrs([]string{"10.0.0.0/24"}, Opts{}, 10); err == nil {
		t.Error("expected the limit to be enforced")
	}
}

// With arguments, DashStdin leaves standard input alone unless one is "-". A pipe
// nobody writes to or closes is what a CI step can leave there.
func TestDashStdinLeavesAnOpenPipeAlone(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	setStdin(t, r)

	done := make(chan []string, 1)
	go func() {
		got, _ := walk([]string{"1.1.1.1"}, Opts{Stdin: true, DashStdin: true})
		done <- got
	}()
	select {
	case got := <-done:
		assertAddrs(t, got, []string{"1.1.1.1"})
	case <-time.After(5 * time.Second):
		t.Fatal("waiting for standard input nobody asked for")
	}
}

func TestDashStdin(t *testing.T) {
	list := writeList(t, "3.3.3.3\n")
	cases := []struct {
		name string
		args []string
		opts Opts
		want []string
	}{
		{"no arguments", nil, Opts{DashStdin: true}, []string{"9.9.9.9", "8.8.8.8"}},
		{"an address", []string{"1.1.1.1"}, Opts{DashStdin: true}, []string{"1.1.1.1"}},
		{"a file", []string{list}, Opts{DashStdin: true}, []string{"3.3.3.3"}},
		{"a dash", []string{"-"}, Opts{DashStdin: true}, []string{"9.9.9.9", "8.8.8.8"}},
		{"in its place", []string{"1.1.1.1", "-", list}, Opts{DashStdin: true},
			[]string{"1.1.1.1", "9.9.9.9", "8.8.8.8", "3.3.3.3"}},
		{"twice", []string{"-", "-"}, Opts{DashStdin: true}, []string{"9.9.9.9", "8.8.8.8"}},
		{"option off", []string{"1.1.1.1"}, Opts{}, []string{"9.9.9.9", "8.8.8.8", "1.1.1.1"}},
		{"a dash, option off", []string{"-"}, Opts{}, []string{"9.9.9.9", "8.8.8.8"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stdin, err := os.Open(writeList(t, "9.9.9.9\n8.8.8.8\n"))
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			setStdin(t, stdin)
			c.opts.Stdin, c.opts.Files = true, true
			got, err := walk(c.args, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			assertAddrs(t, got, c.want)
		})
	}
	// Without Stdin, a "-" is a token like any other.
	if got, err := walk([]string{"-", "1.1.1.1"}, Opts{DashStdin: true}); err != nil || len(got) != 1 {
		t.Errorf("Stdin unset: got %v, %v", got, err)
	}
}

func TestLooseLists(t *testing.T) {
	cases := []struct {
		body string
		want []string
	}{
		{`"203.0.113.7"`, []string{"203.0.113.7"}},
		{"203.0.113.7,", []string{"203.0.113.7"}},
		{"203.0.113.7,x", []string{"203.0.113.7"}},
		{"x;'203.0.113.7';;y", []string{"203.0.113.7"}},
		{"\u201c203.0.113.7\u201d", []string{"203.0.113.7"}},
		{"10.0.0.3,10.0.0.9", []string{"10.0.0.3", "10.0.0.9"}},
		{"\"10.0.0.3, 10.0.0.9\",\"x\"", []string{"10.0.0.3", "10.0.0.9"}},
		{"10.0.0.3-10.0.0.5", []string{"10.0.0.3", "10.0.0.4", "10.0.0.5"}},
		{"\"10.0.0.0/31\",2001:db8::1", []string{"10.0.0.0", "10.0.0.1", "2001:db8::1"}},
		{"\xef\xbb\xbf\"203.0.113.7\"\r\n\"203.0.113.8\"\r\n", []string{"203.0.113.7", "203.0.113.8"}},
	}
	for _, c := range cases {
		t.Run(c.body, func(t *testing.T) {
			got, err := walk([]string{writeList(t, c.body)}, Opts{Files: true, LooseLists: true})
			if err != nil {
				t.Fatal(err)
			}
			assertAddrs(t, got, c.want)
		})
	}

	// Off, a list reads as it always has: a "<start>,<end>" row is a range.
	got, err := walk([]string{writeList(t, "\"1.1.1.1\" 10.0.0.3,10.0.0.5")}, Opts{Files: true})
	if err != nil {
		t.Fatal(err)
	}
	assertAddrs(t, got, []string{"10.0.0.3", "10.0.0.4", "10.0.0.5"})
	// On, an argument still does.
	got, err = walk([]string{"10.0.0.3,10.0.0.5"}, Opts{Files: true, LooseLists: true})
	if err != nil {
		t.Fatal(err)
	}
	assertAddrs(t, got, []string{"10.0.0.3", "10.0.0.4", "10.0.0.5"})
}

func TestSkipped(t *testing.T) {
	list := writeList(t, "\"ip_address\",country\n\"203.0.113.7\",\"\",pk\nAS64500\n203.0.113.8\n")
	for _, c := range []struct {
		loose bool
		want  Skipped
		addrs int
	}{
		{true, Skipped{Count: 4, First: "ip_address"}, 2},
		{false, Skipped{Count: 3, First: `"ip_address",country`}, 1},
	} {
		var skipped Skipped
		// The arguments passed over are the caller's own to know.
		got, err := walk([]string{"junk", "AS64500", list}, Opts{Files: true, LooseLists: c.loose, Skipped: &skipped})
		if err != nil {
			t.Fatal(err)
		}
		if skipped != c.want || len(got) != c.addrs {
			t.Errorf("loose %v: skipped %+v of a list with %d addresses, want %+v and %d",
				c.loose, skipped, len(got), c.want, c.addrs)
		}
	}
}

func walk(args []string, opts Opts) ([]string, error) {
	var got []string
	err := WalkAddrs(args, opts, func(a netip.Addr) error {
		got = append(got, a.String())
		return nil
	})
	return got, err
}

func writeList(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func setStdin(t *testing.T, f *os.File) {
	t.Helper()
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old })
}

func assertAddrs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
