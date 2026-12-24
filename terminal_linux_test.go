package iputil

import (
	"fmt"
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// A "-" is asking for standard input by name, so a terminal is read for it, and
// for nothing else unless Interactive is set.
func TestTerminal(t *testing.T) {
	cases := []struct {
		name string
		args []string
		opts Opts
		want []string
	}{
		{"no arguments", nil, Opts{}, nil},
		{"no arguments, interactive", nil, Opts{Interactive: true}, []string{"9.9.9.9"}},
		{"an address, interactive", []string{"1.1.1.1"}, Opts{Interactive: true}, []string{"1.1.1.1"}},
		{"a dash", []string{"-"}, Opts{DashStdin: true}, []string{"9.9.9.9"}},
		{"a dash and an address", []string{"-", "1.1.1.1"}, Opts{DashStdin: true}, []string{"9.9.9.9", "1.1.1.1"}},
		{"an address, dash allowed", []string{"1.1.1.1"}, Opts{DashStdin: true, Interactive: true}, []string{"1.1.1.1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			keyboard, terminal := openTerminal(t)
			if _, err := keyboard.WriteString("9.9.9.9\n\n"); err != nil {
				t.Fatal(err)
			}
			setStdin(t, terminal)
			c.opts.Stdin = true
			got, err := walk(c.args, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			assertAddrs(t, got, c.want)
		})
	}
}

// openTerminal is a pseudo-terminal: what is written to keyboard is typed at terminal.
func openTerminal(t *testing.T) (keyboard, terminal *os.File) {
	t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals here:", err)
	}
	t.Cleanup(func() { keyboard.Close() })
	var unlock, n int32
	for req, arg := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &n} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, keyboard.Fd(), req, uintptr(unsafe.Pointer(arg))); errno != 0 {
			t.Fatal(errno)
		}
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	return keyboard, terminal
}
