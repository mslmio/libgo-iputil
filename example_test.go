package iputil_test

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/mslmio/libgo-iputil"
)

func ExampleWalkAddrs() {
	args := []string{"192.0.2.1", "198.51.100.0/31", "203.0.113.8-203.0.113.9"}
	err := iputil.WalkAddrs(args, iputil.ListOpts, func(addr netip.Addr) error {
		fmt.Println(addr)
		return nil
	})
	if err != nil {
		fmt.Println(err)
	}
	// Output:
	// 192.0.2.1
	// 198.51.100.0
	// 198.51.100.1
	// 203.0.113.8
	// 203.0.113.9
}

// Nothing is materialized, so returning an error is how to stop inside a block of any size.
func ExampleWalkAddrs_stopEarly() {
	errEnough := errors.New("enough")
	n := 0
	err := iputil.WalkAddrs([]string{"0.0.0.0/0"}, iputil.Opts{}, func(netip.Addr) error {
		if n++; n == 1000 {
			return errEnough
		}
		return nil
	})
	fmt.Println(n, err == errEnough)
	// Output: 1000 true
}

// A list as a spreadsheet exports it, and what was passed over in it.
func ExampleOpts_looseLists() {
	dir, err := os.MkdirTemp("", "iputil")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer os.RemoveAll(dir)
	list := filepath.Join(dir, "visitors.csv")
	csv := "ip_address,forwarded_for\n\"192.0.2.1\",\"198.51.100.7, 203.0.113.9\"\n"
	if err := os.WriteFile(list, []byte(csv), 0o600); err != nil {
		fmt.Println(err)
		return
	}

	var skipped iputil.Skipped
	opts := iputil.Opts{Files: true, LooseLists: true, Skipped: &skipped}
	err = iputil.WalkAddrs([]string{list}, opts, func(addr netip.Addr) error {
		fmt.Println(addr)
		return nil
	})
	if err != nil {
		fmt.Println(err)
	}
	fmt.Printf("skipped %d, the first: %q\n", skipped.Count, skipped.First)
	// Output:
	// 192.0.2.1
	// 198.51.100.7
	// 203.0.113.9
	// skipped 2, the first: "ip_address"
}

// Scan hands over each token as it was written, what it could not read included.
func ExampleScan() {
	args := []string{"192.0.2.1", "2001:db8::/32", "AS64500", "ip_address"}
	err := iputil.Scan(args, iputil.Opts{}, func(in iputil.Input) error {
		switch in.Kind {
		case iputil.KindAddr:
			fmt.Println("address", in.Addr)
		case iputil.KindPrefix:
			fmt.Println("block", in.Prefix)
		case iputil.KindASN:
			fmt.Println("network", in.ASN)
		default:
			fmt.Println("skipped", in.Text)
		}
		return nil
	})
	if err != nil {
		fmt.Println(err)
	}
	// Output:
	// address 192.0.2.1
	// block 2001:db8::/32
	// network 64500
	// skipped ip_address
}

func ExampleRange_Prefixes() {
	r, err := iputil.ParseRange("10.0.0.1-10.0.0.9")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(r.Count(), r.Prefixes())
	// Output: 9 [10.0.0.1/32 10.0.0.2/31 10.0.0.4/30 10.0.0.8/31]
}

func ExampleIsBogonStr() {
	for _, s := range []string{"8.8.8.8", "10.0.0.1", "::ffff:10.0.0.1", "2001:db8::1"} {
		fmt.Println(s, iputil.IsBogonStr(s))
	}
	// Output:
	// 8.8.8.8 false
	// 10.0.0.1 true
	// ::ffff:10.0.0.1 true
	// 2001:db8::1 true
}

func ExampleAddrFromDecimal() {
	v4, _ := iputil.AddrFromDecimal("3221225985", false)
	v6, _ := iputil.AddrFromDecimal("3221225985", true)
	fmt.Println(v4, v6, iputil.Decimal(v4))
	// Output: 192.0.2.1 ::c000:201 3221225985
}
