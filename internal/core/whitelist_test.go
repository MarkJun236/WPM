package core

import (
	"net/netip"
	"strings"
	"testing"
)

const allV6 = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"

func TestWhitelistSpecs(t *testing.T) {
	cases := []struct {
		in, allow, block string
	}{
		{
			"203.0.113.5, 10.0.0.0/8",
			"203.0.113.5,10.0.0.0/8",
			"0.0.0.0-9.255.255.255,11.0.0.0-203.0.113.4,203.0.113.6-255.255.255.255," + allV6,
		},
		{ // overlapping and adjacent entries merge
			"10.0.0.0/8,10.1.0.0/16,11.0.0.0-11.0.0.9",
			"10.0.0.0/8,10.1.0.0/16,11.0.0.0-11.0.0.9",
			"0.0.0.0-9.255.255.255,11.0.0.10-255.255.255.255," + allV6,
		},
		{ // touches both ends of the IPv4 space
			"1.0.0.0/8,255.255.255.255",
			"1.0.0.0/8,255.255.255.255",
			"0.0.0.0-0.255.255.255,2.0.0.0-255.255.255.254," + allV6,
		},
		{ // gap of exactly one address
			"5.5.5.4,5.5.5.6",
			"5.5.5.4,5.5.5.6",
			"0.0.0.0-5.5.5.3,5.5.5.5,5.5.5.7-255.255.255.255," + allV6,
		},
		{
			"2001:db8::/32",
			"2001:db8::/32",
			"0.0.0.0-255.255.255.255,::-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,2001:db9::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		},
	}
	for _, c := range cases {
		w, err := ParseWhitelist(c.in)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if got := w.AllowSpec(); got != c.allow {
			t.Errorf("%q allow = %s, want %s", c.in, got, c.allow)
		}
		if got := w.BlockSpec(); got != c.block {
			t.Errorf("%q block =\n %s, want\n %s", c.in, got, c.block)
		}
	}
}

// The block spec must cover exactly the addresses the whitelist does not.
func TestWhitelistBlockIsComplement(t *testing.T) {
	w, err := ParseWhitelist("203.0.113.5,10.0.0.0/8,192.168.1.10-192.168.1.20,2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	var blocked []scope
	for _, tok := range strings.Split(w.BlockSpec(), ",") {
		s, ok := parseScope(tok)
		if !ok {
			t.Fatalf("block token %q does not parse", tok)
		}
		blocked = append(blocked, s)
	}
	probes := []string{
		"0.0.0.0", "1.0.0.0", "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0",
		"192.168.1.9", "192.168.1.10", "192.168.1.20", "192.168.1.21",
		"203.0.113.4", "203.0.113.5", "203.0.113.6", "255.255.255.255",
		"2001:db7:ffff::1", "2001:db8::1", "2001:db9::", "fe80::1",
	}
	for _, p := range probes {
		a := netip.MustParseAddr(p)
		isBlocked := false
		for _, s := range blocked {
			isBlocked = isBlocked || s.contains(a)
		}
		if isBlocked == w.Contains(a) {
			t.Errorf("%s: whitelisted=%v blocked=%v", p, w.Contains(a), isBlocked)
		}
	}
}

func TestParseWhitelistRejects(t *testing.T) {
	for _, bad := range []string{"", " , ", "LocalSubnet", "0.0.0.0/0", "::/0", "1.2.3", "9.9.9.9-1.1.1.1"} {
		if _, err := ParseWhitelist(bad); err == nil {
			t.Errorf("should reject %q", bad)
		}
	}
}
