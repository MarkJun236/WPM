package core

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Whitelist is the set of remote addresses allowed to reach a port.
type Whitelist struct {
	scopes []scope
}

// ParseWhitelist parses a comma-separated list of addresses, CIDR subnets
// and ranges ("1.2.3.4,10.0.0.0/8,192.168.1.10-192.168.1.20").
func ParseWhitelist(spec string) (Whitelist, error) {
	var w Whitelist
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		s, ok := parseScope(tok)
		if !ok {
			return w, fmt.Errorf("无法识别的地址 %q(支持单个 IP、CIDR 网段、起止范围)", tok)
		}
		if s.isAny() {
			return w, fmt.Errorf("%q 覆盖了所有地址,这不是白名单", tok)
		}
		w.scopes = append(w.scopes, s)
	}
	if len(w.scopes) == 0 {
		return w, errors.New("白名单为空")
	}
	return w, nil
}

// Contains reports whether addr is whitelisted.
func (w Whitelist) Contains(addr netip.Addr) bool {
	for _, s := range w.scopes {
		if s.contains(addr) {
			return true
		}
	}
	return false
}

// AllowSpec is the RemoteAddresses value of the allow rule.
func (w Whitelist) AllowSpec() string {
	var out []string
	for _, s := range w.scopes {
		out = appendUnique(out, s.String())
	}
	return strings.Join(out, ",")
}

// BlockSpec is the RemoteAddresses value of the block rule: every address
// outside the whitelist. Because block rules win over allow rules, this
// is what keeps other, wider allow rules from defeating the whitelist.
func (w Whitelist) BlockSpec() string {
	var out []string
	for _, s := range complementScopes(w.scopes) {
		out = append(out, s.String())
	}
	return strings.Join(out, ",")
}

// complementScopes returns every address, IPv4 then IPv6, that the given
// scopes do not cover.
//
// Both families start at the all-zero address. Probing a real machine
// showed Windows Firewall accepts that, but rejects a range that starts
// at the IPv6 loopback address ::1 (E_INVALIDARG).
func complementScopes(scopes []scope) []scope {
	var max6 [16]byte
	for i := range max6 {
		max6[i] = 0xff
	}
	out := complement(scopes, true,
		netip.AddrFrom4([4]byte{}),
		netip.AddrFrom4([4]byte{255, 255, 255, 255}))
	return append(out, complement(scopes, false, netip.IPv6Unspecified(), netip.AddrFrom16(max6))...)
}

// complement returns the ranges of [lo, hi] not covered by the scopes of
// one address family.
func complement(scopes []scope, v4 bool, lo, hi netip.Addr) []scope {
	var rs []scope
	for _, s := range scopes {
		if s.lo.Is4() == v4 {
			rs = append(rs, s)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo.Less(rs[j].lo) })

	var out []scope
	cur := lo
	for _, r := range rs {
		if r.hi.Less(cur) {
			continue // already passed (overlap, or below the start)
		}
		if cur.Less(r.lo) {
			out = append(out, scope{lo: cur, hi: r.lo.Prev()})
		}
		if r.hi == hi {
			return out
		}
		cur = r.hi.Next()
	}
	return append(out, scope{lo: cur, hi: hi})
}

// intersect returns the parts of a that are also covered by b.
func intersect(a, b []scope) []scope {
	var out []scope
	for _, x := range a {
		for _, y := range b {
			if x.lo.Is4() != y.lo.Is4() {
				continue
			}
			lo, hi := x.lo, x.hi
			if lo.Less(y.lo) {
				lo = y.lo
			}
			if y.hi.Less(hi) {
				hi = y.hi
			}
			if !hi.Less(lo) {
				out = append(out, scope{lo: lo, hi: hi})
			}
		}
	}
	return out
}
