package core

import (
	"net/netip"
	"strconv"
	"strings"
)

// match is how confidently a rule applies to a listener.
type match int

const (
	matchNone     match = iota
	matchPossible       // depends on something we cannot verify
	matchDefinite
)

// matchPorts checks a firewall LocalPorts spec ("80,443,5000-5010", "*",
// or keywords such as "RPC") against a port.
func matchPorts(spec string, port uint16) match {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return matchDefinite
	}
	best := matchNone
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "":
		case tok == "*":
			return matchDefinite
		case strings.EqualFold(tok, "RPC-EPMap"):
			if port == 135 {
				return matchDefinite
			}
		case strings.EqualFold(tok, "RPC"):
			// Dynamic RPC ports: which ones is decided at runtime.
			if port >= 49152 {
				best = max(best, matchPossible)
			}
		case strings.EqualFold(tok, "mDNS"):
			if port == 5353 {
				return matchDefinite
			}
		case strings.EqualFold(tok, "IPHTTPSIn"), strings.EqualFold(tok, "IPTLSIn"):
			// The IP-HTTPS server port, configurable but 443 in practice.
			if port == 443 {
				best = max(best, matchPossible)
			}
		default:
			lo, hi, ok := parsePortRange(tok)
			if !ok {
				// Unknown keyword (IPHTTPS, Teredo, Ply2Disc, ...).
				best = max(best, matchPossible)
				continue
			}
			if port >= lo && port <= hi {
				return matchDefinite
			}
		}
	}
	return best
}

func parsePortRange(tok string) (lo, hi uint16, ok bool) {
	a, b, isRange := strings.Cut(tok, "-")
	l, err := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	if err != nil {
		return 0, 0, false
	}
	if !isRange {
		return uint16(l), uint16(l), true
	}
	h, err := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if err != nil || h < l {
		return 0, 0, false
	}
	return uint16(l), uint16(h), true
}

// scope is an inclusive address range parsed from a firewall address token.
type scope struct {
	lo, hi netip.Addr
	prefix netip.Prefix // valid when the token was a subnet or single address
}

func (s scope) contains(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.Is4() != s.lo.Is4() {
		return false
	}
	return s.lo.Compare(a) <= 0 && a.Compare(s.hi) <= 0
}

func (s scope) isAny() bool {
	return s.prefix.IsValid() && s.prefix.Bits() == 0
}

func (s scope) String() string {
	if s.prefix.IsValid() {
		if s.prefix.IsSingleIP() {
			return s.prefix.Addr().String()
		}
		return s.prefix.String()
	}
	if s.lo == s.hi {
		return s.lo.String()
	}
	return s.lo.String() + "-" + s.hi.String()
}

// parseScope parses one address token as Windows Firewall writes it:
// "1.2.3.4", "1.2.3.0/24", "1.2.3.0/255.255.255.0", "1.2.3.4-1.2.3.9",
// and the IPv6 equivalents. Keywords (LocalSubnet, DNS, ...) return false.
func parseScope(tok string) (scope, bool) {
	tok = strings.TrimSpace(tok)
	if a, b, ok := strings.Cut(tok, "-"); ok {
		lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
		hi, err2 := netip.ParseAddr(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
			return scope{}, false
		}
		return scope{lo: lo, hi: hi}, true
	}
	addrPart, maskPart, hasMask := strings.Cut(tok, "/")
	addr, err := netip.ParseAddr(strings.TrimSpace(addrPart))
	if err != nil {
		return scope{}, false
	}
	addr = addr.WithZone("")
	bits := addr.BitLen()
	if hasMask {
		maskPart = strings.TrimSpace(maskPart)
		if n, err := strconv.Atoi(maskPart); err == nil {
			bits = n
		} else if m, err := netip.ParseAddr(maskPart); err == nil && m.Is4() && addr.Is4() {
			bits = maskBits(m.As4())
		} else {
			return scope{}, false
		}
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return scope{}, false
	}
	return scope{lo: p.Addr(), hi: lastAddr(p), prefix: p}, true
}

func maskBits(m [4]byte) int {
	n := 0
	for _, b := range m {
		for i := 7; i >= 0; i-- {
			if b&(1<<i) == 0 {
				return n
			}
			n++
		}
	}
	return n
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// matchLocalAddr checks a rule's LocalAddresses against the address a
// listener is bound to.
func matchLocalAddr(spec string, addr netip.Addr) match {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return matchDefinite
	}
	if addr.IsUnspecified() {
		// Bound to every local address, so any local-address rule can hit it.
		return matchDefinite
	}
	best := matchNone
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "*" {
			return matchDefinite
		}
		s, ok := parseScope(tok)
		if !ok {
			best = max(best, matchPossible)
			continue
		}
		if s.contains(addr) {
			return matchDefinite
		}
	}
	return best
}

var addrKeywords = map[string]string{
	"localsubnet":    "本地子网",
	"dns":            "DNS服务器",
	"dhcp":           "DHCP服务器",
	"wins":           "WINS服务器",
	"defaultgateway": "默认网关",
	"internet":       "Internet",
	"intranet":       "Intranet",
}

// splitRemote parses a RemoteAddresses spec into address ranges and the
// keywords (LocalSubnet, DNS, ...) that cannot be resolved to ranges.
func splitRemote(spec string) (scopes []scope, keywords []string, any bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return nil, nil, true
	}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "":
		case tok == "*":
			return nil, nil, true
		default:
			s, ok := parseScope(tok)
			switch {
			case !ok:
				if zh, known := addrKeywords[strings.ToLower(tok)]; known {
					tok = zh
				}
				keywords = append(keywords, tok)
			case s.isAny() && s.lo.Is4():
				return nil, nil, true
			default:
				scopes = append(scopes, s)
			}
		}
	}
	return scopes, keywords, false
}

// remoteScopes turns a RemoteAddresses spec into display strings and
// reports whether it covers every remote address.
func remoteScopes(spec string) (list []string, any bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return nil, true
	}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if tok == "*" {
			return nil, true
		}
		if s, ok := parseScope(tok); ok {
			if s.isAny() && s.lo.Is4() {
				// 0.0.0.0/0 alone still leaves IPv6 out, but treat as any:
				// it is the wide-open case the user needs to see.
				return nil, true
			}
			list = append(list, s.String())
			continue
		}
		if zh, ok := addrKeywords[strings.ToLower(tok)]; ok {
			list = append(list, zh)
		} else {
			list = append(list, tok)
		}
	}
	return list, false
}

// DisplayRemote formats a RemoteAddresses spec for people: subnets in
// CIDR form, comma-separated, or "任意" when it covers every address.
func DisplayRemote(spec string) string {
	list, any := remoteScopes(spec)
	if any {
		return "任意"
	}
	return strings.Join(list, ",")
}

// matchApp checks a rule's program path against the listener's process.
func matchApp(ruleApp string, l Listener) match {
	if ruleApp == "" {
		return matchDefinite
	}
	if l.Path == "" {
		return matchPossible
	}
	if strings.EqualFold(normPath(ruleApp), normPath(l.Path)) {
		return matchDefinite
	}
	return matchNone
}

func normPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"`)
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.TrimPrefix(p, `\\?\`)
	return p
}

// matchService checks a rule's service restriction against the services
// hosted in the listener's process.
func matchService(ruleSvc string, l Listener, servicesKnown bool) match {
	if ruleSvc == "" {
		return matchDefinite
	}
	if !servicesKnown {
		return matchPossible
	}
	if ruleSvc == "*" {
		if len(l.Services) > 0 {
			return matchDefinite
		}
		return matchNone
	}
	for _, s := range l.Services {
		if strings.EqualFold(s, ruleSvc) {
			return matchDefinite
		}
	}
	return matchNone
}

// matchRule reports how confidently an inbound rule applies to a listener
// under one firewall profile.
func matchRule(l Listener, r Rule, profile int, servicesKnown bool) match {
	if !r.Enabled || !r.Inbound || r.PackageScoped || r.TrustTuple != "" || r.Profiles&profile == 0 {
		return matchNone
	}
	proto := ProtoUDP
	if l.Proto == "TCP" {
		proto = ProtoTCP
	}
	m := matchDefinite
	if r.hasHiddenConditions() {
		m = matchPossible
	}
	switch r.Protocol {
	case ProtoAny:
	case proto:
		m = min(m, matchPorts(r.LocalPorts, l.Port))
	default:
		return matchNone
	}
	if m == matchNone {
		return m
	}
	m = min(m, matchLocalAddr(r.LocalAddrs, l.Addr))
	if m == matchNone {
		return m
	}
	m = min(m, matchApp(r.App, l))
	if m == matchNone {
		return m
	}
	return min(m, matchService(r.Service, l, servicesKnown))
}
