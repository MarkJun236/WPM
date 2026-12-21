package core

import (
	"slices"
	"sort"
)

// Verdict is the exposure level of a listener at the host firewall.
type Verdict string

const (
	VerdictOpen       Verdict = "open"       // reachable from any remote address
	VerdictRestricted Verdict = "restricted" // reachable from a limited set
	VerdictBlocked    Verdict = "blocked"    // firewall drops inbound
	VerdictLocalOnly  Verdict = "local-only" // bound to loopback
)

func (v Verdict) severity() int {
	switch v {
	case VerdictOpen:
		return 3
	case VerdictRestricted:
		return 2
	case VerdictBlocked:
		return 1
	}
	return 0
}

// RuleHit is a firewall rule that applies to a listener.
type RuleHit struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Allow   bool   `json:"allow"`
	Remote  string `json:"remote"`  // raw RemoteAddresses
	Certain bool   `json:"certain"` // false: match depends on unverifiable conditions
}

// Finding is the analysis result for one listener.
type Finding struct {
	Listener
	Verdict Verdict `json:"verdict"`
	// Uncertain means the verdict rests on rules we could not fully match
	// (unknown process path, runtime-assigned ports, ...).
	Uncertain      bool      `json:"uncertain"`
	Profile        string    `json:"profile,omitempty"` // profile that produced the verdict
	AllowedRemotes []string  `json:"allowedRemotes,omitempty"`
	BlockedRemotes []string  `json:"blockedRemotes,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	Hits           []RuleHit `json:"hits,omitempty"`
	// IfEnabled is set when the firewall is off for the profile: it is the
	// verdict the current rules would give once the firewall is turned on.
	IfEnabled *Finding `json:"ifEnabled,omitempty"`
}

type listenerKey struct {
	proto string
	addr  string
	port  uint16
	pid   uint32
}

// Analyze evaluates every listener against the firewall state.
// servicesKnown says whether Listener.Services is populated reliably.
func Analyze(ls []Listener, pol Policy, rules []Rule, servicesKnown bool) []Finding {
	inbound := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && r.Inbound && !r.PackageScoped {
			inbound = append(inbound, r)
		}
	}

	var profiles []int
	for _, p := range []int{ProfileDomain, ProfilePrivate, ProfilePublic} {
		if pol.ActiveProfiles&p != 0 {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		profiles = []int{ProfilePublic}
	}

	out := make([]Finding, 0, len(ls))
	seen := map[listenerKey]bool{}
	for _, l := range ls {
		// A process can bind the same UDP port several times (SO_REUSEADDR).
		k := listenerKey{l.Proto, l.Addr.String(), l.Port, l.PID}
		if seen[k] {
			continue
		}
		seen[k] = true
		if l.Addr.IsLoopback() {
			out = append(out, Finding{Listener: l, Verdict: VerdictLocalOnly, Reason: "只监听回环地址"})
			continue
		}
		// Different adapters can sit in different profiles; report the
		// most exposed result.
		var worst Finding
		for i, p := range profiles {
			f := evalProfile(l, pol.Profiles[p], p, inbound, servicesKnown)
			if i == 0 || f.Verdict.severity() > worst.Verdict.severity() {
				worst = f
			}
		}
		out = append(out, worst)
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Verdict != b.Verdict {
			return a.Verdict.severity() > b.Verdict.severity()
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Addr.Less(b.Addr)
	})
	return out
}

func evalProfile(l Listener, st ProfileState, profile int, rules []Rule, servicesKnown bool) Finding {
	f := Finding{Listener: l, Profile: ProfileName(profile)}
	if !st.Enabled {
		f.Verdict, f.Reason = VerdictOpen, "防火墙未启用"
		on := st
		on.Enabled = true
		h := evalProfile(l, on, profile, rules, servicesKnown)
		h.Listener = Listener{} // already carried by the outer finding
		f.IfEnabled = &h
		return f
	}
	if st.BlockAllInbound {
		f.Verdict, f.Reason = VerdictBlocked, "已启用“阻止所有传入连接”"
		return f
	}

	var (
		allowAnyCertain, allowAnyPossible bool
		allowCertain, allowSeen           bool
		blockAnyPossible                  bool
		// Address ranges, kept so block rules can be subtracted from what
		// the allow rules admit.
		allowScopes, blockScopes []scope
		allowKeywords            []string
	)
	seen := map[RuleHit]bool{}
	for _, r := range rules {
		m := matchRule(l, r, profile, servicesKnown)
		if m == matchNone {
			continue
		}
		certain := m == matchDefinite
		scopes, any := remoteScopes(r.RemoteAddrs)
		hit := RuleHit{ID: r.ID, Name: r.Name, Allow: r.Allow, Remote: r.RemoteAddrs, Certain: certain}
		if !seen[hit] {
			seen[hit] = true
			f.Hits = append(f.Hits, hit)
		}

		if !r.Allow {
			switch {
			case any && certain:
				// Block rules win over allow rules.
				f.Verdict, f.Reason = VerdictBlocked, "阻止规则: "+r.Name
				f.Hits = []RuleHit{hit}
				f.AllowedRemotes, f.BlockedRemotes = nil, nil
				return f
			case any:
				blockAnyPossible = true
			case certain:
				f.BlockedRemotes = appendUnique(f.BlockedRemotes, scopes...)
				bs, _, _ := splitRemote(r.RemoteAddrs)
				blockScopes = append(blockScopes, bs...)
			}
			continue
		}

		allowSeen = true
		allowCertain = allowCertain || certain
		switch {
		case any && certain:
			allowAnyCertain = true
		case any:
			allowAnyPossible = true
		default:
			f.AllowedRemotes = appendUnique(f.AllowedRemotes, scopes...)
			as, ak, _ := splitRemote(r.RemoteAddrs)
			allowScopes = append(allowScopes, as...)
			allowKeywords = appendUnique(allowKeywords, ak...)
		}
	}

	switch {
	case !allowSeen && st.DefaultInboundAllow:
		f.Verdict, f.Reason = VerdictOpen, "默认入站策略为允许"
	case !allowSeen:
		f.Verdict, f.Reason = VerdictBlocked, "无匹配的允许规则,默认阻止"
	case allowAnyCertain:
		f.Verdict = VerdictOpen
		f.Uncertain = blockAnyPossible
		f.AllowedRemotes = nil
	case allowAnyPossible:
		f.Verdict, f.Uncertain = VerdictOpen, true
		f.AllowedRemotes = nil
	default:
		f.Verdict = VerdictRestricted
		f.Uncertain = !allowCertain || blockAnyPossible
	}
	if len(blockScopes) > 0 {
		f.subtractBlocks(allowScopes, allowKeywords, blockScopes)
	}
	return f
}

// subtractBlocks narrows an open or restricted verdict by the ranges that
// block rules cut out, since block rules win over allow rules. This is
// what turns "any source, except everything outside the whitelist" back
// into the whitelist itself.
func (f *Finding) subtractBlocks(allowScopes []scope, allowKeywords []string, blockScopes []scope) {
	notBlocked := complementScopes(blockScopes)
	format := func(scopes []scope) []string {
		var out []string
		for _, s := range scopes {
			out = appendUnique(out, s.String())
		}
		return out
	}

	switch f.Verdict {
	case VerdictOpen:
		// Listing what remains only helps when it is shorter than listing
		// what is blocked; a single blocked subnet stays "any, except ...".
		if len(notBlocked) >= len(blockScopes) {
			return
		}
		f.Verdict = VerdictRestricted
		f.AllowedRemotes, f.BlockedRemotes = format(notBlocked), nil
	case VerdictRestricted:
		left := intersect(allowScopes, notBlocked)
		f.AllowedRemotes = append(format(left), allowKeywords...)
		f.BlockedRemotes = nil
	default:
		return
	}
	if len(f.AllowedRemotes) == 0 {
		f.Verdict, f.Reason = VerdictBlocked, "阻止规则覆盖了所有被允许的来源"
		f.Uncertain = false
	}
}

func appendUnique(dst []string, items ...string) []string {
	for _, it := range items {
		if !slices.Contains(dst, it) {
			dst = append(dst, it)
		}
	}
	return dst
}
