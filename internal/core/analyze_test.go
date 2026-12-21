package core

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestMatchPorts(t *testing.T) {
	cases := []struct {
		spec string
		port uint16
		want match
	}{
		{"", 80, matchDefinite},
		{"*", 80, matchDefinite},
		{"80,443", 443, matchDefinite},
		{"80,443", 8080, matchNone},
		{"5000-5010", 5005, matchDefinite},
		{"5000-5010", 5011, matchNone},
		{"RPC-EPMap", 135, matchDefinite},
		{"RPC-EPMap", 445, matchNone},
		{"RPC", 49670, matchPossible},
		{"RPC", 445, matchNone},
		{"Teredo", 3544, matchPossible},
	}
	for _, c := range cases {
		if got := matchPorts(c.spec, c.port); got != c.want {
			t.Errorf("matchPorts(%q, %d) = %d, want %d", c.spec, c.port, got, c.want)
		}
	}
}

func TestParseScope(t *testing.T) {
	cases := []struct {
		tok, want string
		in, out   string
	}{
		{"192.168.1.0/255.255.255.0", "192.168.1.0/24", "192.168.1.77", "192.168.2.1"},
		{"10.0.0.0/8", "10.0.0.0/8", "10.255.255.255", "11.0.0.0"},
		{"1.2.3.4", "1.2.3.4", "1.2.3.4", "1.2.3.5"},
		{"1.2.3.4-1.2.3.9", "1.2.3.4-1.2.3.9", "1.2.3.9", "1.2.3.10"},
		{"fe80::/64", "fe80::/64", "fe80::1", "fe81::1"},
	}
	for _, c := range cases {
		s, ok := parseScope(c.tok)
		if !ok {
			t.Fatalf("parseScope(%q) failed", c.tok)
		}
		if s.String() != c.want {
			t.Errorf("parseScope(%q) = %s, want %s", c.tok, s, c.want)
		}
		if !s.contains(netip.MustParseAddr(c.in)) {
			t.Errorf("%s should contain %s", c.tok, c.in)
		}
		if s.contains(netip.MustParseAddr(c.out)) {
			t.Errorf("%s should not contain %s", c.tok, c.out)
		}
	}
	if _, ok := parseScope("LocalSubnet"); ok {
		t.Error("keyword must not parse as a scope")
	}
}

func TestRemoteScopes(t *testing.T) {
	if _, any := remoteScopes("*"); !any {
		t.Error(`"*" must be any`)
	}
	list, any := remoteScopes("LocalSubnet,10.1.0.0/255.255.0.0")
	if any || !reflect.DeepEqual(list, []string{"本地子网", "10.1.0.0/16"}) {
		t.Errorf("got %v any=%v", list, any)
	}
}

func listener(proto, addr string, port uint16) Listener {
	return Listener{
		Proto: proto, Addr: netip.MustParseAddr(addr), Port: port,
		PID: 100, Process: "app.exe", Path: `C:\app\app.exe`,
	}
}

func policy(st ProfileState) Policy {
	return Policy{ActiveProfiles: ProfilePrivate, Profiles: map[int]ProfileState{ProfilePrivate: st}}
}

func rule(name string, allow bool, ports, remote string) Rule {
	return Rule{
		Name: name, Allow: allow, Enabled: true, Inbound: true,
		Protocol: ProtoTCP, LocalPorts: ports, RemoteAddrs: remote, Profiles: 7,
	}
}

func TestAnalyze(t *testing.T) {
	on := ProfileState{Enabled: true}
	rdpAny := rule("RDP", true, "3389", "*")
	rdpWL := rule("RDP-WL", true, "3389", "203.0.113.5,10.0.0.0/255.0.0.0")
	rdpBlock := rule("RDP-Block", false, "3389", "*")
	rdpBlockSome := rule("RDP-BlockSome", false, "3389", "198.51.100.0/24")

	otherApp := rule("Other", true, "*", "*")
	otherApp.App = `C:\other\other.exe`
	sameApp := rule("Same", true, "*", "*")
	sameApp.App = `c:\APP\app.exe`
	pkg := rule("UWP", true, "*", "*")
	pkg.Protocol, pkg.PackageScoped = ProtoAny, true
	svc := rule("Svc", true, "3389", "*")
	svc.Service = "TermService"
	userScoped := rule("WFD", true, "*", "*")
	userScoped.Hidden = []string{"LUAuth"}
	disabled := rule("Off", true, "3389", "*")
	disabled.Enabled = false
	publicOnly := rule("Pub", true, "3389", "*")
	publicOnly.Profiles = ProfilePublic

	cases := []struct {
		name      string
		l         Listener
		pol       Policy
		rules     []Rule
		svcKnown  bool
		want      Verdict
		uncertain bool
		allowed   []string
		blocked   []string
	}{
		{name: "loopback", l: listener("TCP", "127.0.0.1", 3389), pol: policy(on), rules: []Rule{rdpAny}, want: VerdictLocalOnly},
		{name: "loopback v6", l: listener("TCP", "::1", 3389), pol: policy(on), rules: []Rule{rdpAny}, want: VerdictLocalOnly},
		{name: "firewall off", l: listener("TCP", "0.0.0.0", 3389), pol: policy(ProfileState{}), want: VerdictOpen},
		{name: "no rule default block", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), want: VerdictBlocked},
		{name: "no rule default allow", l: listener("TCP", "0.0.0.0", 3389), pol: policy(ProfileState{Enabled: true, DefaultInboundAllow: true}), want: VerdictOpen},
		{name: "block all inbound", l: listener("TCP", "0.0.0.0", 3389), pol: policy(ProfileState{Enabled: true, BlockAllInbound: true}), rules: []Rule{rdpAny}, want: VerdictBlocked},
		{name: "allow any", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpAny}, want: VerdictOpen},
		{name: "whitelist", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpWL}, want: VerdictRestricted, allowed: []string{"203.0.113.5", "10.0.0.0/8"}},
		{name: "whitelist defeated by wider rule", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpWL, rdpAny}, want: VerdictOpen},
		{name: "block wins", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpAny, rdpBlock}, want: VerdictBlocked},
		{name: "partial block", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpAny, rdpBlockSome}, want: VerdictOpen, blocked: []string{"198.51.100.0/24"}},
		{name: "other program rule", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{otherApp}, want: VerdictBlocked},
		{name: "same program rule", l: listener("TCP", "0.0.0.0", 9999), pol: policy(on), rules: []Rule{sameApp}, want: VerdictOpen},
		{name: "package scoped ignored", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{pkg}, want: VerdictBlocked},
		{name: "user-scoped rule is uncertain", l: listener("TCP", "0.0.0.0", 445), pol: policy(on), rules: []Rule{userScoped}, want: VerdictOpen, uncertain: true},
		{name: "disabled ignored", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{disabled}, want: VerdictBlocked},
		{name: "inactive profile ignored", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{publicOnly}, want: VerdictBlocked},
		{name: "udp vs tcp rule", l: listener("UDP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{rdpAny}, want: VerdictBlocked},
		{name: "service unknown", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{svc}, want: VerdictOpen, uncertain: true},
		{name: "service mismatch", l: listener("TCP", "0.0.0.0", 3389), pol: policy(on), rules: []Rule{svc}, svcKnown: true, want: VerdictBlocked},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Analyze([]Listener{c.l}, c.pol, c.rules, c.svcKnown)[0]
			if got.Verdict != c.want || got.Uncertain != c.uncertain {
				t.Fatalf("verdict=%s uncertain=%v, want %s/%v (reason %q)", got.Verdict, got.Uncertain, c.want, c.uncertain, got.Reason)
			}
			if c.allowed != nil && !reflect.DeepEqual(got.AllowedRemotes, c.allowed) {
				t.Errorf("allowed=%v, want %v", got.AllowedRemotes, c.allowed)
			}
			if c.blocked != nil && !reflect.DeepEqual(got.BlockedRemotes, c.blocked) {
				t.Errorf("blocked=%v, want %v", got.BlockedRemotes, c.blocked)
			}
		})
	}

	withSvc := listener("TCP", "0.0.0.0", 3389)
	withSvc.Services = []string{"termservice"}
	if got := Analyze([]Listener{withSvc}, policy(on), []Rule{svc}, true)[0]; got.Verdict != VerdictOpen || got.Uncertain {
		t.Errorf("service match: got %s uncertain=%v", got.Verdict, got.Uncertain)
	}
}

// The state WPM itself creates: system rules allow any source, and the
// whitelist is enforced by a block rule covering everything else.
func TestAnalyzeWhitelistOverWideAllow(t *testing.T) {
	wl, err := ParseWhitelist("192.0.2.10,198.51.100.20,203.0.113.30")
	if err != nil {
		t.Fatal(err)
	}
	rules := []Rule{
		rule("远程桌面", true, "3389", "*"),
		rule("WPM-TCP-3389-allow", true, "3389", wl.AllowSpec()),
		rule("WPM-TCP-3389-block", false, "3389", wl.BlockSpec()),
	}
	on := policy(ProfileState{Enabled: true})
	got := Analyze([]Listener{listener("TCP", "0.0.0.0", 3389)}, on, rules, true)[0]
	want := []string{"192.0.2.10", "198.51.100.20", "203.0.113.30"}
	if got.Verdict != VerdictRestricted || got.Uncertain || !reflect.DeepEqual(got.AllowedRemotes, want) || got.BlockedRemotes != nil {
		t.Errorf("verdict=%s uncertain=%v allowed=%v blocked=%v", got.Verdict, got.Uncertain, got.AllowedRemotes, got.BlockedRemotes)
	}

	// Without the wide system rule the result is the same.
	got = Analyze([]Listener{listener("TCP", "0.0.0.0", 3389)}, on, rules[1:], true)[0]
	if got.Verdict != VerdictRestricted || !reflect.DeepEqual(got.AllowedRemotes, want) {
		t.Errorf("no wide rule: verdict=%s allowed=%v", got.Verdict, got.AllowedRemotes)
	}

	// An allow rule entirely inside a blocked range admits nobody.
	rules = []Rule{rule("A", true, "3389", "10.0.0.0/8"), rule("B", false, "3389", "10.0.0.0-10.255.255.255")}
	got = Analyze([]Listener{listener("TCP", "0.0.0.0", 3389)}, on, rules, true)[0]
	if got.Verdict != VerdictBlocked {
		t.Errorf("fully blocked: verdict=%s allowed=%v", got.Verdict, got.AllowedRemotes)
	}
}

func TestAnalyzeFirewallOff(t *testing.T) {
	off := policy(ProfileState{})
	rdp := listener("TCP", "0.0.0.0", 3389)
	smb := listener("TCP", "0.0.0.0", 445)
	got := Analyze([]Listener{rdp, smb, rdp}, off, []Rule{rule("RDP-WL", true, "3389", "203.0.113.5")}, true)
	if len(got) != 2 {
		t.Fatalf("duplicates not removed: %d findings", len(got))
	}
	for _, f := range got {
		if f.Verdict != VerdictOpen || f.IfEnabled == nil {
			t.Fatalf("port %d: verdict=%s ifEnabled=%v", f.Port, f.Verdict, f.IfEnabled)
		}
		want := VerdictBlocked
		if f.Port == 3389 {
			want = VerdictRestricted
		}
		if f.IfEnabled.Verdict != want {
			t.Errorf("port %d: ifEnabled=%s, want %s", f.Port, f.IfEnabled.Verdict, want)
		}
	}
}

func TestAnalyzeWorstProfile(t *testing.T) {
	pol := Policy{
		ActiveProfiles: ProfilePrivate | ProfilePublic,
		Profiles: map[int]ProfileState{
			ProfilePrivate: {Enabled: true},
			ProfilePublic:  {Enabled: false},
		},
	}
	got := Analyze([]Listener{listener("TCP", "0.0.0.0", 445)}, pol, nil, true)[0]
	if got.Verdict != VerdictOpen || got.Profile != "公用" {
		t.Errorf("got %s on %s", got.Verdict, got.Profile)
	}
}
