package core

import (
	"net/netip"
	"testing"
)

// Rule strings taken from a real Windows machine.
const (
	rawWFDTCP  = `v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=System|Name=@wlansvc.dll,-37378|Desc=@wlansvc.dll,-37890|EmbedCtxt=@wlansvc.dll,-36865|TTK2_27=WFDKmDriver|`
	rawUPnP    = `v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=System|Name=@FirewallAPI.dll,-32762|Desc=@FirewallAPI.dll,-32764|EmbedCtxt=@FirewallAPI.dll,-32752|TTK2_27=UPnP|`
	rawIPHTTPS = `v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort2_10=IPTLSIn|LPort2_10=IPHTTPSIn|App=System|Name=@FirewallAPI.dll,-25426|Desc=@FirewallAPI.dll,-25428|EmbedCtxt=@FirewallAPI.dll,-25000|`
	rawEdge    = `v2.30|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|Name=Microsoft Edge|Desc=Microsoft Edge|LUOwn=S-1-5-21-1-2-3-500|AppPkgId=S-1-15-2-1-2-3|EmbedCtxt=Microsoft Edge|Platform=2:6:2|Platform2=GTEQ|`
	rawRDP     = `v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RA4=203.0.113.5|RA4=10.0.0.0/255.0.0.0|RA42=LocalSubnet|Name=RDP whitelist|`
	rawAuth    = `v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|App=System|Name=x|RUAuth=O:LSD:(A;;CC;;;AU)|`
)

func mustParse(t *testing.T, raw string) Rule {
	t.Helper()
	r, ok := ParseRawRule("id", "local", raw)
	if !ok {
		t.Fatalf("parse failed: %s", raw)
	}
	return r
}

func TestParseRawRule(t *testing.T) {
	r := mustParse(t, rawWFDTCP)
	if !r.Allow || !r.Enabled || !r.Inbound || r.Protocol != ProtoTCP || r.App != "System" ||
		r.TrustTuple != "WFDKmDriver" || r.Profiles != AllProfiles || len(r.Hidden) != 0 {
		t.Errorf("WFD rule parsed wrong: %+v", r)
	}
	if r := mustParse(t, rawUPnP); r.Profiles != ProfilePublic || r.TrustTuple != "UPnP" {
		t.Errorf("UPnP rule parsed wrong: %+v", r)
	}
	if r := mustParse(t, rawIPHTTPS); r.LocalPorts != "IPTLSIn,IPHTTPSIn" {
		t.Errorf("IPHTTPS ports = %q", r.LocalPorts)
	}
	r = mustParse(t, rawEdge)
	if !r.PackageScoped || r.Protocol != ProtoAny || r.Profiles != ProfileDomain|ProfilePrivate || len(r.Hidden) != 0 {
		t.Errorf("package rule parsed wrong: %+v", r)
	}
	r = mustParse(t, rawRDP)
	if r.LocalPorts != "3389" || r.RemoteAddrs != "203.0.113.5,10.0.0.0/255.0.0.0,LocalSubnet" {
		t.Errorf("RDP rule parsed wrong: %+v", r)
	}
	if r := mustParse(t, rawAuth); len(r.Hidden) != 1 || r.Hidden[0] != "RUAuth" {
		t.Errorf("auth rule hidden = %v", r.Hidden)
	}
	for _, bad := range []string{"", "garbage", "v2.30|Active=TRUE|", "v2.30|Action=Allow|Protocol=x|"} {
		if _, ok := ParseRawRule("id", "local", bad); ok {
			t.Errorf("should reject %q", bad)
		}
	}
}

// The scenario from the test machine: SMB owned by System, firewall on,
// and only the system's Wi-Fi Direct / UPnP / IP-HTTPS rules present.
func TestRawRulesDoNotOpenSMB(t *testing.T) {
	var rules []Rule
	for _, raw := range []string{rawWFDTCP, rawUPnP, rawIPHTTPS, rawEdge} {
		rules = append(rules, mustParse(t, raw))
	}
	pol := Policy{ActiveProfiles: ProfilePublic, Profiles: map[int]ProfileState{ProfilePublic: {Enabled: true}}}
	smb := Listener{Proto: "TCP", Addr: netip.MustParseAddr("0.0.0.0"), Port: 445, PID: 4, Process: "System", Path: "System"}
	got := Analyze([]Listener{smb}, pol, rules, true)[0]
	if got.Verdict != VerdictBlocked || got.Uncertain {
		t.Errorf("SMB: verdict=%s uncertain=%v hits=%v", got.Verdict, got.Uncertain, got.Hits)
	}

	rdp := Listener{Proto: "TCP", Addr: netip.MustParseAddr("0.0.0.0"), Port: 3389, PID: 9, Path: `C:\Windows\System32\svchost.exe`}
	got = Analyze([]Listener{rdp}, pol, append(rules, mustParse(t, rawRDP)), true)[0]
	if got.Verdict != VerdictRestricted || got.Uncertain || len(got.AllowedRemotes) != 3 {
		t.Errorf("RDP: verdict=%s uncertain=%v allowed=%v", got.Verdict, got.Uncertain, got.AllowedRemotes)
	}

	authOnly := Analyze([]Listener{smb}, pol, []Rule{mustParse(t, rawAuth)}, true)[0]
	if authOnly.Verdict != VerdictOpen || !authOnly.Uncertain {
		t.Errorf("auth rule: verdict=%s uncertain=%v", authOnly.Verdict, authOnly.Uncertain)
	}
}
