//go:build windows

// Package engine is the operations layer shared by the command line and
// the desktop app: scanning, and applying or removing port whitelists.
package engine

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"

	"wpm/internal/core"
	"wpm/internal/winfw"
	"wpm/internal/winports"
)

// Managed is a port that currently has a WPM whitelist.
type Managed struct {
	Proto string `json:"proto"`
	Port  uint16 `json:"port"`
	From  string `json:"from"` // whitelisted sources, comma-separated
}

// Report is the result of a scan.
type Report struct {
	Elevated         bool        `json:"elevated"`
	Policy           core.Policy `json:"policy"`
	ServicesKnown    bool        `json:"servicesKnown"`
	InboundRuleCount int         `json:"inboundRuleCount"`
	// Enabled inbound rules left out of the analysis because they cannot
	// apply to an ordinary listening socket.
	IgnoredPackage int            `json:"ignoredPackageRules"`
	IgnoredTTK     int            `json:"ignoredTrustTupleRules"`
	Warnings       []string       `json:"warnings,omitempty"`
	Findings       []core.Finding `json:"findings"`
	Managed        []Managed      `json:"managed"`
	Rules          []core.Rule    `json:"rules,omitempty"`
}

// IsElevated reports whether the process runs with administrator rights.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Scan lists listeners and evaluates them against the firewall. It reads
// only. withRules includes every inbound rule in the report.
func Scan(withRules bool) (Report, error) {
	ports, err := winports.List()
	if err != nil {
		return Report{}, err
	}
	fw, err := winfw.Read()
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		Elevated:         IsElevated(),
		Policy:           fw.Policy,
		ServicesKnown:    ports.ServicesKnown,
		InboundRuleCount: len(fw.Rules),
		Warnings:         append(ports.Warnings, fw.Warnings...),
		Findings:         core.Analyze(ports.Listeners, fw.Policy, fw.Rules, ports.ServicesKnown),
		Managed:          []Managed{},
	}
	for _, r := range fw.Rules {
		switch {
		case !r.Enabled:
		case r.PackageScoped:
			rep.IgnoredPackage++
		case r.TrustTuple != "":
			rep.IgnoredTTK++
		}
		// Our allow rule is named WPM-<PROTO>-<port>-allow.
		parts := strings.Split(r.Name, "-")
		if len(parts) == 4 && parts[0] == "WPM" && parts[3] == "allow" {
			if port, err := strconv.ParseUint(parts[2], 10, 16); err == nil {
				rep.Managed = append(rep.Managed, Managed{
					Proto: parts[1], Port: uint16(port), From: core.DisplayRemote(r.RemoteAddrs),
				})
			}
		}
	}
	if withRules {
		rep.Rules = fw.Rules
	}
	return rep, nil
}

// Target is the port a whitelist applies to.
type Target struct {
	Proto     int    `json:"-"`
	ProtoName string `json:"proto"`
	Port      uint16 `json:"port"`
}

func (t Target) AllowName() string { return fmt.Sprintf("WPM-%s-%d-allow", t.ProtoName, t.Port) }
func (t Target) BlockName() string { return fmt.Sprintf("WPM-%s-%d-block", t.ProtoName, t.Port) }
func (t Target) String() string    { return fmt.Sprintf("%s %d", t.ProtoName, t.Port) }

// ParseTarget validates a port and protocol name.
func ParseTarget(port uint, proto string) (Target, error) {
	if port == 0 || port > 65535 {
		return Target{}, errors.New("端口必须在 1-65535 之间")
	}
	t := Target{Port: uint16(port)}
	switch strings.ToLower(proto) {
	case "tcp":
		t.Proto, t.ProtoName = core.ProtoTCP, "TCP"
	case "udp":
		t.Proto, t.ProtoName = core.ProtoUDP, "UDP"
	default:
		return Target{}, errors.New("协议只能是 tcp 或 udp")
	}
	return t, nil
}

// Peer is a remote address currently connected to the target port.
type Peer struct {
	Addr    string `json:"addr"`
	Allowed bool   `json:"allowed"` // inside the proposed whitelist
}

// Plan is what applying a whitelist would do. Preparing one changes nothing.
type Plan struct {
	Target Target           `json:"target"`
	Specs  []winfw.RuleSpec `json:"specs"` // rules to create, allow first
	// Replaces is how many existing WPM rules for the port get replaced.
	Replaces int `json:"replaces"`
	// OffProfiles names the active profiles whose firewall is off. While
	// any is off the rules have no effect.
	OffProfiles []string `json:"offProfiles"`
	Peers       []Peer   `json:"peers"`
	PeerWarning string   `json:"peerWarning,omitempty"`
	// Outside counts current peers the whitelist would cut off.
	Outside     int  `json:"outside"`
	GroupPolicy bool `json:"groupPolicy"` // local rules may be overridden

	old         []winfw.RuleSpec
	offProfiles []int
}

func existingSpecs(rules []core.Rule, t Target) []winfw.RuleSpec {
	var out []winfw.RuleSpec
	for _, r := range rules {
		if r.Name == t.AllowName() || r.Name == t.BlockName() {
			out = append(out, winfw.RuleSpec{
				Name: r.Name, Desc: "WPM 端口白名单", Proto: t.Proto, Port: t.Port,
				Remote: r.RemoteAddrs, Allow: r.Allow,
			})
		}
	}
	return out
}

// Prepare works out the rules for a whitelist and checks who is connected.
func Prepare(t Target, from string) (Plan, error) {
	wl, err := core.ParseWhitelist(from)
	if err != nil {
		return Plan{}, err
	}
	fw, err := winfw.Read()
	if err != nil {
		return Plan{}, err
	}
	p := Plan{
		Target: t,
		Specs: []winfw.RuleSpec{
			// Allow first, so there is no moment with only the block rule.
			{Name: t.AllowName(), Desc: "WPM 端口白名单: 允许名单内的来源", Proto: t.Proto, Port: t.Port, Remote: wl.AllowSpec(), Allow: true},
			{Name: t.BlockName(), Desc: "WPM 端口白名单: 阻止名单外的所有来源", Proto: t.Proto, Port: t.Port, Remote: wl.BlockSpec(), Allow: false},
		},
		old:         existingSpecs(fw.Rules, t),
		OffProfiles: []string{},
		Peers:       []Peer{},
		GroupPolicy: fw.Policy.ModifyState == 1,
	}
	p.Replaces = len(p.old)
	for _, prof := range []int{core.ProfileDomain, core.ProfilePrivate, core.ProfilePublic} {
		if fw.Policy.ActiveProfiles&prof != 0 && !fw.Policy.Profiles[prof].Enabled {
			p.offProfiles = append(p.offProfiles, prof)
			p.OffProfiles = append(p.OffProfiles, core.ProfileName(prof))
		}
	}
	if t.Proto == core.ProtoTCP {
		peers, err := winports.Peers(t.Port)
		if err != nil {
			p.PeerWarning = fmt.Sprintf("无法读取当前连接,未做连接检查: %v", err)
		}
		for _, a := range peers {
			ok := wl.Contains(a)
			if !ok {
				p.Outside++
			}
			p.Peers = append(p.Peers, Peer{Addr: a.String(), Allowed: ok})
		}
	}
	return p, nil
}

// Change is an applied whitelist that can still be rolled back.
type Change struct {
	Target Target
	// Effective is false when the rules were written but the firewall is
	// still off, so nothing is being filtered.
	Effective bool

	names   []string
	old     []winfw.RuleSpec
	enabled []int
}

// Apply writes the plan's rules and, if asked, turns on the firewall for
// the active profiles that have it off. On failure it rolls back before
// returning.
func Apply(p Plan, enableFirewall bool) (*Change, error) {
	c := &Change{
		Target: p.Target,
		names:  []string{p.Target.AllowName(), p.Target.BlockName()},
		old:    p.old,
	}
	if err := winfw.ReplaceRules(c.names, p.Specs); err != nil {
		return nil, failed(err, c.Rollback())
	}
	if enableFirewall && len(p.offProfiles) > 0 {
		c.enabled = p.offProfiles
		if err := winfw.SetFirewallEnabled(p.offProfiles, true); err != nil {
			return nil, failed(err, c.Rollback())
		}
	}
	c.Effective = len(p.offProfiles) == 0 || enableFirewall
	return c, nil
}

func failed(err, rollbackErr error) error {
	if rollbackErr != nil {
		return fmt.Errorf("%w;并且回滚不完整: %v。请在“高级安全 Windows 防火墙”里检查分组 %s 的入站规则", err, rollbackErr, winfw.Group)
	}
	return fmt.Errorf("%w(已回滚,未做任何修改)", err)
}

// Rollback restores the rules and firewall state from before Apply.
func (c *Change) Rollback() error {
	return errors.Join(
		winfw.SetFirewallEnabled(c.enabled, false),
		winfw.ReplaceRules(c.names, c.old),
	)
}

// Remove deletes the WPM rules of a port and returns how many there were.
func Remove(t Target) (int, error) {
	fw, err := winfw.Read()
	if err != nil {
		return 0, err
	}
	n := len(existingSpecs(fw.Rules, t))
	if n == 0 {
		return 0, nil
	}
	return n, winfw.ReplaceRules([]string{t.AllowName(), t.BlockName()}, nil)
}

// Count returns how many WPM rules a port has, without changing anything.
func Count(t Target) (int, error) {
	fw, err := winfw.Read()
	if err != nil {
		return 0, err
	}
	return len(existingSpecs(fw.Rules, t)), nil
}
