// Package core holds the platform-independent model and the exposure
// analysis. Nothing here touches Windows APIs, so it is testable anywhere.
package core

import "net/netip"

// Firewall profile bits (NET_FW_PROFILE_TYPE2).
const (
	ProfileDomain  = 1
	ProfilePrivate = 2
	ProfilePublic  = 4
)

// Protocol numbers used by firewall rules.
const (
	ProtoTCP = 6
	ProtoUDP = 17
	ProtoAny = 256
)

// Listener is one bound TCP listening socket or UDP socket.
type Listener struct {
	Proto    string     `json:"proto"` // "TCP" or "UDP"
	Addr     netip.Addr `json:"addr"`
	Port     uint16     `json:"port"`
	PID      uint32     `json:"pid"`
	Process  string     `json:"process"`            // exe name, "" if unknown
	Path     string     `json:"path,omitempty"`     // full image path, "" if unknown
	Services []string   `json:"services,omitempty"` // Windows services hosted in this PID
}

// Rule is one Windows Firewall rule, reduced to what the analysis needs.
type Rule struct {
	Name          string `json:"name"`
	Group         string `json:"group,omitempty"`
	App           string `json:"app,omitempty"`     // program path, env vars expanded
	Service       string `json:"service,omitempty"` // service short name, or "*"
	Protocol      int    `json:"protocol"`
	LocalPorts    string `json:"localPorts,omitempty"`
	LocalAddrs    string `json:"localAddrs,omitempty"`
	RemoteAddrs   string `json:"remoteAddrs,omitempty"`
	Profiles      int    `json:"profiles"`
	Allow         bool   `json:"allow"`
	Enabled       bool   `json:"enabled"`
	Inbound       bool   `json:"inbound"`
	PackageScoped bool   `json:"packageScoped,omitempty"` // bound to an app package (UWP)

	ID    string `json:"id,omitempty"`    // registry value name
	Store string `json:"store,omitempty"` // "local" or "policy" (group policy)
	Raw   string `json:"raw,omitempty"`   // rule exactly as stored

	// TrustTuple is the rule's trust tuple keyword (TTK). Such a rule only
	// applies to traffic the system tags with that keyword (Wi-Fi Direct,
	// UPnP, ...), never to an ordinary listening socket.
	TrustTuple string `json:"trustTuple,omitempty"`
	// Hidden lists the rule's conditions the analysis does not evaluate
	// (user/machine authorization, interface, remote port, ...). A rule
	// with any of them is never treated as a definite match.
	Hidden []string `json:"hidden,omitempty"`
}

// hasHiddenConditions reports whether the rule depends on something the
// analysis cannot check.
func (r Rule) hasHiddenConditions() bool {
	return len(r.Hidden) > 0
}

// ProfileState is the firewall state of one profile.
type ProfileState struct {
	Enabled             bool `json:"enabled"`
	DefaultInboundAllow bool `json:"defaultInboundAllow"`
	BlockAllInbound     bool `json:"blockAllInbound"`
}

// Policy is the machine-wide firewall state.
type Policy struct {
	ActiveProfiles int                  `json:"activeProfiles"`
	Profiles       map[int]ProfileState `json:"profiles"`
	// ModifyState is NET_FW_MODIFY_STATE: 0 = local changes take effect,
	// 1 = overridden by group policy, 2 = all inbound blocked.
	ModifyState int `json:"modifyState"`
}

// ProfileName returns the Chinese display name of a single profile bit.
func ProfileName(p int) string {
	switch p {
	case ProfileDomain:
		return "域"
	case ProfilePrivate:
		return "专用"
	case ProfilePublic:
		return "公用"
	}
	return "未知"
}
