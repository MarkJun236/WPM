package core

import (
	"strconv"
	"strings"
)

// AllProfiles is the profile mask of a rule with no Profile field.
const AllProfiles = 0x7fffffff

// ParseRawRule parses a firewall rule as Windows stores it in the registry:
//
//	v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|App=...|
//
// The registry form is used instead of the COM API because it carries
// every condition, including ones COM does not expose (TTK, AppPkgId).
// Name is returned unresolved (it may be a resource reference) and App
// with environment variables unexpanded. ok is false for malformed input.
func ParseRawRule(id, store, raw string) (r Rule, ok bool) {
	parts := strings.Split(raw, "|")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "v") {
		return r, false
	}
	r = Rule{ID: id, Store: store, Raw: raw, Protocol: ProtoAny}
	var lports, laddrs, raddrs []string
	hasAction, hasOwner := false, false

	for _, p := range parts[1:] {
		k, v, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		switch {
		case k == "Action":
			hasAction = true
			switch strings.ToLower(v) {
			case "allow":
				r.Allow = true
			case "block":
			default: // e.g. ByPass: allow, but only for authenticated peers
				r.Allow = true
				r.Hidden = append(r.Hidden, "Action="+v)
			}
		case k == "Active":
			r.Enabled = strings.EqualFold(v, "TRUE")
		case k == "Dir":
			r.Inbound = strings.EqualFold(v, "In")
		case k == "Protocol":
			n, err := strconv.Atoi(v)
			if err != nil {
				return r, false
			}
			r.Protocol = n
		case k == "Profile":
			switch strings.ToLower(v) {
			case "domain":
				r.Profiles |= ProfileDomain
			case "private":
				r.Profiles |= ProfilePrivate
			case "public":
				r.Profiles |= ProfilePublic
			}
		case k == "App":
			r.App = v
		case k == "Svc":
			r.Service = v
		case k == "Name":
			r.Name = v
		case k == "EmbedCtxt":
			r.Group = v
		case k == "AppPkgId":
			r.PackageScoped = true
		case k == "LUOwn":
			hasOwner = true
		case strings.HasPrefix(k, "TTK"):
			r.TrustTuple = v
		case strings.HasPrefix(k, "LPort"): // LPort, or LPort2_10 etc. for keywords
			lports = append(lports, v)
		case strings.HasPrefix(k, "LA"): // LA4, LA6, keyword variants
			laddrs = append(laddrs, v)
		case strings.HasPrefix(k, "RA"): // RA4, RA6, RA42/RA62 keywords
			raddrs = append(raddrs, v)
		case k == "Desc", k == "Platform", k == "Platform2", k == "Edge", k == "Defer":
			// Metadata, OS-version applicability and NAT edge traversal:
			// none of these narrow which sockets the rule applies to.
		default:
			// RPort*, IF, IFType, LUAuth, RUAuth, RMAuth, Security, ICMP*,
			// and anything newer than this parser.
			r.Hidden = append(r.Hidden, k)
		}
	}
	if !hasAction {
		return r, false
	}
	if hasOwner && !r.PackageScoped {
		r.Hidden = append(r.Hidden, "LUOwn")
	}
	if r.Profiles == 0 {
		r.Profiles = AllProfiles
	}
	r.LocalPorts = strings.Join(lports, ",")
	r.LocalAddrs = strings.Join(laddrs, ",")
	r.RemoteAddrs = strings.Join(raddrs, ",")
	return r, true
}
