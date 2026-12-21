//go:build windows

// Package winfw reads Windows Firewall state and rules. It never modifies
// anything.
//
// Profile state comes from the HNetCfg.FwPolicy2 COM API. Rules are read
// from the registry instead: the COM rule objects omit conditions such as
// trust tuple keywords, which made system rules look far broader than
// they are.
package winfw

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"wpm/internal/core"
)

const actionAllow = 1 // NET_FW_ACTION_ALLOW

// Rule stores, in the order the report lists them.
var ruleStores = []struct{ name, path string }{
	{"local", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`},
	{"policy", `SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`},
}

// Result is everything Read gathers.
type Result struct {
	Policy   core.Policy
	Rules    []core.Rule // inbound rules only
	Warnings []string
}

// Read returns the firewall policy and every inbound rule.
func Read() (Result, error) {
	var res Result
	if err := readPolicy(&res); err != nil {
		return res, err
	}
	readRules(&res)
	return res, nil
}

func readPolicy(res *Result) error {
	// COM objects are bound to the thread that created them.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
		// S_FALSE (1) only means COM was already initialised on this thread.
		if oe, ok := err.(*ole.OleError); !ok || oe.Code() != 1 {
			return fmt.Errorf("初始化 COM 失败: %w", err)
		}
	}
	defer ole.CoUninitialize()

	unk, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return fmt.Errorf("创建防火墙策略对象失败: %w", err)
	}
	defer unk.Release()
	policy, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return fmt.Errorf("获取防火墙策略接口失败: %w", err)
	}
	defer policy.Release()

	res.Policy.Profiles = map[int]core.ProfileState{}
	if v, err := prop(policy, "CurrentProfileTypes"); err == nil {
		res.Policy.ActiveProfiles = toInt(v)
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("读取当前网络配置文件失败: %v", err))
	}
	if v, err := prop(policy, "LocalPolicyModifyState"); err == nil {
		res.Policy.ModifyState = toInt(v)
	}
	for _, p := range []int{core.ProfileDomain, core.ProfilePrivate, core.ProfilePublic} {
		var st core.ProfileState
		enabled, err := prop(policy, "FirewallEnabled", int32(p))
		if err != nil {
			return fmt.Errorf("读取%s配置文件的防火墙状态失败: %w", core.ProfileName(p), err)
		}
		st.Enabled = toBool(enabled)
		if v, err := prop(policy, "DefaultInboundAction", int32(p)); err == nil {
			st.DefaultInboundAllow = toInt(v) == actionAllow
		}
		if v, err := prop(policy, "BlockAllInboundTraffic", int32(p)); err == nil {
			st.BlockAllInbound = toBool(v)
		}
		res.Policy.Profiles[p] = st
	}
	return nil
}

func readRules(res *Result) {
	malformed := 0
	for i, store := range ruleStores {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, store.path, registry.QUERY_VALUE)
		if err != nil {
			// The group policy store only exists when policy sets rules.
			if i == 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("读取本地防火墙规则失败: %v", err))
			}
			continue
		}
		names, err := k.ReadValueNames(-1)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("枚举%s规则失败: %v", store.name, err))
		}
		sort.Strings(names)
		for _, id := range names {
			raw, _, err := k.GetStringValue(id)
			if err != nil {
				malformed++
				continue
			}
			r, ok := core.ParseRawRule(id, store.name, raw)
			if !ok {
				malformed++
				continue
			}
			if !r.Inbound {
				continue
			}
			if r.App != "" {
				if expanded, err := registry.ExpandString(r.App); err == nil {
					r.App = expanded
				}
			}
			// App-package rules never apply to the listeners we analyse and
			// their names are slow to resolve, so leave those as stored.
			if !r.PackageScoped {
				r.Name = resolveString(r.Name)
			}
			res.Rules = append(res.Rules, r)
		}
		k.Close()
	}
	if malformed > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("有 %d 条规则无法解析,已跳过", malformed))
	}
}

var (
	procLoadIndirect = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHLoadIndirectString")
	stringCache      = map[string]string{}
)

// resolveString turns a resource reference such as "@FirewallAPI.dll,-28775"
// into its localized text. Anything else is returned unchanged.
func resolveString(s string) string {
	if !strings.HasPrefix(s, "@") {
		return s
	}
	if v, ok := stringCache[s]; ok {
		return v
	}
	out := s
	if src, err := windows.UTF16PtrFromString(s); err == nil {
		buf := make([]uint16, 1024)
		hr, _, _ := procLoadIndirect.Call(
			uintptr(unsafe.Pointer(src)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0,
		)
		if hr == 0 {
			out = windows.UTF16ToString(buf)
		}
	}
	stringCache[s] = out
	return out
}

// prop reads a COM property and returns it as a plain Go value.
func prop(d *ole.IDispatch, name string, params ...interface{}) (interface{}, error) {
	v, err := oleutil.GetProperty(d, name, params...)
	if err != nil {
		return nil, err
	}
	defer v.Clear()
	return v.Value(), nil
}

func toInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int8:
		return int(n)
	case int16:
		return int(n)
	case int32:
		return int(n)
	case int64:
		return int(n)
	case uint8:
		return int(n)
	case uint16:
		return int(n)
	case uint32:
		return int(n)
	case uint64:
		return int(n)
	}
	return 0
}

func toBool(v interface{}) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return toInt(v) != 0
}
