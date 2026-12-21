//go:build windows

package winfw

import (
	"fmt"
	"runtime"
	"strconv"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"

	"wpm/internal/core"
)

// Group is the firewall rule group of every rule this tool creates.
const Group = "WPM"

// RuleSpec describes an inbound rule to create.
type RuleSpec struct {
	Name   string `json:"name"`
	Desc   string `json:"desc"`
	Proto  int    `json:"-"` // core.ProtoTCP or core.ProtoUDP
	Port   uint16 `json:"port"`
	Remote string `json:"remote"` // RemoteAddresses
	Allow  bool   `json:"allow"`
}

// withPolicy runs fn with the firewall policy object on a COM thread.
func withPolicy(fn func(policy *ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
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
	return fn(policy)
}

// ReplaceRules removes the named rules, then adds the given ones in order.
// It stops at the first failure; the caller decides how to recover.
func ReplaceRules(remove []string, add []RuleSpec) error {
	return withPolicy(func(policy *ole.IDispatch) error {
		rulesV, err := oleutil.GetProperty(policy, "Rules")
		if err != nil {
			return fmt.Errorf("读取防火墙规则集合失败: %w", err)
		}
		rules := rulesV.ToIDispatch()
		defer rules.Release()

		for _, name := range remove {
			// Remove deletes one rule per call; names can repeat.
			for range 4 {
				if _, err := oleutil.CallMethod(rules, "Remove", name); err != nil {
					return fmt.Errorf("删除规则 %s 失败: %w", name, err)
				}
			}
		}
		for _, spec := range add {
			if err := addRule(rules, spec); err != nil {
				return fmt.Errorf("创建规则 %s 失败: %w", spec.Name, err)
			}
		}
		return nil
	})
}

func addRule(rules *ole.IDispatch, spec RuleSpec) error {
	unk, err := oleutil.CreateObject("HNetCfg.FWRule")
	if err != nil {
		return err
	}
	defer unk.Release()
	rule, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return err
	}
	defer rule.Release()

	action := int32(0) // NET_FW_ACTION_BLOCK
	if spec.Allow {
		action = actionAllow
	}
	// Protocol must be set before LocalPorts.
	props := []struct {
		name  string
		value interface{}
	}{
		{"Name", spec.Name},
		{"Description", spec.Desc},
		{"Grouping", Group},
		{"Protocol", int32(spec.Proto)},
		{"LocalPorts", strconv.Itoa(int(spec.Port))},
		{"RemoteAddresses", spec.Remote},
		{"Direction", int32(1)}, // NET_FW_RULE_DIR_IN
		{"Action", action},
		{"Profiles", int32(core.AllProfiles)},
		{"Enabled", true},
	}
	for _, p := range props {
		if _, err := oleutil.PutProperty(rule, p.name, p.value); err != nil {
			return fmt.Errorf("设置 %s: %w", p.name, describe(err))
		}
	}
	_, err = oleutil.CallMethod(rules, "Add", rule)
	return err
}

// ProbeRemote reports, for each candidate RemoteAddresses value, whether
// the firewall accepts it. It sets the property on a scratch rule object
// that is never added to the policy, so nothing on the machine changes.
func ProbeRemote(candidates []string) ([]error, error) {
	results := make([]error, len(candidates))
	err := withPolicy(func(*ole.IDispatch) error {
		for i, c := range candidates {
			unk, err := oleutil.CreateObject("HNetCfg.FWRule")
			if err != nil {
				return err
			}
			rule, err := unk.QueryInterface(ole.IID_IDispatch)
			if err != nil {
				unk.Release()
				return err
			}
			if _, err := oleutil.PutProperty(rule, "Protocol", int32(core.ProtoTCP)); err != nil {
				results[i] = err
			} else if _, err := oleutil.PutProperty(rule, "RemoteAddresses", c); err != nil {
				results[i] = describe(err)
			}
			rule.Release()
			unk.Release()
		}
		return nil
	})
	return results, err
}

// describe adds the COM exception details go-ole leaves out of Error().
func describe(err error) error {
	if oe, ok := err.(*ole.OleError); ok && oe.SubError() != nil {
		return fmt.Errorf("%s [code=0x%08x detail=%+v]", oe.Error(), uint32(oe.Code()), oe.SubError())
	}
	return err
}

// SetFirewallEnabled turns the firewall on or off for the given profiles.
func SetFirewallEnabled(profiles []int, on bool) error {
	if len(profiles) == 0 {
		return nil
	}
	return withPolicy(func(policy *ole.IDispatch) error {
		for _, p := range profiles {
			if _, err := oleutil.PutProperty(policy, "FirewallEnabled", int32(p), on); err != nil {
				return fmt.Errorf("设置%s防火墙状态失败: %w", core.ProfileName(p), err)
			}
		}
		return nil
	})
}
