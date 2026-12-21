//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"wpm/internal/engine"
)

// confirmWindow is how long an applied whitelist waits for the user to
// confirm before it is rolled back.
const confirmWindow = 120 * time.Second

// App is the object bound to the frontend. Its exported methods are
// callable from JavaScript as window.go.main.App.<Method>.
type App struct {
	mu sync.Mutex
	// pending is an applied whitelist awaiting confirmation. The countdown
	// runs here rather than in the page, so a rollback still happens if
	// the window freezes or the remote session drops.
	pending  *engine.Change
	deadline time.Time
	timer    *time.Timer
	notice   string // outcome of an automatic rollback, shown once
}

// Info describes the running program.
type Info struct {
	Build    string `json:"build"`
	Elevated bool   `json:"elevated"`
}

func (a *App) Info() Info {
	return Info{Build: build, Elevated: engine.IsElevated()}
}

// Scan lists ports and their exposure. Read-only.
func (a *App) Scan() (engine.Report, error) {
	return engine.Scan(false)
}

// PlanWhitelist previews a whitelist without changing anything.
func (a *App) PlanWhitelist(proto string, port int, from string) (engine.Plan, error) {
	t, err := target(proto, port)
	if err != nil {
		return engine.Plan{}, err
	}
	return engine.Prepare(t, from)
}

// ApplyResult tells the page what happened after applying.
type ApplyResult struct {
	// Effective is false when the rules were written but the firewall is
	// off, so there is nothing to confirm.
	Effective bool `json:"effective"`
	Seconds   int  `json:"seconds"` // confirmation window when effective
}

// ApplyWhitelist writes a whitelist. When it takes effect it stays pending
// until ConfirmPending, and is rolled back if that does not come in time.
func (a *App) ApplyWhitelist(proto string, port int, from string, enableFirewall, force bool) (ApplyResult, error) {
	t, err := target(proto, port)
	if err != nil {
		return ApplyResult{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		return ApplyResult{}, errors.New("还有一项修改在等待确认,请先保留或回滚它")
	}
	plan, err := engine.Prepare(t, from)
	if err != nil {
		return ApplyResult{}, err
	}
	if plan.Outside > 0 && !force {
		return ApplyResult{}, errors.New("有当前连接不在白名单内;确认要断开它们请勾选对应选项")
	}
	change, err := engine.Apply(plan, enableFirewall)
	if err != nil {
		return ApplyResult{}, err
	}
	if !change.Effective {
		return ApplyResult{}, nil
	}
	a.pending = change
	a.deadline = time.Now().Add(confirmWindow)
	a.timer = time.AfterFunc(confirmWindow, func() { a.expire(change) })
	return ApplyResult{Effective: true, Seconds: int(confirmWindow / time.Second)}, nil
}

// expire rolls back a change nobody confirmed.
func (a *App) expire(change *engine.Change) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != change {
		return // confirmed or rolled back in the meantime
	}
	a.pending = nil
	if err := change.Rollback(); err != nil {
		a.notice = fmt.Sprintf("%s 的白名单超时未确认,但回滚不完整: %v", change.Target, err)
		return
	}
	a.notice = fmt.Sprintf("%s 的白名单超时未确认,已自动回滚。", change.Target)
}

// PendingState is polled by the page.
type PendingState struct {
	Active    bool   `json:"active"`
	Target    string `json:"target"`
	Remaining int    `json:"remaining"` // seconds
	Notice    string `json:"notice"`
}

func (a *App) Pending() PendingState {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := PendingState{Notice: a.notice}
	a.notice = ""
	if a.pending != nil {
		s.Active = true
		s.Target = a.pending.Target.String()
		s.Remaining = max(0, int(time.Until(a.deadline).Seconds()))
	}
	return s
}

// ConfirmPending keeps the pending whitelist.
func (a *App) ConfirmPending() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return errors.New("没有等待确认的修改(可能已超时回滚)")
	}
	a.timer.Stop()
	a.pending = nil
	return nil
}

// RollbackPending undoes the pending whitelist now.
func (a *App) RollbackPending() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return errors.New("没有等待确认的修改(可能已超时回滚)")
	}
	a.timer.Stop()
	change := a.pending
	a.pending = nil
	return change.Rollback()
}

// RemoveWhitelist deletes the WPM rules of a port.
func (a *App) RemoveWhitelist(proto string, port int) error {
	t, err := target(proto, port)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		return errors.New("还有一项修改在等待确认,请先保留或回滚它")
	}
	_, err = engine.Remove(t)
	return err
}

// beforeClose undoes an unconfirmed change rather than leaving it applied
// with nobody watching. Returning false lets the window close.
func (a *App) beforeClose(context.Context) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		a.timer.Stop()
		a.pending.Rollback()
		a.pending = nil
	}
	return false
}

func target(proto string, port int) (engine.Target, error) {
	if port < 0 {
		port = 0
	}
	return engine.ParseTarget(uint(port), proto)
}
