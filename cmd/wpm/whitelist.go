//go:build windows

package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"wpm/internal/engine"
	"wpm/internal/winfw"
)

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "错误:", err)
	return 1
}

// runAllow restricts a port to a whitelist of remote addresses.
func runAllow(args []string) int {
	fs := flag.NewFlagSet("allow", flag.ContinueOnError)
	port := fs.Uint("port", 0, "要限制的本地端口")
	proto := fs.String("proto", "tcp", "协议: tcp 或 udp")
	from := fs.String("from", "", "允许的来源,逗号分隔: 单个 IP、CIDR 网段或起止范围")
	apply := fs.Bool("apply", false, "真正写入防火墙(不加此项只预演)")
	enableFW := fs.Bool("enable-firewall", false, "同时启用当前生效配置文件的防火墙")
	timeout := fs.Int("timeout", 120, "等待确认的秒数,超时自动回滚")
	force := fs.Bool("force", false, "即使当前有连接来自白名单之外也继续")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	t, err := engine.ParseTarget(*port, *proto)
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 2
	}
	if *timeout < 30 {
		*timeout = 30
	}
	plan, err := engine.Prepare(t, *from)
	if err != nil {
		return fail(err)
	}

	fmt.Printf("WPM 端口白名单 (版本 %s)\n\n", build)
	fmt.Printf("目标: %s\n", t)
	fmt.Printf("将创建 2 条入站规则(分组 %s):\n", winfw.Group)
	for _, s := range plan.Specs {
		action := "阻止"
		if s.Allow {
			action = "允许"
		}
		fmt.Printf("  %s  [%s]  来源: %s\n", s.Name, action, s.Remote)
	}
	if plan.Replaces > 0 {
		fmt.Printf("该端口已有 %d 条 WPM 规则,将被替换。\n", plan.Replaces)
	}
	if plan.GroupPolicy {
		fmt.Println("注意: 防火墙受组策略管理,本地规则可能不生效。")
	}
	if len(plan.OffProfiles) > 0 {
		names := strings.Join(plan.OffProfiles, "、")
		if *enableFW {
			fmt.Printf("将启用防火墙: %s。启用后所有端口都按现有规则过滤,不只是 %d。\n", names, t.Port)
		} else {
			fmt.Printf("注意: %s防火墙当前关闭,规则写入后不会生效。要一并启用请加 -enable-firewall。\n", names)
		}
	}
	if plan.PeerWarning != "" {
		fmt.Println("警告:", plan.PeerWarning)
	}
	if len(plan.Peers) > 0 {
		fmt.Printf("当前连到 %s 的来源:\n", t)
	}
	for _, p := range plan.Peers {
		mark := "在白名单内"
		if !p.Allowed {
			mark = "不在白名单内,生效后会被断开"
		}
		fmt.Printf("  %s  %s\n", p.Addr, mark)
	}
	// Refuse to cut off whoever is connected right now.
	if plan.Outside > 0 && !*force {
		fmt.Println("\n已中止: 有当前连接不在白名单内。请把它加进 -from,或确认无误后加 -force。")
		return 1
	}

	if !*apply {
		fmt.Println("\n以上是预演,没有做任何修改。确认无误后加 -apply 执行。")
		return 0
	}
	if !engine.IsElevated() {
		fmt.Fprintln(os.Stderr, "\n错误: 修改防火墙需要以管理员身份运行。")
		return 1
	}

	// From here on an interrupt must undo the change, not leave it half done.
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)

	fmt.Println("\n正在写入规则...")
	change, err := engine.Apply(plan, *enableFW)
	if err != nil {
		return fail(err)
	}
	if !change.Effective {
		// Nothing is being filtered yet, so there is nothing to confirm.
		fmt.Println("\n规则已写入,但防火墙仍然关闭,所以尚未生效: 端口现在和之前一样对所有来源开放。")
		fmt.Println("要让白名单生效,请加上 -enable-firewall 重新执行本命令。")
		return 0
	}

	fmt.Printf("\n已生效。请现在从白名单内的机器新开一个连接到 %s,确认能连上。\n", t)
	fmt.Printf("确认无误后在 %d 秒内输入 yes 并回车保留;输入其他内容、超时或按 Ctrl+C 都会自动回滚。\n> ", *timeout)

	answer := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		answer <- strings.ToLower(strings.TrimSpace(line))
	}()
	select {
	case a := <-answer:
		if a == "yes" {
			fmt.Println("已保留。")
			return 0
		}
		fmt.Println("未确认。")
	case <-time.After(time.Duration(*timeout) * time.Second):
		fmt.Println("\n超时未确认。")
	case <-interrupt:
		fmt.Println("\n已中断。")
	}

	fmt.Println("正在回滚...")
	if err := change.Rollback(); err != nil {
		fmt.Fprintln(os.Stderr, "回滚不完整:", err)
		fmt.Fprintf(os.Stderr, "请在“高级安全 Windows 防火墙”里检查分组 %s 的入站规则。\n", winfw.Group)
		return 1
	}
	fmt.Println("已回滚到执行前的状态。")
	return 1
}

// runRemove deletes this tool's rules for one port.
func runRemove(args []string) int {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	port := fs.Uint("port", 0, "端口")
	proto := fs.String("proto", "tcp", "协议: tcp 或 udp")
	apply := fs.Bool("apply", false, "真正删除(不加此项只预演)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	t, err := engine.ParseTarget(*port, *proto)
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 2
	}
	n, err := engine.Count(t)
	if err != nil {
		return fail(err)
	}
	if n == 0 {
		fmt.Printf("%s 没有 WPM 规则。\n", t)
		return 0
	}
	fmt.Printf("将删除 %s 的 %d 条 WPM 规则。删除后该端口恢复由其他规则决定,可能重新对所有来源开放。\n", t, n)
	if !*apply {
		fmt.Println("以上是预演,没有做任何修改。确认无误后加 -apply 执行。")
		return 0
	}
	if !engine.IsElevated() {
		fmt.Fprintln(os.Stderr, "错误: 修改防火墙需要以管理员身份运行。")
		return 1
	}
	if _, err := engine.Remove(t); err != nil {
		return fail(err)
	}
	fmt.Println("已删除。")
	return 0
}

// runRules lists the rules this tool has created.
func runRules() int {
	fw, err := winfw.Read()
	if err != nil {
		return fail(err)
	}
	n := 0
	for _, r := range fw.Rules {
		if !strings.HasPrefix(r.Name, "WPM-") {
			continue
		}
		n++
		action := "阻止"
		if r.Allow {
			action = "允许"
		}
		state := "已启用"
		if !r.Enabled {
			state = "已禁用"
		}
		fmt.Printf("%s  [%s, %s]  端口: %s  来源: %s\n", r.Name, action, state, r.LocalPorts, r.RemoteAddrs)
	}
	if n == 0 {
		fmt.Println("还没有 WPM 创建的规则。")
	}
	return 0
}
