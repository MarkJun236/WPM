//go:build windows

// Command wpm is the read-only prototype: it lists listening ports and
// reports how exposed each one is at the Windows Firewall.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"wpm/internal/core"
	"wpm/internal/engine"
	"wpm/internal/winfw"
	"wpm/internal/winports"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "allow":
			os.Exit(runAllow(os.Args[2:]))
		case "remove":
			os.Exit(runRemove(os.Args[2:]))
		case "rules":
			os.Exit(runRules())
		}
	}
	jsonOut := flag.Bool("json", false, "以 JSON 输出(便于反馈测试结果)")
	onlyExposed := flag.Bool("exposed", false, "只显示开放/受限的端口")
	withRules := flag.Bool("rules", false, "JSON 输出中附带全部入站规则及其注册表原始内容(调试用)")
	explain := flag.String("explain", "", "打印指定端口命中的规则明细,多个端口用逗号分隔,如 -explain 445,139")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "wpm - Windows 端口暴露检查与端口白名单")
		fmt.Fprintln(os.Stderr, "\n用法:")
		fmt.Fprintln(os.Stderr, "  wpm.exe [-exposed] [-json [-rules]] [-explain 端口]   检查端口暴露情况(只读)")
		fmt.Fprintln(os.Stderr, "  wpm.exe allow -port 端口 -from 来源 [-apply]          给端口设置白名单(运行 wpm.exe allow -h 看全部选项)")
		fmt.Fprintln(os.Stderr, "  wpm.exe remove -port 端口 [-apply]                    删除该端口的白名单规则")
		fmt.Fprintln(os.Stderr, "  wpm.exe rules                                         列出 WPM 创建的规则")
		fmt.Fprintln(os.Stderr, "\n检查选项:")
		flag.PrintDefaults()
	}
	flag.Parse()

	var code int
	if *explain != "" {
		code = runExplain(*explain)
	} else {
		code = run(*jsonOut, *onlyExposed, *withRules)
	}
	if !*jsonOut {
		pauseIfOwnConsole()
	}
	os.Exit(code)
}

// build is stamped by the build script so test output identifies the binary.
var build = "dev"

// runExplain prints, for each requested port, the rules the analysis
// matched in full plus the raw registry rules that could apply.
func runExplain(spec string) int {
	want := map[uint16]bool{}
	for _, s := range strings.Split(spec, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: 无效的端口 %q\n", s)
			return 2
		}
		want[uint16(n)] = true
	}
	ports, err := winports.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 1
	}
	fw, err := winfw.Read()
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 1
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "WPM 规则明细 (版本 %s)\n", build)
	fmt.Fprintf(w, "入站规则: %d 条\n", len(fw.Rules))
	for _, msg := range append(ports.Warnings, fw.Warnings...) {
		fmt.Fprintln(w, "警告:", msg)
	}

	type key struct {
		proto string
		port  uint16
		pid   uint32
	}
	done := map[key]bool{}
	for _, f := range core.Analyze(ports.Listeners, fw.Policy, fw.Rules, ports.ServicesKnown) {
		k := key{f.Proto, f.Port, f.PID}
		if !want[f.Port] || done[k] || f.Verdict == core.VerdictLocalOnly {
			continue
		}
		done[k] = true

		fmt.Fprintf(w, "\n===== %s %d  PID %d  %s  路径=%q =====\n", f.Proto, f.Port, f.PID, processLabel(f.Listener), f.Path)
		res := f
		if f.IfEnabled != nil {
			res = *f.IfEnabled
			fmt.Fprint(w, "防火墙关闭;启用后的预判: ")
		} else {
			fmt.Fprint(w, "判定: ")
		}
		fmt.Fprintf(w, "%s %s\n", verdictLabel(res), res.Reason)

		fmt.Fprintln(w, "-- 命中的规则 --")
		for _, h := range res.Hits {
			for _, r := range fw.Rules {
				if r.ID == h.ID && r.Name == h.Name {
					fmt.Fprintf(w, "确定=%v 未评估条件=%v %s\n  %s/%s = %s\n", h.Certain, r.Hidden, r.Name, r.Store, r.ID, r.Raw)
				}
			}
		}
		if len(res.Hits) == 0 {
			fmt.Fprintln(w, "(无)")
		}
	}
	if len(done) == 0 {
		fmt.Fprintln(w, "\n没有找到监听这些端口的非回环套接字。")
	}
	return 0
}

func run(jsonOut, onlyExposed, withRules bool) int {
	rep, err := engine.Scan(withRules)
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 1
	}
	if onlyExposed {
		kept := rep.Findings[:0]
		for _, f := range rep.Findings {
			if f.Verdict == core.VerdictOpen || f.Verdict == core.VerdictRestricted {
				kept = append(kept, f)
			}
		}
		rep.Findings = kept
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		out := struct {
			Build string `json:"build"`
			engine.Report
		}{build, rep}
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(os.Stderr, "错误:", err)
			return 1
		}
		return 0
	}
	printReport(rep)
	return 0
}

func printReport(rep engine.Report) {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	fmt.Fprintf(w, "WPM 端口暴露检查(本命令只读,不修改任何防火墙设置) 版本 %s\n", build)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "管理员权限: %s\n", yesNo(rep.Elevated))

	var active []string
	for _, p := range []int{core.ProfileDomain, core.ProfilePrivate, core.ProfilePublic} {
		if rep.Policy.ActiveProfiles&p != 0 {
			active = append(active, core.ProfileName(p))
		}
	}
	if len(active) == 0 {
		active = []string{"未知(按公用处理)"}
	}
	fmt.Fprintf(w, "当前生效的配置文件: %s\n", strings.Join(active, "、"))
	for _, p := range []int{core.ProfileDomain, core.ProfilePrivate, core.ProfilePublic} {
		st := rep.Policy.Profiles[p]
		state := "关闭"
		if st.Enabled {
			state = "开启,默认入站" + map[bool]string{true: "允许", false: "阻止"}[st.DefaultInboundAllow]
			if st.BlockAllInbound {
				state += ",阻止所有传入连接"
			}
		}
		fmt.Fprintf(w, "  %s防火墙: %s\n", core.ProfileName(p), state)
	}
	fmt.Fprintf(w, "入站规则数: %d(其中不适用于普通端口、已排除: 应用包规则 %d 条,TTK 规则 %d 条)\n",
		rep.InboundRuleCount, rep.IgnoredPackage, rep.IgnoredTTK)
	if rep.Policy.ModifyState == 1 {
		fmt.Fprintln(w, "注意: 防火墙受组策略管理,本地规则可能不生效。")
	}
	for _, msg := range rep.Warnings {
		fmt.Fprintln(w, "警告:", msg)
	}
	if !rep.Elevated {
		fmt.Fprintln(w, "提示: 未以管理员身份运行,部分系统进程的路径读不到,相关判定会标为“待确认”。")
	}
	fmt.Fprintln(w)

	// When the firewall is off, add a column predicting what the existing
	// rules would do once it is turned on.
	fwOff := false
	for _, f := range rep.Findings {
		if f.IfEnabled != nil {
			fwOff = true
			break
		}
	}
	header := []string{"判定", "协议", "端口", "监听地址", "PID", "进程", "允许来源"}
	if fwOff {
		header = append(header, "启用防火墙后")
	}
	rows := [][]string{append(header, "依据")}
	counts := map[core.Verdict]int{}
	ifOn := map[core.Verdict]int{}
	uncertain := 0
	for _, f := range rep.Findings {
		counts[f.Verdict]++
		if f.Uncertain {
			uncertain++
		}
		row := []string{
			verdictLabel(f),
			f.Proto,
			fmt.Sprint(f.Port),
			f.Addr.String(),
			fmt.Sprint(f.PID),
			truncate(processLabel(f.Listener), 34),
			truncate(remoteLabel(f), 40),
		}
		basis := basisLabel(f)
		if fwOff {
			cell := "-"
			if h := f.IfEnabled; h != nil {
				ifOn[h.Verdict]++
				cell = verdictLabel(*h)
				if h.Verdict == core.VerdictRestricted {
					cell += ": " + remoteLabel(*h)
				}
				basis = basisLabel(*h)
			}
			row = append(row, truncate(cell, 40))
		}
		rows = append(rows, append(row, truncate(basis, 60)))
	}
	writeTable(w, rows)

	fmt.Fprintln(w)
	fmt.Fprintf(w, "合计 %d 项: 开放 %d,受限 %d,已阻止 %d,仅本机 %d;其中待确认 %d。\n",
		len(rep.Findings), counts[core.VerdictOpen], counts[core.VerdictRestricted],
		counts[core.VerdictBlocked], counts[core.VerdictLocalOnly], uncertain)
	if fwOff {
		fmt.Fprintf(w, "防火墙当前关闭。按现有规则,启用后: 仍开放 %d,受限 %d,被阻止 %d。\n",
			ifOn[core.VerdictOpen], ifOn[core.VerdictRestricted], ifOn[core.VerdictBlocked])
		fmt.Fprintln(w, "远程启用防火墙前,请先确认你正在使用的远程端口(如 3389)在“启用防火墙后”一列不是“已阻止”。")
	}
	fmt.Fprintln(w, "判定只反映本机防火墙;公网是否可达还取决于路由器 NAT 和云安全组。")
	fmt.Fprintln(w, "完整明细请运行: wpm.exe -json > wpm.json")
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func verdictLabel(f core.Finding) string {
	label := map[core.Verdict]string{
		core.VerdictOpen:       "开放",
		core.VerdictRestricted: "受限",
		core.VerdictBlocked:    "已阻止",
		core.VerdictLocalOnly:  "仅本机",
	}[f.Verdict]
	if f.Uncertain {
		label += "(待确认)"
	}
	return label
}

func processLabel(l core.Listener) string {
	name := l.Process
	if name == "" {
		name = "?"
	}
	if len(l.Services) > 0 {
		name += " [" + strings.Join(l.Services, ",") + "]"
	}
	return name
}

func remoteLabel(f core.Finding) string {
	var s string
	switch f.Verdict {
	case core.VerdictOpen:
		s = "任意"
	case core.VerdictRestricted:
		s = strings.Join(f.AllowedRemotes, ",")
	default:
		return "-"
	}
	if len(f.BlockedRemotes) > 0 {
		s += " (排除 " + strings.Join(f.BlockedRemotes, ",") + ")"
	}
	return s
}

func basisLabel(f core.Finding) string {
	if f.Reason != "" {
		return f.Reason
	}
	var names []string
	for _, h := range f.Hits {
		n := h.Name
		if !h.Allow {
			n = "[阻止]" + n
		}
		if !h.Certain {
			n += "?"
		}
		names = append(names, n)
	}
	return strings.Join(names, "; ")
}

// writeTable prints rows as aligned columns, counting CJK characters as
// two cells wide so Chinese text lines up in a console.
func writeTable(w *bufio.Writer, rows [][]string) {
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], dispWidth(c))
		}
	}
	for ri, r := range rows {
		for i, c := range r {
			w.WriteString(c)
			if i < len(r)-1 {
				w.WriteString(strings.Repeat(" ", widths[i]-dispWidth(c)+2))
			}
		}
		w.WriteByte('\n')
		if ri == 0 {
			total := 0
			for _, x := range widths {
				total += x + 2
			}
			w.WriteString(strings.Repeat("-", total-2))
			w.WriteByte('\n')
		}
	}
}

func dispWidth(s string) int {
	n := 0
	for _, r := range s {
		if isWide(r) {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func isWide(r rune) bool {
	return r >= 0x1100 && (r <= 0x115f ||
		(r >= 0x2e80 && r <= 0xa4cf) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6))
}

func truncate(s string, width int) string {
	if dispWidth(s) <= width {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		rw := 1
		if isWide(r) {
			rw = 2
		}
		if n+rw > width-3 {
			break
		}
		b.WriteRune(r)
		n += rw
	}
	return b.String() + "..."
}

// pauseIfOwnConsole keeps the window open when the exe was started by
// double-click, where the console would otherwise close immediately.
func pauseIfOwnConsole() {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")
	var pids [2]uint32
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	if n != 1 {
		return
	}
	fmt.Print("\n按回车键退出...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}
