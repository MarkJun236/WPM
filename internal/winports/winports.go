//go:build windows

// Package winports enumerates listening TCP sockets and bound UDP sockets
// together with the owning process and the services it hosts.
package winports

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"wpm/internal/core"
)

var (
	iphlpapi   = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTCP = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetUDP = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	udpTableOwnerPID         = 1 // UDP_TABLE_OWNER_PID

	// Row sizes of the MIB_*ROW_OWNER_PID structs.
	tcp4Row = 24
	tcp6Row = 56
	udp4Row = 12
	udp6Row = 28
)

// Result is everything List gathers.
type Result struct {
	Listeners []core.Listener
	// ServicesKnown is false when the service table could not be read, in
	// which case Listener.Services is empty for every entry.
	ServicesKnown bool
	// Warnings are non-fatal problems (partial data).
	Warnings []string
}

// List returns every listening TCP socket and bound UDP socket.
func List() (Result, error) {
	var res Result

	type source struct {
		proc    *windows.LazyProc
		af      uint32
		class   uint32
		rowSize int
		proto   string
	}
	sources := []source{
		{procGetTCP, afInet, tcpTableOwnerPIDListener, tcp4Row, "TCP"},
		{procGetTCP, afInet6, tcpTableOwnerPIDListener, tcp6Row, "TCP"},
		{procGetUDP, afInet, udpTableOwnerPID, udp4Row, "UDP"},
		{procGetUDP, afInet6, udpTableOwnerPID, udp6Row, "UDP"},
	}
	okCount := 0
	for _, s := range sources {
		buf, err := fetchTable(s.proc, s.af, s.class)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("读取 %s 表失败 (af=%d): %v", s.proto, s.af, err))
			continue
		}
		okCount++
		res.Listeners = append(res.Listeners, parseTable(buf, s.proto, s.af, s.rowSize)...)
	}
	if okCount == 0 {
		return res, errors.New("无法读取任何 TCP/UDP 端口表")
	}

	names := processNames()
	services, err := servicesByPID()
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("读取服务列表失败: %v", err))
	} else {
		res.ServicesKnown = true
	}

	paths := map[uint32]string{}
	for i := range res.Listeners {
		l := &res.Listeners[i]
		l.Process = names[l.PID]
		l.Services = services[l.PID]
		p, seen := paths[l.PID]
		if !seen {
			p = processPath(l.PID)
			paths[l.PID] = p
		}
		l.Path = p
		switch l.PID {
		case 0:
			l.Process = "System Idle"
		case 4:
			// Firewall rules refer to the kernel as the program "System".
			l.Process, l.Path = "System", "System"
		}
	}
	return res, nil
}

// Peers returns the distinct non-loopback remote addresses that currently
// have an established TCP connection to the given local port.
func Peers(port uint16) ([]netip.Addr, error) {
	const (
		tcpTableOwnerPIDConnections = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS
		stateEstablished            = 5 // MIB_TCP_STATE_ESTAB
	)
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, af := range []uint32{afInet, afInet6} {
		buf, err := fetchTable(procGetTCP, af, tcpTableOwnerPIDConnections)
		if err != nil {
			return nil, err
		}
		rowSize := tcp4Row
		if af == afInet6 {
			rowSize = tcp6Row
		}
		n := int(binary.LittleEndian.Uint32(buf))
		for i := 0; i < n; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			row := buf[off : off+rowSize]
			state, portB, remoteB := row[0:4], row[8:12], row[12:16]
			if af == afInet6 {
				state, portB, remoteB = row[48:52], row[20:24], row[24:40]
			}
			if binary.LittleEndian.Uint32(state) != stateEstablished ||
				uint16(portB[0])<<8|uint16(portB[1]) != port {
				continue
			}
			addr, ok := netip.AddrFromSlice(remoteB)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || seen[addr] {
				continue
			}
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

func fetchTable(proc *windows.LazyProc, af, class uint32) ([]byte, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(32 * 1024)
	for range 6 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // unsorted
			uintptr(af),
			uintptr(class),
			0,
		)
		switch syscall.Errno(r) {
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 8 * 1024 // table can grow between calls
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("端口表持续变化,多次重试后仍读取失败")
}

func parseTable(buf []byte, proto string, af uint32, rowSize int) []core.Listener {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	out := make([]core.Listener, 0, n)
	for i := 0; i < n; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]

		// Field offsets differ per row type; addresses and ports are
		// stored in network byte order.
		var addrB, portB, pidB []byte
		switch rowSize {
		case tcp4Row:
			addrB, portB, pidB = row[4:8], row[8:12], row[20:24]
		case tcp6Row:
			addrB, portB, pidB = row[0:16], row[20:24], row[52:56]
		case udp4Row:
			addrB, portB, pidB = row[0:4], row[4:8], row[8:12]
		case udp6Row:
			addrB, portB, pidB = row[0:16], row[20:24], row[24:28]
		}
		addr, ok := netip.AddrFromSlice(addrB)
		if !ok {
			continue
		}
		out = append(out, core.Listener{
			Proto: proto,
			Addr:  addr,
			Port:  uint16(portB[0])<<8 | uint16(portB[1]),
			PID:   binary.LittleEndian.Uint32(pidB),
		})
	}
	return out
}

// processNames maps PID to exe name from a process snapshot. Unlike
// opening each process, this works for protected processes too.
func processNames() map[uint32]string {
	names := map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return names
	}
	defer windows.CloseHandle(snap)

	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		names[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
	}
	return names
}

// processPath returns the full image path, or "" when access is denied.
func processPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// servicesByPID maps PID to the short names of the running services it hosts.
func servicesByPID() (map[uint32][]string, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)

	var (
		buf              []byte
		needed, returned uint32
	)
	for {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err = windows.EnumServicesStatusEx(scm, windows.SC_ENUM_PROCESS_INFO,
			windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
			p, uint32(len(buf)), &needed, &returned, nil, nil)
		if err == nil {
			break
		}
		if err != windows.ERROR_MORE_DATA || needed <= uint32(len(buf)) {
			return nil, err
		}
		buf = make([]byte, needed)
	}

	out := map[uint32][]string{}
	if returned == 0 {
		return out, nil
	}
	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(returned))
	for _, e := range entries {
		pid := e.ServiceStatusProcess.ProcessId
		if pid == 0 {
			continue
		}
		out[pid] = append(out[pid], windows.UTF16PtrToString(e.ServiceName))
	}
	return out, nil
}
