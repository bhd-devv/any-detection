//go:build darwin

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// socketRTTMicros читає згладжений RTT сокета через TCP_CONNECTION_INFO
// (macOS повертає його в мілісекундах).
func socketRTTMicros(conn net.Conn) int {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return 0
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return 0
	}
	rtt := 0
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err == nil && info != nil && info.Srtt > 0 {
			rtt = int(info.Srtt) * 1000
		}
	})
	return rtt
}
