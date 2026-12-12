//go:build linux

package main

import (
	"encoding/binary"
	"log"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

func htons(v uint16) int {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return int(*(*uint16)(unsafe.Pointer(&b[0])))
}

func parseListenPort(listenAddr string) uint16 {
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		trimmed := strings.TrimPrefix(strings.TrimSpace(listenAddr), ":")
		portStr = trimmed
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}

func startSynCapture(listenAddr string, mode string, cache *synCache) func() {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "false" || m == "0" || m == "off" {
		return func() {}
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, htons(syscall.ETH_P_ALL))
	if err != nil {
		if err == syscall.EPERM || err == syscall.EACCES {
			log.Printf("INFO: pure-Go TCP SYN capture disabled (no CAP_NET_RAW / permission denied): falling back to TCP_INFO + p0f")
		} else {
			log.Printf("INFO: pure-Go TCP SYN capture unavailable (%v): falling back to TCP_INFO + p0f", err)
		}
		return func() {}
	}

	targetPort := parseListenPort(listenAddr)
	var stopped atomic.Bool

	go func() {
		buf := make([]byte, 2048)
		for !stopped.Load() {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if stopped.Load() {
					return
				}
				continue
			}
			if n <= 0 {
				continue
			}
			rec, ok := parseSynPacket(buf[:n], true)
			if !ok {
				continue
			}
			if targetPort > 0 && rec.DstPort != targetPort {
				continue
			}
			cache.Put(rec)
		}
	}()

	log.Printf("pure-Go TCP SYN / JA4T passive capture active (dstPort=%d)", targetPort)

	return func() {
		if stopped.Swap(true) {
			return
		}
		_ = syscall.Close(fd)
	}
}
