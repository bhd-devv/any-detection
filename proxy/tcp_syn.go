package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TCPFingerprint struct {
	IPVersion int
	TTL       int
	MSS       int
	MTU       int
	Window    int
	WScale    int
	Options   string
	JA4T      string
	OS        string
	P0f       string
	DFKnown      bool
	DF           bool
	HasECN       bool
	HasTimestamp bool
	TSVal        uint32
	// Source описує походження полів: syn_exact (захоплений SYN саме цього
	// потоку), tcp_info (сокет сервера: MSS/PMTU, без TTL), p0f.
	Source string
	// RTTMicros — RTT TCP-рукостискання з боку сервера (TCP_INFO /
	// TCP_CONNECTION_INFO), мкс. Це відстань до того, хто відкрив TCP-з'єднання
	// (для HTTP/SOCKS-проксі — до вихідного вузла, а не до браузера).
	RTTMicros int
}

type TCPSynRecord struct {
	SrcIP       string
	SrcPort     uint16
	DstPort     uint16
	IPVersion   int
	TTL          int
	DF           bool
	HasECN       bool
	HasTimestamp bool
	TSVal        uint32
	Window       uint16
	MSS         uint16
	WindowScale uint8
	Options     []uint8
	OptionsStr  string
	JA4T        string
	InferredOS  string
	Summary     string
	CapturedAt  time.Time
}

const (
	synCacheTTL     = 30 * time.Second
	synCacheMaxSize = 4096
)

type synCache struct {
	mu     sync.RWMutex
	byFlow map[string]*TCPSynRecord
}

func newSynCache() *synCache {
	return &synCache{
		byFlow: make(map[string]*TCPSynRecord),
	}
}

func normalizeIPString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func (c *synCache) Put(rec *TCPSynRecord) {
	if c == nil || rec == nil || rec.SrcIP == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if len(c.byFlow) >= synCacheMaxSize {
		c.pruneLocked(now)
	}

	if rec.CapturedAt.IsZero() {
		rec.CapturedAt = now
	}
	flowKey := fmt.Sprintf("%s:%d", rec.SrcIP, rec.SrcPort)
	c.byFlow[flowKey] = rec
}

func (c *synCache) Lookup(ip net.IP, port uint16) *TCPSynRecord {
	if c == nil || ip == nil {
		return nil
	}
	ipStr := normalizeIPString(ip)
	if ipStr == "" {
		return nil
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	now := time.Now()
	if port > 0 {
		flowKey := fmt.Sprintf("%s:%d", ipStr, port)
		if rec, ok := c.byFlow[flowKey]; ok && now.Sub(rec.CapturedAt) <= synCacheTTL {
			return rec
		}
	}
	// Без точного збігу ip:port запис не повертаємо: за NAT кілька клієнтів
	// мають одну IP-адресу, і запис «за IP» змішував би їхні SYN.
	return nil
}

func (c *synCache) pruneLocked(now time.Time) {
	for k, rec := range c.byFlow {
		if now.Sub(rec.CapturedAt) > synCacheTTL {
			delete(c.byFlow, k)
		}
	}
	// If still at capacity after expiring old entries, clear map to stay bounded.
	if len(c.byFlow) >= synCacheMaxSize {
		c.byFlow = make(map[string]*TCPSynRecord)
	}
}

func formatTCPOptions(options []uint8) string {
	if len(options) == 0 {
		return ""
	}
	parts := make([]string, len(options))
	for i, o := range options {
		parts[i] = strconv.Itoa(int(o))
	}
	return strings.Join(parts, "-")
}

// computeJA4T computes the passive JA4T TCP SYN fingerprint:
// <windowSize>_<optionKinds joined by '-'>_<MSS>_<windowScale>
func computeJA4T(window uint16, options []uint8, mss uint16, wscale uint8) string {
	return strconv.Itoa(int(window)) + "_" +
		formatTCPOptions(options) + "_" +
		strconv.Itoa(int(mss)) + "_" +
		strconv.Itoa(int(wscale))
}

func inferOSFromSyn(ttl int, optStr string) string {
	if ttl > 64 && ttl <= 128 {
		return "Windows"
	}
	if ttl > 0 && ttl <= 64 {
		// Common macOS/iOS SYN option ordering vs Linux ordering
		if strings.HasPrefix(optStr, "2-1-3-1-1-8-4") || strings.HasPrefix(optStr, "2-1-3-1-1-8") {
			return "macOS/iOS"
		}
		if strings.HasPrefix(optStr, "2-4-8-1-3") {
			return "Linux"
		}
		return "Linux/macOS"
	}
	if ttl > 128 {
		return "Network Device"
	}
	return ""
}

func parseSynPacket(raw []byte, hasEthernet bool) (*TCPSynRecord, bool) {
	pos := 0
	var etherType uint16

	if hasEthernet {
		if len(raw) < 14 {
			return nil, false
		}
		etherType = binary.BigEndian.Uint16(raw[12:14])
		pos = 14
		// 802.1Q VLAN tag
		if etherType == 0x8100 {
			if len(raw) < pos+4 {
				return nil, false
			}
			etherType = binary.BigEndian.Uint16(raw[pos+2 : pos+4])
			pos += 4
		}
		if etherType != 0x0800 && etherType != 0x86dd {
			return nil, false
		}
	}

	if pos >= len(raw) {
		return nil, false
	}

	ipVersion := int(raw[pos] >> 4)
	if hasEthernet {
		if etherType == 0x0800 && ipVersion != 4 {
			return nil, false
		}
		if etherType == 0x86dd && ipVersion != 6 {
			return nil, false
		}
	}

	var srcIP string
	var ttl int
	var df bool
	var tcpStart int

	switch ipVersion {
	case 4:
		if len(raw) < pos+20 {
			return nil, false
		}
		ihl := int(raw[pos]&0x0f) * 4
		if ihl < 20 || len(raw) < pos+ihl {
			return nil, false
		}
		if raw[pos+9] != 6 { // TCP
			return nil, false
		}
		df = (raw[pos+6] & 0x40) != 0
		ttl = int(raw[pos+8])
		srcIP = net.IP(raw[pos+12 : pos+16]).String()
		tcpStart = pos + ihl
	case 6:
		if len(raw) < pos+40 {
			return nil, false
		}
		if raw[pos+6] != 6 { // Next Header == TCP
			return nil, false
		}
		ttl = int(raw[pos+7])
		srcIP = net.IP(raw[pos+8 : pos+24]).String()
		tcpStart = pos + 40
	default:
		return nil, false
	}

	if len(raw) < tcpStart+20 {
		return nil, false
	}

	tcp := raw[tcpStart:]
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || len(tcp) < dataOffset {
		return nil, false
	}

	flags := tcp[13]
	if (flags & 0x12) != 0x02 { // SYN=1, ACK=0 only
		return nil, false
	}
	hasECN := (flags & 0xc0) != 0

	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	window := binary.BigEndian.Uint16(tcp[14:16])

	tcpOpts := tcp[20:dataOffset]
	var options []uint8
	var mss uint16
	var wscale uint8
	var hasTimestamp bool
	var tsVal uint32

	for i := 0; i < len(tcpOpts); {
		kind := tcpOpts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			options = append(options, kind)
			i++
			continue
		}
		if i+1 >= len(tcpOpts) {
			break
		}
		optLen := int(tcpOpts[i+1])
		if optLen < 2 || i+optLen > len(tcpOpts) {
			break
		}
		options = append(options, kind)
		switch kind {
		case 2: // MSS
			if optLen == 4 {
				mss = binary.BigEndian.Uint16(tcpOpts[i+2 : i+4])
			}
		case 3: // Window Scale
			if optLen == 3 {
				wscale = tcpOpts[i+2]
			}
		case 8: // Timestamps (TSval + TSecr)
			if optLen == 10 {
				hasTimestamp = true
				tsVal = binary.BigEndian.Uint32(tcpOpts[i+2 : i+6])
			}
		}
		i += optLen
	}

	optStr := formatTCPOptions(options)
	ja4t := computeJA4T(window, options, mss, wscale)
	inferredOS := inferOSFromSyn(ttl, optStr)
	tsPart := ""
	if hasTimestamp {
		tsPart = fmt.Sprintf(", ts=%d", tsVal)
	}
	summary := fmt.Sprintf(
		"syn(ja4t=%s, ttl=%d, win=%d, mss=%d, wscale=%d, df=%v, ecn=%v%s)",
		ja4t, ttl, window, mss, wscale, df, hasECN, tsPart,
	)

	return &TCPSynRecord{
		SrcIP:        srcIP,
		SrcPort:      srcPort,
		DstPort:      dstPort,
		IPVersion:    ipVersion,
		TTL:          ttl,
		DF:           df,
		HasECN:       hasECN,
		HasTimestamp: hasTimestamp,
		TSVal:        tsVal,
		Window:       window,
		MSS:         mss,
		WindowScale: wscale,
		Options:     options,
		OptionsStr:  optStr,
		JA4T:        ja4t,
		InferredOS:  inferredOS,
		Summary:     summary,
		CapturedAt:  time.Now(),
	}, true
}
