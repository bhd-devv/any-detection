package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

func appendExt(dst []byte, extType uint16, body []byte) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], extType)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	copy(out[4:], body)
	return append(dst, out...)
}

func TestParseClientHelloGREASEFilterInSigAlgs(t *testing.T) {
	// Build minimal TLS 1.3 ClientHello body (starts with 0x01 + 3-byte len)
	var body []byte
	body = append(body, 0x03, 0x03) // legacy version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session ID len

	// Ciphers: GREASE 0x0a0a, 0x1301, 0x1302
	body = append(body, 0x00, 0x06)
	body = append(body, 0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02)

	// Compression: null
	body = append(body, 0x01, 0x00)

	// Extensions
	var exts []byte
	// SNI (0x0000)
	exts = appendExt(exts, 0x0000, []byte{0x00, 0x03, 0x00, 0x00, 0x00})
	// signature_algorithms (0x000d): GREASE 0xaaaa + 0x0403 + 0x0804
	exts = appendExt(exts, 0x000d, []byte{0x00, 0x06, 0xaa, 0xaa, 0x04, 0x03, 0x08, 0x04})
	// ALPN (0x0010): "h2"
	exts = appendExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '2'})
	// supported_versions (0x002b): 0x0304 (TLS 1.3)
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})

	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	record := make([]byte, 4+len(body))
	record[0] = 0x01
	record[1] = byte(len(body) >> 16)
	record[2] = byte(len(body) >> 8)
	record[3] = byte(len(body))
	copy(record[4:], body)

	fp := parseClientHelloRecord(record)
	if fp == nil {
		t.Fatal("expected non-nil TLSFingerprint")
	}
	if !fp.HasGREASE {
		t.Fatal("expected HasGREASE=true")
	}
	if strings.Contains(fp.JA4Raw, "aaaa") {
		t.Fatalf("expected GREASE 0xaaaa filtered from JA4Raw sigAlgs, got %s", fp.JA4Raw)
	}
	if !strings.Contains(fp.JA4Raw, "_0403,0804") {
		t.Fatalf("expected filtered sigAlgs _0403,0804 in JA4Raw, got %s", fp.JA4Raw)
	}
	if fp.ALPN != "h2" || fp.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected ALPN=%q TLSVersion=%q", fp.ALPN, fp.TLSVersion)
	}
	if fp.CiphersCount != 2 || fp.ExtensionsCount != 4 {
		t.Fatalf("unexpected counts ciphers=%d exts=%d", fp.CiphersCount, fp.ExtensionsCount)
	}
}

func makeH2Frame(frameType, flags byte, streamID uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	out[0] = byte(len(payload) >> 16)
	out[1] = byte(len(payload) >> 8)
	out[2] = byte(len(payload))
	out[3] = frameType
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], streamID&0x7fffffff)
	copy(out[9:], payload)
	return out
}

func TestH2SnooperHuffmanHPACKAndJA4H(t *testing.T) {
	var stream bytes.Buffer
	stream.Write(h2Preface)

	// SETTINGS frame (id 1 = 65536, id 4 = 6291456)
	var settingsPayload bytes.Buffer
	_ = binary.Write(&settingsPayload, binary.BigEndian, uint16(1))
	_ = binary.Write(&settingsPayload, binary.BigEndian, uint32(65536))
	_ = binary.Write(&settingsPayload, binary.BigEndian, uint16(4))
	_ = binary.Write(&settingsPayload, binary.BigEndian, uint32(6291456))
	stream.Write(makeH2Frame(0x04, 0x00, 0, settingsPayload.Bytes()))

	// WINDOW_UPDATE (15663105)
	var wuPayload bytes.Buffer
	_ = binary.Write(&wuPayload, binary.BigEndian, uint32(15663105))
	stream.Write(makeH2Frame(0x08, 0x00, 0, wuPayload.Bytes()))

	// HEADERS with Huffman-encoded literal names using official hpack.NewEncoder
	var hpackBuf bytes.Buffer
	enc := hpack.NewEncoder(&hpackBuf)
	headers := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/api/check"},
		{Name: "user-agent", Value: "Mozilla/5.0 Chrome/140.0.0.0"},
		{Name: "accept-language", Value: "uk-UA,en-US;q=0.9"},
		{Name: "cookie", Value: "b=2; a=1"},
	}
	for _, hf := range headers {
		if err := enc.WriteField(hf); err != nil {
			t.Fatalf("encode field %s: %v", hf.Name, err)
		}
	}
	// END_HEADERS (0x04) + END_STREAM (0x01)
	stream.Write(makeH2Frame(0x01, 0x05, 1, hpackBuf.Bytes()))

	serverConn, clientConn := net.Pipe()
	snooper := newH2SnooperConn(serverConn)

	go func() {
		_, _ = clientConn.Write(stream.Bytes())
		_ = clientConn.Close()
	}()

	_, err := io.ReadAll(snooper)
	if err != nil {
		t.Fatalf("snooper read failed: %v", err)
	}

	fp := snooper.Fingerprint()
	if fp == nil {
		t.Fatal("expected non-nil H2Fingerprint")
	}
	expectedAkamai := "1:65536;4:6291456|15663105|0|m,a,s,p"
	if fp.AkamaiFP != expectedAkamai {
		t.Fatalf("AkamaiFP=%q want %q", fp.AkamaiFP, expectedAkamai)
	}
	if fp.AkamaiHash == "" || len(fp.AkamaiHash) != 32 {
		t.Fatalf("unexpected AkamaiHash=%q", fp.AkamaiHash)
	}
	if fp.PseudoOrder != "m,a,s,p" {
		t.Fatalf("PseudoOrder=%q want m,a,s,p", fp.PseudoOrder)
	}
	if fp.HeaderOrder != "user-agent,accept-language,cookie" {
		t.Fatalf("HeaderOrder=%q want user-agent,accept-language,cookie", fp.HeaderOrder)
	}
	if !strings.HasPrefix(fp.JA4H, "ge20cn02ukua_") {
		t.Fatalf("JA4H=%q expected prefix ge20cn02ukua_", fp.JA4H)
	}
}

func TestH2SnooperHTTP11JA4H(t *testing.T) {
	rawReq := "POST /analyze HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: TestClient/1.0\r\n" +
		"Referer: https://example.com/\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"\r\n"

	serverConn, clientConn := net.Pipe()
	snooper := newH2SnooperConn(serverConn)

	go func() {
		_, _ = clientConn.Write([]byte(rawReq))
		_ = clientConn.Close()
	}()

	_, err := io.ReadAll(snooper)
	if err != nil {
		t.Fatalf("snooper read failed: %v", err)
	}

	fp := snooper.Fingerprint()
	if fp == nil {
		t.Fatal("expected non-nil fingerprint for HTTP/1.1")
	}
	if fp.HTTPVersion != "HTTP/1.1" {
		t.Fatalf("HTTPVersion=%q want HTTP/1.1", fp.HTTPVersion)
	}
	if fp.HeaderOrder != "Host,User-Agent,Referer,Accept-Language" {
		t.Fatalf("HeaderOrder=%q", fp.HeaderOrder)
	}
	if !strings.HasPrefix(fp.JA4H, "po11nr03enus_") {
		t.Fatalf("JA4H=%q expected prefix po11nr03enus_", fp.JA4H)
	}
}

func TestComputeJA4HSpec(t *testing.T) {
	j1, _ := computeJA4H(&JA4HRequest{
		Method: "GET",
		HTTP2:  true,
		Headers: []WireHeader{
			{Name: "User-Agent", Value: "UA"},
			{Name: "Accept-Language", Value: "uk-UA,uk;q=0.9"},
			{Name: "Referer", Value: "https://google.com"},
			{Name: "Cookie", Value: "z=9; a=1"},
		},
	})
	j2, _ := computeJA4H(&JA4HRequest{
		Method: "GET",
		HTTP2:  true,
		Headers: []WireHeader{
			{Name: "User-Agent", Value: "UA"},
			{Name: "Accept-Language", Value: "uk-UA,uk;q=0.9"},
			{Name: "Referer", Value: "https://google.com"},
			{Name: "Cookie", Value: "a=1; z=9"},
		},
	})
	if j1 != j2 {
		t.Fatalf("expected cookie sorting invariance: %s vs %s", j1, j2)
	}
	if !strings.HasPrefix(j1, "ge20cr02ukua_") {
		t.Fatalf("unexpected JA4H prefix: %s", j1)
	}
}

func buildEthIPv4Syn(ttl uint8, df bool, window uint16, options []byte, tcpFlags byte) []byte {
	// Pad options to 4-byte boundary
	for len(options)%4 != 0 {
		options = append(options, 0x00)
	}
	tcpLen := 20 + len(options)
	ipTotalLen := 20 + tcpLen

	pkt := make([]byte, 14+ipTotalLen)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800) // IPv4

	ip := pkt[14:]
	ip[0] = 0x45 // v4, ihl=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotalLen))
	if df {
		ip[6] = 0x40
	}
	ip[8] = ttl
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP("198.51.100.42").To4())
	copy(ip[16:20], net.ParseIP("203.0.113.10").To4())

	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 51234)
	binary.BigEndian.PutUint16(tcp[2:4], 8443)
	tcp[12] = byte((tcpLen / 4) << 4)
	tcp[13] = tcpFlags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], options)

	return pkt
}

func TestParseSynPacketAndJA4T(t *testing.T) {
	// Windows SYN: TTL=128, Win=64240, opts=2(MSS=1460),1,3(WScale=8),1,1,4
	winOpts := []byte{2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}
	rec, ok := parseSynPacket(buildEthIPv4Syn(128, true, 64240, winOpts, 0x02), true)
	if !ok {
		t.Fatal("expected Windows SYN packet to parse")
	}
	if rec.JA4T != "64240_2-1-3-1-1-4_1460_8" || rec.InferredOS != "Windows" {
		t.Fatalf("Windows SYN mismatch: ja4t=%s os=%s", rec.JA4T, rec.InferredOS)
	}

	// Linux SYN: TTL=64, Win=64240, opts=2(MSS=1460),4,8(TS),1,3(WScale=7)
	linOpts := []byte{
		2, 4, 0x05, 0xb4,
		4, 2,
		8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
		1,
		3, 3, 7,
	}
	recLin, ok := parseSynPacket(buildEthIPv4Syn(64, true, 64240, linOpts, 0x02), true)
	if !ok || recLin.InferredOS != "Linux" || recLin.JA4T != "64240_2-4-8-1-3_1460_7" {
		t.Fatalf("Linux SYN mismatch: ok=%v rec=%+v", ok, recLin)
	}

	// macOS SYN: TTL=64, Win=65535, opts=2,1,3(6),1,1,8,4
	macOpts := []byte{
		2, 4, 0x05, 0xb4,
		1,
		3, 3, 6,
		1, 1,
		8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
		4, 2,
	}
	recMac, ok := parseSynPacket(buildEthIPv4Syn(64, true, 65535, macOpts, 0x02), true)
	if !ok || recMac.InferredOS != "macOS/iOS" || recMac.JA4T != "65535_2-1-3-1-1-8-4_1460_6" {
		t.Fatalf("macOS SYN mismatch: ok=%v rec=%+v", ok, recMac)
	}

	// SYN-ACK must be ignored (0x12)
	if _, ok := parseSynPacket(buildEthIPv4Syn(128, true, 64240, winOpts, 0x12), true); ok {
		t.Fatal("expected SYN-ACK packet to be ignored")
	}

	// IPv6 SYN packet
	v6Opts := []byte{2, 4, 0x05, 0xa0, 3, 3, 7}
	for len(v6Opts)%4 != 0 {
		v6Opts = append(v6Opts, 0x00)
	}
	tcpLen := 20 + len(v6Opts)
	v6Pkt := make([]byte, 14+40+tcpLen)
	binary.BigEndian.PutUint16(v6Pkt[12:14], 0x86dd)
	ip6 := v6Pkt[14:]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(tcpLen))
	ip6[6] = 6  // Next Header = TCP
	ip6[7] = 64 // Hop Limit
	copy(ip6[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip6[24:40], net.ParseIP("2001:db8::2").To16())
	tcp6 := ip6[40:]
	binary.BigEndian.PutUint16(tcp6[0:2], 55555)
	binary.BigEndian.PutUint16(tcp6[2:4], 8443)
	tcp6[12] = byte((tcpLen / 4) << 4)
	tcp6[13] = 0x02
	binary.BigEndian.PutUint16(tcp6[14:16], 65535)
	copy(tcp6[20:], v6Opts)

	recV6, ok := parseSynPacket(v6Pkt, true)
	if !ok {
		t.Fatal("expected IPv6 SYN packet to parse")
	}
	if recV6.IPVersion != 6 || recV6.TTL != 64 || recV6.MSS != 1440 || recV6.WindowScale != 7 {
		t.Fatalf("unexpected IPv6 SYN record: %+v", recV6)
	}

	// Cache lookup check
	cache := newSynCache()
	rec.CapturedAt = time.Now()
	cache.Put(rec)
	if got := cache.Lookup(net.ParseIP("198.51.100.42"), 51234); got == nil || got.JA4T != rec.JA4T {
		t.Fatalf("cache lookup failed: got=%+v", got)
	}
}
