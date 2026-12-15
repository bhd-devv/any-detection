package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	// supported_groups (0x000a): GREASE 0x2a2a + X25519MLKEM768 (0x11ec) + X25519 (0x001d)
	exts = appendExt(exts, 0x000a, []byte{0x00, 0x06, 0x2a, 0x2a, 0x11, 0xec, 0x00, 0x1d})
	// signature_algorithms (0x000d): GREASE 0xaaaa + 0x0403 + 0x0804
	exts = appendExt(exts, 0x000d, []byte{0x00, 0x06, 0xaa, 0xaa, 0x04, 0x03, 0x08, 0x04})
	// ALPN (0x0010): "h2"
	exts = appendExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '2'})
	// compress_certificate (0x001b): len=2, brotli=0x0002
	exts = appendExt(exts, 0x001b, []byte{0x02, 0x00, 0x02})
	// supported_versions (0x002b): 0x0304 (TLS 1.3)
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})
	// encrypted_client_hello (0xfe0d)
	exts = appendExt(exts, 0xfe0d, []byte{0x00})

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
	if fp.CiphersCount != 2 || fp.ExtensionsCount != 7 {
		t.Fatalf("unexpected counts ciphers=%d exts=%d", fp.CiphersCount, fp.ExtensionsCount)
	}
	if fp.SupportedGroupsHex != "11ec,001d" {
		t.Fatalf("expected SupportedGroupsHex=11ec,001d, got %q", fp.SupportedGroupsHex)
	}
	if !fp.HasPQKeyExchange || fp.HasLegacyKyber {
		t.Fatalf("expected HasPQKeyExchange=true and HasLegacyKyber=false for 0x11ec, got pq=%v legacy=%v", fp.HasPQKeyExchange, fp.HasLegacyKyber)
	}
	if fp.FirstCipherHex != "1301" {
		t.Fatalf("expected FirstCipherHex=1301, got %q", fp.FirstCipherHex)
	}
	if fp.CertCompAlgs != "2" {
		t.Fatalf("expected CertCompAlgs=2, got %q", fp.CertCompAlgs)
	}
	if !fp.HasECH {
		t.Fatal("expected HasECH=true for 0xfe0d")
	}

	// Resumption & 0-RTT extensions + SessionIDLen + key_share (0x0033) + padding (0x0015) test
	var resBody []byte
	resBody = append(resBody, 0x03, 0x03)
	resBody = append(resBody, make([]byte, 32)...)
	resBody = append(resBody, 0x20) // 32-byte legacy session ID
	resBody = append(resBody, make([]byte, 32)...)
	resBody = append(resBody, 0x00, 0x02, 0x13, 0x01)
	resBody = append(resBody, 0x01, 0x00)
	var ksBuf bytes.Buffer
	// GREASE 0x4a4a (len=1), ML-KEM 0x11ec (len=1216), X25519 0x001d (len=32)
	var ksEntries bytes.Buffer
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x4a4a))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(1))
	ksEntries.WriteByte(0x00)
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x11ec))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(1216))
	ksEntries.Write(make([]byte, 1216))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(32))
	ksEntries.Write(make([]byte, 32))
	_ = binary.Write(&ksBuf, binary.BigEndian, uint16(ksEntries.Len()))
	ksBuf.Write(ksEntries.Bytes())

	var resExts []byte
	resExts = appendExt(resExts, 0x0015, make([]byte, 16))      // padding
	resExts = appendExt(resExts, 0x0023, []byte{0x01, 0x02})    // session_ticket
	resExts = appendExt(resExts, 0x0029, []byte{0x00})          // pre_shared_key
	resExts = appendExt(resExts, 0x002a, []byte{})              // early_data
	resExts = appendExt(resExts, 0x002d, []byte{0x02, 0x01, 0x00})
	resExts = appendExt(resExts, 0x0033, ksBuf.Bytes())         // key_share
	resExtLen := make([]byte, 2)
	binary.BigEndian.PutUint16(resExtLen, uint16(len(resExts)))
	resBody = append(resBody, resExtLen...)
	resBody = append(resBody, resExts...)
	resRec := make([]byte, 4+len(resBody))
	resRec[0] = 0x01
	resRec[1] = byte(len(resBody) >> 16)
	resRec[2] = byte(len(resBody) >> 8)
	resRec[3] = byte(len(resBody))
	copy(resRec[4:], resBody)
	rfp := parseClientHelloRecord(resRec)
	if rfp == nil || rfp.SessionIDLen != 32 || !rfp.HasSessionTicket || !rfp.HasPSK || !rfp.HasEarlyData || rfp.PSKModesHex != "01,00" {
		t.Fatalf("unexpected resumption TLS fields: %+v", rfp)
	}
	if !rfp.HasPadding || !rfp.HasPQKeyShare || rfp.KeyShareGroupsHex != "11ec,001d" || rfp.KeyShareTotalLen != 1248 {
		t.Fatalf("unexpected key_share/padding fields: %+v", rfp)
	}

	// Legacy Kyber 0x6399 without 0x11ec + ChaCha20 first cipher (0x1303)
	var legBody []byte
	legBody = append(legBody, 0x03, 0x03)
	legBody = append(legBody, make([]byte, 32)...)
	legBody = append(legBody, 0x00)
	legBody = append(legBody, 0x00, 0x04, 0x13, 0x03, 0x13, 0x01)
	legBody = append(legBody, 0x01, 0x00)
	var legExts []byte
	legExts = appendExt(legExts, 0x000a, []byte{0x00, 0x04, 0x63, 0x99, 0x00, 0x1d})
	legExtLen := make([]byte, 2)
	binary.BigEndian.PutUint16(legExtLen, uint16(len(legExts)))
	legBody = append(legBody, legExtLen...)
	legBody = append(legBody, legExts...)
	legRec := make([]byte, 4+len(legBody))
	legRec[0] = 0x01
	legRec[1] = byte(len(legBody) >> 16)
	legRec[2] = byte(len(legBody) >> 8)
	legRec[3] = byte(len(legBody))
	copy(legRec[4:], legBody)
	lfp := parseClientHelloRecord(legRec)
	if lfp == nil || !lfp.HasLegacyKyber || lfp.FirstCipherHex != "1303" {
		t.Fatalf("expected HasLegacyKyber=true and FirstCipherHex=1303, got %+v", lfp)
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

	// WINDOW_UPDATE (15663105) + stream WINDOW_UPDATE (65536)
	var wuPayload bytes.Buffer
	_ = binary.Write(&wuPayload, binary.BigEndian, uint32(15663105))
	stream.Write(makeH2Frame(0x08, 0x00, 0, wuPayload.Bytes()))
	var streamWuPayload bytes.Buffer
	_ = binary.Write(&streamWuPayload, binary.BigEndian, uint32(65536))
	stream.Write(makeH2Frame(0x08, 0x00, 1, streamWuPayload.Bytes()))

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
		{Name: "te", Value: "trailers"},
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
	if fp.HeaderOrder != "user-agent,accept-language,cookie,te" {
		t.Fatalf("HeaderOrder=%q want user-agent,accept-language,cookie,te", fp.HeaderOrder)
	}
	if !strings.HasPrefix(fp.JA4H, "ge20cn03ukua_") {
		t.Fatalf("JA4H=%q expected prefix ge20cn03ukua_", fp.JA4H)
	}
	if reqFP := snooper.Lookup("GET", "/api/check"); reqFP == nil || !reqFP.HasTeTrailers {
		t.Fatalf("expected HasTeTrailers=true on H2 request FP: %+v", reqFP)
	}
	if !fp.HasInitialWindowSize || fp.InitialWindowSize != 6291456 {
		t.Fatalf("InitialWindowSize=%d has=%v", fp.InitialWindowSize, fp.HasInitialWindowSize)
	}
	if fp.ConnWindowUpdateCount != 1 || fp.StreamWindowUpdateCount != 1 || fp.StreamWindowUpdates != "65536" {
		t.Fatalf("unexpected H2 flow control counts: conn=%d stream=%d wus=%q", fp.ConnWindowUpdateCount, fp.StreamWindowUpdateCount, fp.StreamWindowUpdates)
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
	if rec.JA4T != "64240_2-1-3-1-1-4_1460_8" || rec.InferredOS != "Windows" || !rec.DF {
		t.Fatalf("Windows SYN mismatch: ja4t=%s os=%s df=%v", rec.JA4T, rec.InferredOS, rec.DF)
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
	if !recLin.HasTimestamp || recLin.TSVal != 1 || recLin.HasECN {
		t.Fatalf("Linux SYN TSval/ECN mismatch: ts=%v tsval=%d ecn=%v", recLin.HasTimestamp, recLin.TSVal, recLin.HasECN)
	}

	// ECN (ECE+CWR=0xc2) + zero TSval SYN packet
	zeroTsOpts := []byte{
		2, 4, 0x05, 0xb4,
		8, 10, 0, 0, 0, 0, 0, 0, 0, 0,
		1, 1,
	}
	recEcn, ok := parseSynPacket(buildEthIPv4Syn(64, false, 64240, zeroTsOpts, 0xc2), true)
	if !ok || !recEcn.HasECN || !recEcn.HasTimestamp || recEcn.TSVal != 0 || recEcn.DF {
		t.Fatalf("ECN/zero-TSval SYN mismatch: ok=%v rec=%+v", ok, recEcn)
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

func appendQuicTPVarint(dst []byte, id uint64, val []byte) []byte {
	encVarint := func(v uint64) []byte {
		if v <= 63 {
			return []byte{byte(v)}
		}
		if v <= 16383 {
			return []byte{byte(0x40 | (v >> 8)), byte(v)}
		}
		return []byte{byte(0x80 | (v >> 24)), byte(v >> 16), byte(v >> 8), byte(v)}
	}
	dst = append(dst, encVarint(id)...)
	dst = append(dst, encVarint(uint64(len(val)))...)
	return append(dst, val...)
}

func TestParseQuicInitialPacketV1AndRawExts(t *testing.T) {
	// Build minimal TLS ClientHello with ALPN h3, ALPS 0x44cd, and quic_transport_parameters 0x0039
	var tp []byte
	tp = appendQuicTPVarint(tp, 0x01, []byte{0x80, 0x00, 0x75, 0x30}) // max_idle_timeout = 30000
	tp = appendQuicTPVarint(tp, 0x04, []byte{0x80, 0xf0, 0x00, 0x00}) // initial_max_data = 15728640
	tp = appendQuicTPVarint(tp, 0x2ab2, nil)                          // grease_quic_bit
	tp = appendQuicTPVarint(tp, 0x4752, nil)                          // google quic param

	var exts []byte
	exts = appendExt(exts, 0x0000, []byte{0x00, 0x03, 0x00, 0x00, 0x00})
	exts = appendExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '3'})
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})
	exts = appendExt(exts, 0x0039, tp)
	exts = appendExt(exts, 0x44cd, []byte{0x00})

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher 0x1301
	body = append(body, 0x01, 0x00)             // compression null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	ch := make([]byte, 4+len(body))
	ch[0] = 0x01
	ch[1] = byte(len(body) >> 16)
	ch[2] = byte(len(body) >> 8)
	ch[3] = byte(len(body))
	copy(ch[4:], body)

	if tlsFP := parseClientHelloRecord(ch); tlsFP == nil || tlsFP.RawExtsOrderHex != "0000,0010,002b,0039,44cd" {
		t.Fatalf("unexpected RawExtsOrderHex: %+v", tlsFP)
	}

	// Wrap ClientHello in QUIC CRYPTO frame (0x06, offset=0, length)
	var plaintext []byte
	plaintext = append(plaintext, 0x06, 0x00)
	plaintext = append(plaintext, byte(0x40|(len(ch)>>8)), byte(len(ch)))
	plaintext = append(plaintext, ch...)

	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	pnLen := 2
	pnBytes := []byte{0x00, 0x01}
	pktLen := uint16(pnLen + len(plaintext) + 16)

	var hdr []byte
	hdr = append(hdr, 0xc0|byte(pnLen-1))       // Long header Initial, pnLen=2
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)   // QUIC v1
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00)                     // SCID len = 0
	hdr = append(hdr, 0x00)                     // Token len = 0
	hdr = append(hdr, byte(0x40|(pktLen>>8)), byte(pktLen))
	pnOffset := len(hdr)
	hdr = append(hdr, pnBytes...)

	key, iv, hp, ok := deriveQuicInitialKeys(quicVersion1, dcid)
	if !ok {
		t.Fatal("deriveQuicInitialKeys failed")
	}
	nonce := append([]byte(nil), iv...)
	for i := 0; i < pnLen; i++ {
		nonce[len(nonce)-pnLen+i] ^= pnBytes[i]
	}
	aesBlock, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(aesBlock)
	ciphertext := gcm.Seal(nil, nonce, plaintext, hdr)

	pkt := append(append([]byte(nil), hdr...), ciphertext...)
	hpBlock, _ := aes.NewCipher(hp)
	mask := make([]byte, aes.BlockSize)
	hpBlock.Encrypt(mask, pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}

	qfp := parseQuicInitialPacket(pkt)
	if qfp == nil {
		t.Fatal("expected parsed QUICFingerprint")
	}
	if !strings.HasPrefix(qfp.JA4, "q13d0105h3_") {
		t.Fatalf("unexpected QUIC JA4: %s", qfp.JA4)
	}
	if qfp.InitialMaxData != 15728640 || qfp.MaxIdleTimeout != 30000 || !qfp.HasGreaseBit || !qfp.HasGoogleParam {
		t.Fatalf("unexpected QUIC transport params: %+v", qfp)
	}

	// Strip untrusted headers test
	h := http.Header{}
	h.Set("X-NAV-Accept", "foo")
	h.Set("X-QUIC-JA4", "bar")
	h.Set("User-Agent", "ok")
	stripUntrustedHeaders(h)
	if h.Get("X-NAV-Accept") != "" || h.Get("X-QUIC-JA4") != "" || h.Get("User-Agent") != "ok" {
		t.Fatalf("stripUntrustedHeaders failed: %+v", h)
	}

	// Test NAT-safe cache isolation & QUIC pending cap
	navs := newNavCache()
	navs.set("1.2.3.4", "Chrome/158", &NavFingerprint{Accept: "text/html,image/avif"})
	navs.set("1.2.3.4", "Firefox/162", &NavFingerprint{Accept: "text/html,*/*"})
	if n1 := navs.get("1.2.3.4", "Chrome/158"); n1 == nil || !strings.Contains(n1.Accept, "image/avif") {
		t.Fatalf("navCache Chrome entry corrupted under same IP: %+v", n1)
	}
	if n2 := navs.get("1.2.3.4", "Firefox/162"); n2 == nil || !strings.Contains(n2.Accept, "*/*") {
		t.Fatalf("navCache Firefox entry corrupted under same IP: %+v", n2)
	}

	orders := newTlsOrderCache()
	_, c1 := orders.observe("1.2.3.4", "t13d1516h2_8daaf6152771_e5627efa2ab1", "0000,0017")
	_, c2 := orders.observe("1.2.3.4", "t13d1714h2_5b57614c22b0_71212a36731a", "000d,0010")
	chg, c3 := orders.observe("1.2.3.4", "t13d1714h2_5b57614c22b0_71212a36731a", "000d,0010")
	if c1 != 1 || c2 != 1 || c3 != 2 || chg == nil || *chg {
		t.Fatalf("tlsOrderCache failed NAT isolation: c1=%d c2=%d c3=%d chg=%v", c1, c2, c3, chg)
	}

	qc := newQuicCache()
	qc.mu.Lock()
	for i := 0; i < maxQuicCryptoPending+10; i++ {
		qc.pending[string(rune('a'+i%26))+string(rune('0'+i))] = &quicCryptoAssembler{
			chunks:    map[uint64][]byte{0: {0x01}},
			updatedAt: time.Now(),
		}
	}
	qc.mu.Unlock()
	qc.feedPacket("1.2.3.4", pkt)
	qc.mu.Lock()
	pendingLen := len(qc.pending)
	qc.mu.Unlock()
	if pendingLen > maxQuicCryptoPending {
		t.Fatalf("quicCache.pending exceeded cap: %d > %d", pendingLen, maxQuicCryptoPending)
	}

	// Test quicCache NAT disambiguation between Chrome and Firefox on same IP
	qcNat := newQuicCache()
	qcNat.set("9.9.9.9", &QUICFingerprint{
		JA4:            "q13d0204h3_1301_000a",
		JA4Raw:         "q13d0204h3_1301_000a,44cd_0403",
		HasGoogleParam: true,
	})
	qcNat.set("9.9.9.9", &QUICFingerprint{
		JA4:          "q13d0205h3_1301_001c",
		JA4Raw:       "q13d0205h3_1301_001c,0022_0403",
		HasGreaseBit: false,
	})
	gotCh := qcNat.getForTLS("9.9.9.9", &TLSFingerprint{HasGREASE: true, JA4Raw: "t13d1516h2_1301_44cd_0403"})
	gotFf := qcNat.getForTLS("9.9.9.9", &TLSFingerprint{HasGREASE: false, JA4Raw: "t13d1715h2_1301_001c,0022_0403"})
	gotUnk := qcNat.getForTLS("9.9.9.9", &TLSFingerprint{HasGREASE: false, JA4Raw: "t13d0905h2_1301_000a_0403"})
	if gotCh == nil || !gotCh.HasGoogleParam || gotFf == nil || gotFf.HasGoogleParam || gotUnk != nil {
		t.Fatalf("quicCache.getForTLS NAT match failed: ch=%v ff=%v unk=%v", gotCh, gotFf, gotUnk)
	}

	// Test HPACK Huffman literal counting (RFC 7541)
	// Literal without indexing, new name "x" (non-huffman: 0x01 'x') + value "hi" (huffman bit 0x80, len 2)
	blockMixed := []byte{0x00, 0x01, 'x', 0x82, 0xaa, 0xbb}
	lit1, huf1 := inspectHpackHuffman(blockMixed)
	if lit1 != 2 || huf1 != 1 {
		t.Fatalf("inspectHpackHuffman mixed failed: lit=%d huf=%d", lit1, huf1)
	}
	// Plain ASCII without Huffman: indexed name (0x41 -> idx=1), plain value "ok"
	blockPlain := []byte{0x41, 0x02, 'o', 'k', 0x42, 0x03, 'f', 'o', 'o'}
	lit2, huf2 := inspectHpackHuffman(blockPlain)
	if lit2 != 2 || huf2 != 0 {
		t.Fatalf("inspectHpackHuffman plain failed: lit=%d huf=%d", lit2, huf2)
	}
}

func TestApplyFingerprintHeadersForwardedHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://inspector.test:8443/", nil)
	req.Host = "inspector.test:8443"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	applyFingerprintHeaders(req, "", newNavCache(), newQuicCache())
	if got := req.Header.Get("X-Forwarded-Host"); got != "inspector.test:8443" {
		t.Fatalf("X-Forwarded-Host = %q, want Host of the connection", got)
	}
	if got := req.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto = %q", got)
	}
}

func TestIsDocumentNavigation(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		hdrs   map[string]string
		want   bool
	}{
		{
			name:   "real browser navigation to root",
			method: http.MethodGet,
			target: "https://inspector.test/",
			hdrs: map[string]string{
				"Sec-Fetch-Mode":            "navigate",
				"Sec-Fetch-Dest":            "document",
				"Accept":                    "text/html,application/xhtml+xml,image/avif,image/webp,*/*;q=0.8",
				"Upgrade-Insecure-Requests": "1",
			},
			want: true,
		},
		{
			name:   "real browser navigation to login",
			method: http.MethodGet,
			target: "https://inspector.test/login",
			hdrs: map[string]string{
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
			want: true,
		},
		{
			name:   "nextjs rsc client navigation after login",
			method: http.MethodGet,
			target: "https://inspector.test/?_rsc=1abc2",
			hdrs: map[string]string{
				"Rsc":                    "1",
				"Next-Router-State-Tree": "%5B%22%22%5D",
				"Sec-Fetch-Mode":         "cors",
				"Sec-Fetch-Dest":         "empty",
				"Accept":                 "*/*",
			},
			want: false,
		},
		{
			name:   "nextjs rsc without sec-fetch-mode",
			method: http.MethodGet,
			target: "https://inspector.test/?_rsc=1abc2",
			hdrs: map[string]string{
				"Rsc":    "1",
				"Accept": "*/*",
			},
			want: false,
		},
		{
			name:   "nextjs prefetch without sec-fetch-mode",
			method: http.MethodGet,
			target: "https://inspector.test/",
			hdrs: map[string]string{
				"Next-Router-Prefetch": "1",
			},
			want: false,
		},
		{
			name:   "plain fetch to root",
			method: http.MethodGet,
			target: "https://inspector.test/",
			hdrs: map[string]string{
				"Sec-Fetch-Mode": "cors",
				"Sec-Fetch-Dest": "empty",
				"Accept":         "*/*",
			},
			want: false,
		},
		{
			name:   "legacy client without sec-fetch-mode on root",
			method: http.MethodGet,
			target: "https://inspector.test/",
			hdrs: map[string]string{
				"Accept": "*/*",
			},
			want: true,
		},
		{
			name:   "post to root",
			method: http.MethodPost,
			target: "https://inspector.test/",
			hdrs: map[string]string{
				"Sec-Fetch-Mode": "navigate",
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			for k, v := range tc.hdrs {
				req.Header.Set(k, v)
			}
			if got := isDocumentNavigation(req); got != tc.want {
				t.Fatalf("isDocumentNavigation() = %v, want %v", got, tc.want)
			}
		})
	}

	// Verify fingerprintHandler caches real document navigation and does not overwrite
	// it with a subsequent Next.js RSC request to "/".
	navs := newNavCache()
	handler := fingerprintHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), navs, "")

	fp := &ConnFingerprint{
		RemoteIP:  "1.2.3.4",
		H2Snooper: newH2SnooperConn(nil),
	}
	ua := "Mozilla/5.0 Chrome/158.0.0.0"

	docReq := httptest.NewRequest(http.MethodGet, "https://inspector.test/login", nil)
	docReq.Header.Set("User-Agent", ua)
	docReq.Header.Set("Sec-Fetch-Mode", "navigate")
	docReq.Header.Set("Sec-Fetch-Dest", "document")
	docReq.Header.Set("Accept", "text/html,image/avif")
	docReq.Header.Set("Upgrade-Insecure-Requests", "1")
	docReq = docReq.WithContext(context.WithValue(docReq.Context(), connCtxKey{}, fp))
	handler.ServeHTTP(httptest.NewRecorder(), docReq)

	rscReq := httptest.NewRequest(http.MethodGet, "https://inspector.test/?_rsc=1", nil)
	rscReq.Header.Set("User-Agent", ua)
	rscReq.Header.Set("Rsc", "1")
	rscReq.Header.Set("Sec-Fetch-Mode", "cors")
	rscReq.Header.Set("Sec-Fetch-Dest", "empty")
	rscReq.Header.Set("Accept", "*/*")
	rscReq = rscReq.WithContext(context.WithValue(rscReq.Context(), connCtxKey{}, fp))
	handler.ServeHTTP(httptest.NewRecorder(), rscReq)

	cached := navs.get("1.2.3.4", ua)
	if cached == nil {
		t.Fatal("expected navCache entry from document navigation, got nil")
	}
	if cached.Accept != "text/html,image/avif" || cached.UpgradeInsecureRequests != "1" {
		t.Fatalf("navCache was overwritten or corrupted: %+v", cached)
	}
}
