package main

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"
)

// Межі буферизації розшифрованого потоку. Тіла запитів (HTTP/1.1 body,
// HTTP/2 DATA) не буферизуються — лише пропускаються лічильником.
const (
	maxSnooperBuf      = 64 * 1024
	maxH2FrameBuffered = 1 << 20
	maxPendingRequests = 64
	// Декодер HPACK на боці сервера: x/net/http2 оголошує 4096 за замовчуванням.
	serverHpackTableSize = 4096
)

var h2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// RequestFingerprint — відбиток конкретного HTTP-запиту (HTTP/1.1-запит або
// HTTP/2-потік). JA4H завжди прив'язаний до запиту, а не до з'єднання.
type RequestFingerprint struct {
	HTTPVersion       string
	Method            string
	Path              string
	StreamID          uint32
	PseudoOrder       string
	HeaderPriority    string
	JA4H              string
	HeaderOrder       string
	HasTeTrailers     bool
	HpackLiteralCount int
	HpackHuffmanCount int
}

// H2Fingerprint — сумісний зведений відбиток: рівень з'єднання (SETTINGS,
// WINDOW_UPDATE, PRIORITY, порядок псевдозаголовків першого потоку) та
// JA4H першого запиту.
type H2Fingerprint struct {
	HTTPVersion           string
	AkamaiFP              string
	AkamaiHash            string
	PseudoOrder           string
	HeaderPriority        string
	JA4H                  string
	HeaderOrder           string
	InitialWindowSize     uint32
	HasInitialWindowSize  bool
	ConnWindowUpdateCount int
	StreamWindowUpdateCount int
	StreamWindowUpdates   string
}

type snoopMode int

const (
	modeDetect snoopMode = iota
	modeH1
	modeH2
	modeOff
)

type h1BodyState int

const (
	h1Headers h1BodyState = iota
	h1ChunkSize
	h1ChunkTrailer
)

type h2SnooperConn struct {
	net.Conn

	mu   sync.Mutex
	mode snoopMode
	buf  []byte
	skip int

	// HTTP/1.1
	h1State       h1BodyState
	h1AfterChunk  bool // після пропуску даних чанка очікуємо наступний розмір
	h1StopAfterIt bool

	// HTTP/2 connection-level
	settings                string
	gotSettings             bool
	initialWindowSize       uint32
	hasInitialWindowSize    bool
	windowUpdate            string
	connWindowUpdateCount   int
	streamWindowUpdateCount int
	streamWindowUpdates     []string
	priorities              []string
	firstPseudo        string
	firstHeaderPrio    string
	collectHeaderPrio  string
	firstHeaders       bool
	hdec               *hpack.Decoder
	collecting         bool
	collectStream      uint32
	block              []byte

	first   *RequestFingerprint
	pending []*RequestFingerprint
}

func newH2SnooperConn(conn net.Conn) *h2SnooperConn {
	return &h2SnooperConn{Conn: conn}
}

func (s *h2SnooperConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		s.mu.Lock()
		s.feedLocked(p[:n])
		s.mu.Unlock()
	}
	return n, err
}

// Lookup повертає (і вилучає) відбиток найстарішого ще не використаного
// запиту з тим самим методом і шляхом. Якщо збігу немає — nil: наступні
// запити ніколи не успадковують відбиток попереднього.
func (s *h2SnooperConn) Lookup(method, path string) *RequestFingerprint {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, fp := range s.pending {
		if fp.Method == method && fp.Path == path {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			return fp
		}
	}
	return nil
}

// Fingerprint повертає відбиток рівня з'єднання та першого запиту.
func (s *h2SnooperConn) Fingerprint() *H2Fingerprint {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := &H2Fingerprint{}
	if s.first != nil {
		out.HTTPVersion = s.first.HTTPVersion
		out.JA4H = s.first.JA4H
		out.HeaderOrder = s.first.HeaderOrder
		out.HeaderPriority = s.first.HeaderPriority
	}
	if s.mode == modeH2 || s.gotSettings {
		out.HTTPVersion = "HTTP/2.0"
	}
	if s.gotSettings {
		akamai, hash := s.akamaiLocked()
		out.AkamaiFP = akamai
		out.AkamaiHash = hash
		out.PseudoOrder = s.firstPseudo
		if out.HeaderPriority == "" {
			out.HeaderPriority = s.firstHeaderPrio
		}
		out.InitialWindowSize = s.initialWindowSize
		out.HasInitialWindowSize = s.hasInitialWindowSize
	}
	out.ConnWindowUpdateCount = s.connWindowUpdateCount
	out.StreamWindowUpdateCount = s.streamWindowUpdateCount
	if len(s.streamWindowUpdates) > 0 {
		out.StreamWindowUpdates = strings.Join(s.streamWindowUpdates, ",")
	}
	if out.AkamaiFP == "" && out.JA4H == "" {
		return nil
	}
	return out
}

// akamaiLocked будує Akamai-рядок. Невідомий порядок псевдозаголовків
// лишається порожнім (а не підставляється фіксований m,a,s,p).
func (s *h2SnooperConn) akamaiLocked() (string, string) {
	wu := s.windowUpdate
	if wu == "" {
		wu = "00"
	}
	prio := "0"
	if len(s.priorities) > 0 {
		prio = strings.Join(s.priorities, ",")
	}
	fp := fmt.Sprintf("%s|%s|%s|%s", s.settings, wu, prio, s.firstPseudo)
	sum := md5.Sum([]byte(fp))
	return fp, hex.EncodeToString(sum[:])
}

func (s *h2SnooperConn) pushLocked(fp *RequestFingerprint) {
	if s.first == nil {
		s.first = fp
	}
	if len(s.pending) >= maxPendingRequests {
		s.pending = s.pending[1:]
	}
	s.pending = append(s.pending, fp)
}

func (s *h2SnooperConn) feedLocked(data []byte) {
	for len(data) > 0 && s.mode != modeOff {
		if s.skip > 0 && len(s.buf) == 0 {
			k := s.skip
			if k > len(data) {
				k = len(data)
			}
			s.skip -= k
			data = data[k:]
			continue
		}
		room := maxSnooperBuf + maxH2FrameBuffered - len(s.buf)
		take := len(data)
		if take > room {
			take = room
		}
		s.buf = append(s.buf, data[:take]...)
		data = data[take:]
		s.parseLocked()
		if take == 0 {
			// Буфер переповнено, а розібрати нічого не вдалося.
			s.mode = modeOff
		}
	}
	if s.mode == modeOff {
		s.buf = nil
	}
}

func (s *h2SnooperConn) consume(n int) {
	s.buf = s.buf[n:]
	if len(s.buf) == 0 {
		s.buf = nil
	}
}

func (s *h2SnooperConn) parseLocked() {
	for s.mode != modeOff {
		if s.skip > 0 && len(s.buf) > 0 {
			k := s.skip
			if k > len(s.buf) {
				k = len(s.buf)
			}
			s.skip -= k
			s.consume(k)
		}
		if s.skip > 0 || len(s.buf) == 0 {
			return
		}

		var progressed bool
		switch s.mode {
		case modeDetect:
			progressed = s.detectLocked()
		case modeH1:
			progressed = s.parseH1Locked()
		case modeH2:
			progressed = s.parseH2FrameLocked()
		}
		if !progressed {
			return
		}
	}
}

func (s *h2SnooperConn) detectLocked() bool {
	if len(s.buf) < len(h2Preface) {
		if bytes.HasPrefix(h2Preface, s.buf) {
			return false
		}
		s.mode = modeH1
		return true
	}
	if bytes.Equal(s.buf[:len(h2Preface)], h2Preface) {
		s.mode = modeH2
		s.hdec = hpack.NewDecoder(serverHpackTableSize, nil)
		s.consume(len(h2Preface))
		return true
	}
	s.mode = modeH1
	return true
}

// ---------------------------------------------------------------------------
// HTTP/1.1: послідовні запити на keep-alive з'єднанні
// ---------------------------------------------------------------------------

func (s *h2SnooperConn) parseH1Locked() bool {
	switch s.h1State {
	case h1ChunkSize:
		if s.h1AfterChunk {
			// CRLF після даних чанка вже пропущено через skip.
			s.h1AfterChunk = false
		}
		idx := bytes.Index(s.buf, []byte("\r\n"))
		if idx < 0 {
			if len(s.buf) > 1024 {
				s.mode = modeOff
			}
			return false
		}
		line := string(s.buf[:idx])
		s.consume(idx + 2)
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || size < 0 {
			s.mode = modeOff
			return false
		}
		if size == 0 {
			s.h1State = h1ChunkTrailer
			return true
		}
		s.skip = int(size) + 2
		s.h1AfterChunk = true
		return true
	case h1ChunkTrailer:
		idx := bytes.Index(s.buf, []byte("\r\n"))
		if idx < 0 {
			return false
		}
		s.consume(idx + 2)
		if idx == 0 {
			s.h1State = h1Headers
			s.afterH1RequestLocked()
		}
		return true
	}

	// Пропускаємо порожні рядки між запитами (RFC 9112 §2.2).
	for len(s.buf) >= 2 && s.buf[0] == '\r' && s.buf[1] == '\n' {
		s.consume(2)
	}
	if len(s.buf) == 0 {
		return false
	}

	endIdx := bytes.Index(s.buf, []byte("\r\n\r\n"))
	if endIdx < 0 {
		if len(s.buf) >= maxSnooperBuf {
			s.mode = modeOff
		}
		return false
	}

	rawBlock := string(s.buf[:endIdx])
	s.consume(endIdx + 4)
	lines := strings.Split(rawBlock, "\r\n")
	reqParts := strings.Fields(lines[0])
	if len(reqParts) < 2 {
		s.mode = modeOff
		return false
	}

	method := reqParts[0]
	path := reqParts[1]
	version := "HTTP/1.1"
	if len(reqParts) >= 3 && strings.HasPrefix(strings.ToUpper(reqParts[2]), "HTTP/") {
		version = strings.ToUpper(reqParts[2])
	}

	var wireHeaders []WireHeader
	contentLength := int64(0)
	chunked := false
	upgrade := false
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		value := strings.TrimSpace(line[colon+1:])
		wireHeaders = append(wireHeaders, WireHeader{Name: name, Value: value})
		switch strings.ToLower(name) {
		case "content-length":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil && v >= 0 {
				contentLength = v
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(value), "chunked") {
				chunked = true
			}
		case "upgrade":
			upgrade = true
		}
	}

	ja4h, order := computeJA4H(&JA4HRequest{
		Method:  method,
		Version: version,
		HTTP2:   false,
		Headers: wireHeaders,
	})
	s.pushLocked(&RequestFingerprint{
		HTTPVersion: version,
		Method:      method,
		Path:        path,
		JA4H:        ja4h,
		HeaderOrder: order,
	})

	// Після Upgrade / CONNECT потік вже не є HTTP/1.1 — зупиняємо розбір.
	if upgrade || strings.EqualFold(method, "CONNECT") {
		s.h1StopAfterIt = true
	}

	switch {
	case chunked:
		s.h1State = h1ChunkSize
	case contentLength > 0:
		if contentLength > 1<<40 {
			s.mode = modeOff
			return false
		}
		s.skip = int(contentLength)
		s.afterH1RequestLocked()
	default:
		s.afterH1RequestLocked()
	}
	return true
}

func (s *h2SnooperConn) afterH1RequestLocked() {
	if s.h1StopAfterIt {
		s.mode = modeOff
	}
}

// ---------------------------------------------------------------------------
// HTTP/2: потокове читання фреймів зі спільним станом HPACK
// ---------------------------------------------------------------------------

func (s *h2SnooperConn) parseH2FrameLocked() bool {
	if len(s.buf) < 9 {
		return false
	}
	frameLen := int(s.buf[0])<<16 | int(s.buf[1])<<8 | int(s.buf[2])
	frameType := s.buf[3]
	flags := s.buf[4]
	streamID := binary.BigEndian.Uint32(s.buf[5:9]) & 0x7fffffff

	if frameType == 0x00 { // DATA — тіло не буферизуємо
		s.consume(9)
		s.skip = frameLen
		return true
	}
	if frameLen > maxH2FrameBuffered {
		s.mode = modeOff
		return false
	}
	if len(s.buf) < 9+frameLen {
		return false
	}
	payload := append([]byte(nil), s.buf[9:9+frameLen]...)
	s.consume(9 + frameLen)

	switch frameType {
	case 0x04: // SETTINGS
		if flags&0x01 == 0 && !s.gotSettings {
			var parts []string
			for i := 0; i+5 < len(payload); i += 6 {
				id := binary.BigEndian.Uint16(payload[i : i+2])
				val := binary.BigEndian.Uint32(payload[i+2 : i+6])
				parts = append(parts, fmt.Sprintf("%d:%d", id, val))
				if id == 4 { // SETTINGS_INITIAL_WINDOW_SIZE
					s.initialWindowSize = val
					s.hasInitialWindowSize = true
				}
			}
			s.settings = strings.Join(parts, ";")
			s.gotSettings = true
		}
	case 0x08: // WINDOW_UPDATE
		if len(payload) >= 4 {
			inc := binary.BigEndian.Uint32(payload[0:4]) & 0x7fffffff
			if streamID == 0 {
				s.connWindowUpdateCount++
				if s.windowUpdate == "" {
					s.windowUpdate = fmt.Sprintf("%d", inc)
				}
			} else {
				s.streamWindowUpdateCount++
				if len(s.streamWindowUpdates) < 6 {
					s.streamWindowUpdates = append(s.streamWindowUpdates, fmt.Sprintf("%d", inc))
				}
			}
		}
	case 0x02: // PRIORITY — лише фрейми до першого HEADERS (Akamai FP)
		if !s.firstHeaders && len(payload) >= 5 {
			rawDep := binary.BigEndian.Uint32(payload[0:4])
			excl := 0
			if rawDep&0x80000000 != 0 {
				excl = 1
			}
			dep := rawDep & 0x7fffffff
			weight := int(payload[4]) + 1
			s.priorities = append(s.priorities, fmt.Sprintf("%d:%d:%d:%d", streamID, excl, dep, weight))
		}
	case 0x01: // HEADERS
		if s.collecting {
			// Порушення протоколу — стан HPACK більше не надійний.
			s.mode = modeOff
			return false
		}
		fragment, headerPrio := stripH2HeadersPayload(payload, flags)
		if fragment == nil {
			s.mode = modeOff
			return false
		}
		s.block = append(s.block[:0], fragment...)
		s.collectStream = streamID
		s.collectHeaderPrio = headerPrio
		if flags&0x04 != 0 { // END_HEADERS
			return s.finishHeaderBlockLocked()
		}
		s.collecting = true
	case 0x09: // CONTINUATION
		if !s.collecting || streamID != s.collectStream {
			s.mode = modeOff
			return false
		}
		s.block = append(s.block, payload...)
		if len(s.block) > maxH2FrameBuffered {
			s.mode = modeOff
			return false
		}
		if flags&0x04 != 0 {
			s.collecting = false
			return s.finishHeaderBlockLocked()
		}
	case 0x05: // PUSH_PROMISE (від клієнта не очікується)
		s.mode = modeOff
		return false
	}
	return true
}

func (s *h2SnooperConn) finishHeaderBlockLocked() bool {
	var wireHeaders []WireHeader
	var order []string
	seen := map[string]bool{}
	method := ""
	path := ""
	hasTeTrailers := false

	s.hdec.SetEmitFunc(func(f hpack.HeaderField) {
		if strings.HasPrefix(f.Name, ":") {
			switch f.Name {
			case ":method":
				method = f.Value
			case ":path":
				path = f.Value
			}
			if letter := nameToPseudoLetter(f.Name); letter != "" && !seen[letter] {
				seen[letter] = true
				order = append(order, letter)
			}
		} else if strings.EqualFold(f.Name, "te") && strings.EqualFold(strings.TrimSpace(f.Value), "trailers") {
			hasTeTrailers = true
		}
		wireHeaders = append(wireHeaders, WireHeader{Name: f.Name, Value: f.Value})
	})
	hpackLiterals, hpackHuffman := inspectHpackHuffman(s.block)

	_, err := s.hdec.Write(s.block)
	if err == nil {
		err = s.hdec.Close()
	}
	s.block = s.block[:0]
	if err != nil {
		// Без коректного HPACK-стану наступні блоки не декодуються.
		s.mode = modeOff
		return false
	}

	// Блок без :method — трейлери; запиту не утворює.
	if method == "" {
		return true
	}

	pseudo := strings.Join(order, ",")
	if !s.firstHeaders {
		s.firstHeaders = true
		s.firstPseudo = pseudo
		s.firstHeaderPrio = s.collectHeaderPrio
	}

	ja4h, headerOrder := computeJA4H(&JA4HRequest{
		Method:  method,
		Version: "HTTP/2.0",
		HTTP2:   true,
		Headers: wireHeaders,
	})
	s.pushLocked(&RequestFingerprint{
		HTTPVersion:       "HTTP/2.0",
		Method:            method,
		Path:              path,
		StreamID:          s.collectStream,
		PseudoOrder:       pseudo,
		HeaderPriority:    s.collectHeaderPrio,
		JA4H:              ja4h,
		HeaderOrder:       headerOrder,
		HasTeTrailers:     hasTeTrailers,
		HpackLiteralCount: hpackLiterals,
		HpackHuffmanCount: hpackHuffman,
	})
	s.collectHeaderPrio = ""
	return true
}

func stripH2HeadersPayload(payload []byte, flags byte) ([]byte, string) {
	start := 0
	end := len(payload)
	if flags&0x08 != 0 { // PADDED
		if start >= end {
			return nil, ""
		}
		padLen := int(payload[start])
		start++
		if end-start < padLen {
			return nil, ""
		}
		end -= padLen
	}
	headerPrio := ""
	if flags&0x20 != 0 { // PRIORITY
		if end-start < 5 {
			return nil, ""
		}
		rawDep := binary.BigEndian.Uint32(payload[start : start+4])
		excl := 0
		if rawDep&0x80000000 != 0 {
			excl = 1
		}
		dep := rawDep & 0x7fffffff
		weight := int(payload[start+4]) + 1
		headerPrio = fmt.Sprintf("%d:%d:%d", excl, dep, weight)
		start += 5
	}
	return payload[start:end], headerPrio
}

func decodeHpackInt(b []byte, pos int, prefixBits uint8) (uint64, int, bool) {
	if pos >= len(b) || prefixBits == 0 || prefixBits > 8 {
		return 0, pos, false
	}
	mask := uint64((1 << prefixBits) - 1)
	val := uint64(b[pos]) & mask
	pos++
	if val < mask {
		return val, pos, true
	}
	var shift uint8
	for pos < len(b) {
		octet := b[pos]
		pos++
		val += uint64(octet&0x7f) << shift
		if octet&0x80 == 0 {
			return val, pos, true
		}
		shift += 7
		if shift > 56 {
			return 0, pos, false
		}
	}
	return 0, pos, false
}

func readHpackStringMeta(b []byte, pos int) (huffman bool, next int, ok bool) {
	if pos >= len(b) {
		return false, pos, false
	}
	huffman = (b[pos] & 0x80) != 0
	slen, afterLen, lenOk := decodeHpackInt(b, pos, 7)
	if !lenOk || slen > uint64(len(b)-afterLen) {
		return false, pos, false
	}
	return huffman, afterLen + int(slen), true
}

// inspectHpackHuffman підраховує кількість строкових літералів (імен без
// індексу та значень) і частку з них, закодованих за Хаффманом (RFC 7541 §5.2).
func inspectHpackHuffman(block []byte) (literals, huffman int) {
	pos := 0
	for pos < len(block) {
		first := block[pos]
		switch {
		case first&0x80 != 0: // Indexed Header Field
			_, next, ok := decodeHpackInt(block, pos, 7)
			if !ok {
				return literals, huffman
			}
			pos = next
		case first&0xe0 == 0x20: // Dynamic Table Size Update
			_, next, ok := decodeHpackInt(block, pos, 5)
			if !ok {
				return literals, huffman
			}
			pos = next
		default:
			prefix := uint8(4)
			if first&0x40 != 0 {
				prefix = 6
			}
			idx, next, ok := decodeHpackInt(block, pos, prefix)
			if !ok {
				return literals, huffman
			}
			pos = next
			if idx == 0 {
				h, afterName, okName := readHpackStringMeta(block, pos)
				if !okName {
					return literals, huffman
				}
				literals++
				if h {
					huffman++
				}
				pos = afterName
			}
			h, afterVal, okVal := readHpackStringMeta(block, pos)
			if !okVal {
				return literals, huffman
			}
			literals++
			if h {
				huffman++
			}
			pos = afterVal
		}
	}
	return literals, huffman
}

func nameToPseudoLetter(name string) string {
	switch name {
	case ":authority":
		return "a"
	case ":method":
		return "m"
	case ":path":
		return "p"
	case ":scheme":
		return "s"
	default:
		return ""
	}
}
