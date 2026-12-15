package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/http2"
)

type connCtxKey struct{}
type reqCtxKey struct{}

type ConnFingerprint struct {
	TLS                *TLSFingerprint
	H2Snooper          *h2SnooperConn
	TCP                TCPFingerprint
	// Результат узгодження TLS (окремо від пропозиції клієннта в ClientHello).
	NegotiatedVersion  uint16
	NegotiatedALPN     string
	DidResume          bool
	RemoteIP           string
	TLSHandshakeMicros int
	TLSExtOrderChanged *bool
	TLSConnCount       int
}

type NavFingerprint struct {
	Accept                  string
	SecFetchUser            string
	UpgradeInsecureRequests string
	Priority                string
	HeaderOrder             string
	CapturedAt              time.Time
}

type tlsOrderEntry struct {
	lastOrder string
	connCount int
	changed   bool
	updatedAt time.Time
}

type tlsOrderCache struct {
	mu   sync.Mutex
	byIP map[string]*tlsOrderEntry
}

func newTlsOrderCache() *tlsOrderCache {
	return &tlsOrderCache{byIP: make(map[string]*tlsOrderEntry)}
}

func tlsOrderKey(ip, ja4 string) string {
	if ip == "" {
		return ""
	}
	parts := strings.Split(ja4, "_")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return ip + "|" + parts[0] + "_" + parts[1]
	}
	return ip
}

func (c *tlsOrderCache) observe(ip, ja4, order string) (changed *bool, count int) {
	key := tlsOrderKey(ip, ja4)
	if c == nil || key == "" || order == "" {
		return nil, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.byIP) >= 1024 {
		cutoff := time.Now().Add(-120 * time.Second)
		for k, v := range c.byIP {
			if v.updatedAt.Before(cutoff) {
				delete(c.byIP, k)
			}
		}
		if len(c.byIP) >= 1024 {
			for k := range c.byIP {
				delete(c.byIP, k)
				break
			}
		}
	}
	entry, ok := c.byIP[key]
	if !ok || time.Since(entry.updatedAt) > 120*time.Second {
		c.byIP[key] = &tlsOrderEntry{
			lastOrder: order,
			connCount: 1,
			changed:   false,
			updatedAt: time.Now(),
		}
		return nil, 1
	}
	entry.connCount++
	entry.updatedAt = time.Now()
	if entry.lastOrder != order {
		entry.changed = true
		entry.lastOrder = order
	}
	res := entry.changed
	return &res, entry.connCount
}

type navCache struct {
	mu   sync.Mutex
	byIP map[string]*NavFingerprint
}

func newNavCache() *navCache {
	return &navCache{byIP: make(map[string]*NavFingerprint)}
}

func navKey(ip, ua string) string {
	if ip == "" {
		return ""
	}
	return ip + "|" + ua
}

func (c *navCache) set(ip, ua string, nav *NavFingerprint) {
	key := navKey(ip, ua)
	if c == nil || key == "" || nav == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.byIP) >= 1024 {
		cutoff := time.Now().Add(-120 * time.Second)
		for k, v := range c.byIP {
			if v.CapturedAt.Before(cutoff) {
				delete(c.byIP, k)
			}
		}
		if len(c.byIP) >= 1024 {
			for k := range c.byIP {
				delete(c.byIP, k)
				break
			}
		}
	}
	nav.CapturedAt = time.Now()
	c.byIP[key] = nav
}

func (c *navCache) get(ip, ua string) *NavFingerprint {
	key := navKey(ip, ua)
	if c == nil || key == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	nav, ok := c.byIP[key]
	if !ok {
		return nil
	}
	if time.Since(nav.CapturedAt) > 120*time.Second {
		delete(c.byIP, key)
		return nil
	}
	return nav
}

// trackedConn — розшифрований потік з'єднання разом із його відбитком.
// ConnectionState дає x/net/http2 доступ до TLS-стану, хоча сам об'єкт не є
// *tls.Conn.
type trackedConn struct {
	net.Conn
	fp      *ConnFingerprint
	tlsConn *tls.Conn
}

func (c *trackedConn) ConnectionState() tls.ConnectionState {
	return c.tlsConn.ConnectionState()
}

// chanListener віддає http.Server вже підготовлені HTTP/1.1-з'єднання.
type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
	done chan struct{}
	once sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{ch: make(chan net.Conn), addr: addr, done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}

// connServer приймає TCP, читає ClientHello й TCP-дані у власній горутині
// з'єднання (не блокуючи Accept), виконує штатний TLS handshake і
// маршрутизує за узгодженим ALPN: h2 → http2.Server, інакше → HTTP/1.1.
type connServer struct {
	tlsConfig     *tls.Config
	p0fSocket     string
	synCache      *synCache
	tlsOrderCache *tlsOrderCache
	handler       http.Handler
	h1Server      *http.Server
	h1Ln          *chanListener
	h2Server      *http2.Server
	baseCtx       context.Context

	mu      sync.Mutex
	h2Conns map[net.Conn]struct{}
}

func (cs *connServer) serve(ln net.Listener) error {
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go cs.handle(raw)
	}
}

func (cs *connServer) handle(raw net.Conn) {
	var remoteIP net.IP
	var remotePort uint16
	if addr, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
		remoteIP = addr.IP
		if addr.Port > 0 && addr.Port <= 65535 {
			remotePort = uint16(addr.Port)
		}
	}

	tcpFP := extractTCPFingerprint(raw, remoteIP, remotePort, cs.p0fSocket, cs.synCache)
	peekedConn, tlsFP := peekClientHello(raw)
	tlsConn := tls.Server(peekedConn, cs.tlsConfig)

	hsCtx, cancel := context.WithTimeout(cs.baseCtx, 10*time.Second)
	hsStart := time.Now()
	err := tlsConn.HandshakeContext(hsCtx)
	hsMicros := int(time.Since(hsStart).Microseconds())
	if hsMicros < 1 {
		hsMicros = 1
	}
	cancel()
	if err != nil {
		if logFingerprints && tlsFP != nil {
			log.Printf("FP handshake-failed remote=%s ja4=%s ja3=%s alpn=%s err=%v",
				raw.RemoteAddr(), tlsFP.JA4, tlsFP.JA3, tlsFP.ALPN, err)
		}
		_ = tlsConn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	snooper := newH2SnooperConn(tlsConn)
	remoteIPStr := ""
	if remoteIP != nil {
		remoteIPStr = remoteIP.String()
	}
	var extOrderChanged *bool
	var tlsConnCount int
	if tlsFP != nil && tlsFP.RawExtsOrderHex != "" {
		extOrderChanged, tlsConnCount = cs.tlsOrderCache.observe(remoteIPStr, tlsFP.JA4, tlsFP.RawExtsOrderHex)
	}
	fp := &ConnFingerprint{
		TLS:                tlsFP,
		H2Snooper:          snooper,
		TCP:                tcpFP,
		NegotiatedVersion:  state.Version,
		NegotiatedALPN:     state.NegotiatedProtocol,
		DidResume:          state.DidResume,
		RemoteIP:           remoteIPStr,
		TLSHandshakeMicros: hsMicros,
		TLSExtOrderChanged: extOrderChanged,
		TLSConnCount:       tlsConnCount,
	}
	tc := &trackedConn{Conn: snooper, fp: fp, tlsConn: tlsConn}

	if state.NegotiatedProtocol == "h2" {
		cs.mu.Lock()
		cs.h2Conns[tc] = struct{}{}
		cs.mu.Unlock()
		defer func() {
			cs.mu.Lock()
			delete(cs.h2Conns, tc)
			cs.mu.Unlock()
		}()
		cs.h2Server.ServeConn(tc, &http2.ServeConnOpts{
			Context:    context.WithValue(cs.baseCtx, connCtxKey{}, fp),
			BaseConfig: cs.h1Server,
			Handler:    cs.handler,
		})
		return
	}

	if !cs.h1Ln.push(tc) {
		_ = tc.Close()
	}
}

func (cs *connServer) closeH2Conns() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for c := range cs.h2Conns {
		_ = c.Close()
	}
}

// isDocumentNavigation повертає true лише для реального навігаційного
// GET-запиту документа (відсіює клієнтські Next.js RSC / prefetch / fetch-запити
// на "/", які йдуть із Accept: */* та без Upgrade-Insecure-Requests).
func isDocumentNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if r.Header.Get("Rsc") != "" ||
		r.Header.Get("Next-Router-State-Tree") != "" ||
		r.Header.Get("Next-Router-Prefetch") != "" ||
		r.Header.Get("Next-Router-Segment-Prefetch") != "" ||
		r.URL.Query().Has("_rsc") {
		return false
	}
	if mode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")); mode != "" {
		if !strings.EqualFold(mode, "navigate") {
			return false
		}
		if dest := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")); dest != "" {
			return strings.EqualFold(dest, "document") || strings.EqualFold(dest, "iframe")
		}
		return true
	}
	return r.URL.Path == "/"
}

// fingerprintHandler прив'язує HTTP-відбиток (JA4H, порядок заголовків) до
// конкретного запиту/потоку, а не до з'єднання.
func fingerprintHandler(next http.Handler, navs *navCache, quicPort string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqFP *RequestFingerprint
		if fp, ok := r.Context().Value(connCtxKey{}).(*ConnFingerprint); ok && fp != nil && fp.H2Snooper != nil {
			reqFP = fp.H2Snooper.Lookup(r.Method, r.RequestURI)
			if reqFP != nil {
				r = r.WithContext(context.WithValue(r.Context(), reqCtxKey{}, reqFP))
			}
			isNav := isDocumentNavigation(r)
			if isNav && fp.RemoteIP != "" {
				navOrder := ""
				if reqFP != nil {
					navOrder = reqFP.HeaderOrder
				}
				navs.set(fp.RemoteIP, r.UserAgent(), &NavFingerprint{
					Accept:                  r.Header.Get("Accept"),
					SecFetchUser:            r.Header.Get("Sec-Fetch-User"),
					UpgradeInsecureRequests: r.Header.Get("Upgrade-Insecure-Requests"),
					Priority:                r.Header.Get("Priority"),
					HeaderOrder:             navOrder,
				})
				if quicPort != "" {
					w.Header().Add("Alt-Svc", "h3=\":"+quicPort+"\"; ma=60")
				}
			}
			if logFingerprints && r.URL.Path == "/" {
				akamai := ""
				if h2 := fp.H2Snooper.Fingerprint(); h2 != nil {
					akamai = h2.AkamaiFP
				}
				ja4, ja3 := "", ""
				if fp.TLS != nil {
					ja4, ja3 = fp.TLS.JA4, fp.TLS.JA3
				}
				ja4h := ""
				if reqFP != nil {
					ja4h = reqFP.JA4H
				}
				log.Printf("FP request proto=%s ja4=%s ja3=%s akamai=%q ja4h=%s rtt_us=%d tcp_opts=%s ua=%q",
					r.Proto, ja4, ja3, akamai, ja4h, fp.TCP.RTTMicros, fp.TCP.Options, r.UserAgent())
			}
		}
		next.ServeHTTP(w, r)
	})
}

// applyFingerprintHeaders записує службові заголовки для upstream.
func applyFingerprintHeaders(req *http.Request, sharedSecret string, navs *navCache, quics *quicCache) {
	stripUntrustedHeaders(req.Header)
	req.Header.Set("X-Forwarded-Proto", "https")
	// Next.js будує абсолютні URL (редіректи middleware) з X-Forwarded-Host;
	// без нього редірект вів би на внутрішню адресу upstream (localhost:3000).
	// Значення беремо з Host самого з'єднання, клієнтський заголовок не довіряємо.
	if req.Host != "" {
		req.Header.Set("X-Forwarded-Host", req.Host)
	} else {
		req.Header.Del("X-Forwarded-Host")
	}

	// Секрет додаємо до кожного запиту, навіть без відбитка з'єднання:
	// за ним застосунок відрізняє трафік через Go-проксі від прямого (Traefik).
	if sharedSecret != "" {
		req.Header.Set("X-Proxy-Secret", sharedSecret)
	}

	fp, ok := req.Context().Value(connCtxKey{}).(*ConnFingerprint)
	if !ok || fp == nil {
		return
	}
	if fp.TLS != nil {
		if fp.TLS.JA4 != "" {
			req.Header.Set("X-TLS-JA4", fp.TLS.JA4)
		}
		if fp.TLS.JA4Raw != "" {
			req.Header.Set("X-TLS-JA4-RAW", fp.TLS.JA4Raw)
		}
		if fp.TLS.JA3 != "" {
			req.Header.Set("X-TLS-JA3", fp.TLS.JA3)
		}
		if fp.TLS.JA3Text != "" {
			req.Header.Set("X-TLS-JA3-TEXT", fp.TLS.JA3Text)
		}
		req.Header.Set("X-TLS-GREASE", strconv.FormatBool(fp.TLS.HasGREASE))
		if fp.TLS.ALPN != "" {
			// Перший протокол, запропонований клієнтом у ClientHello.
			req.Header.Set("X-TLS-ALPN", fp.TLS.ALPN)
		}
		if fp.TLS.TLSVersion != "" {
			req.Header.Set("X-TLS-OFFERED-VERSION", fp.TLS.TLSVersion)
		}
		if fp.TLS.SupportedGroupsHex != "" {
			req.Header.Set("X-TLS-GROUPS", fp.TLS.SupportedGroupsHex)
		}
		if fp.TLS.CertCompAlgs != "" {
			req.Header.Set("X-TLS-CERT-COMP", fp.TLS.CertCompAlgs)
		}
		if fp.TLS.RawExtsOrderHex != "" {
			req.Header.Set("X-TLS-EXT-ORDER", fp.TLS.RawExtsOrderHex)
		}
		if fp.TLSExtOrderChanged != nil {
			req.Header.Set("X-TLS-EXT-ORDER-CHANGED", strconv.FormatBool(*fp.TLSExtOrderChanged))
		}
		if fp.TLSConnCount > 0 {
			req.Header.Set("X-TLS-CONN-COUNT", strconv.Itoa(fp.TLSConnCount))
		}
		req.Header.Set("X-TLS-ECH", strconv.FormatBool(fp.TLS.HasECH))
		req.Header.Set("X-TLS-PQ", strconv.FormatBool(fp.TLS.HasPQKeyExchange))
		req.Header.Set("X-TLS-LEGACY-KYBER", strconv.FormatBool(fp.TLS.HasLegacyKyber))
		if fp.TLS.FirstCipherHex != "" {
			req.Header.Set("X-TLS-FIRST-CIPHER", fp.TLS.FirstCipherHex)
		}
		if fp.TLS.KeyShareGroupsHex != "" {
			req.Header.Set("X-TLS-KEY-SHARE-GROUPS", fp.TLS.KeyShareGroupsHex)
			req.Header.Set("X-TLS-KEY-SHARE-LEN", strconv.Itoa(fp.TLS.KeyShareTotalLen))
			req.Header.Set("X-TLS-PQ-KEY-SHARE", strconv.FormatBool(fp.TLS.HasPQKeyShare))
		}
		req.Header.Set("X-TLS-PADDING", strconv.FormatBool(fp.TLS.HasPadding))
		req.Header.Set("X-TLS-SID-LEN", strconv.Itoa(fp.TLS.SessionIDLen))
		req.Header.Set("X-TLS-SESSION-TICKET", strconv.FormatBool(fp.TLS.HasSessionTicket))
		req.Header.Set("X-TLS-PSK", strconv.FormatBool(fp.TLS.HasPSK))
		req.Header.Set("X-TLS-EARLY-DATA", strconv.FormatBool(fp.TLS.HasEarlyData))
		if fp.TLS.PSKModesHex != "" {
			req.Header.Set("X-TLS-PSK-MODES", fp.TLS.PSKModesHex)
		}
	}
	req.Header.Set("X-TLS-DID-RESUME", strconv.FormatBool(fp.DidResume))
	if fp.TLSHandshakeMicros > 0 {
		req.Header.Set("X-TLS-RTT-US", strconv.Itoa(fp.TLSHandshakeMicros))
	}
	if name := tlsVersionName(fp.NegotiatedVersion); name != "" {
		req.Header.Set("X-TLS-VERSION", name)
	}
	if fp.NegotiatedALPN != "" {
		req.Header.Set("X-TLS-NEGOTIATED-ALPN", fp.NegotiatedALPN)
	}
	if p := req.Header.Get("Priority"); p != "" {
		req.Header.Set("X-HTTP-PRIORITY", p)
	}
	if fp.H2Snooper != nil {
		if h2 := fp.H2Snooper.Fingerprint(); h2 != nil {
			if h2.AkamaiFP != "" {
				req.Header.Set("X-H2-FP", h2.AkamaiFP)
			}
			if h2.AkamaiHash != "" {
				req.Header.Set("X-H2-AKAMAI-HASH", h2.AkamaiHash)
			}
			if h2.HasInitialWindowSize {
				req.Header.Set("X-H2-INIT-WINDOW", strconv.FormatUint(uint64(h2.InitialWindowSize), 10))
			}
			req.Header.Set("X-H2-CONN-WU-COUNT", strconv.Itoa(h2.ConnWindowUpdateCount))
			req.Header.Set("X-H2-STREAM-WU-COUNT", strconv.Itoa(h2.StreamWindowUpdateCount))
			if h2.StreamWindowUpdates != "" {
				req.Header.Set("X-H2-STREAM-WUS", h2.StreamWindowUpdates)
			}
		}
	}
	if reqFP, ok := req.Context().Value(reqCtxKey{}).(*RequestFingerprint); ok && reqFP != nil {
		req.Header.Set("X-HTTP-FP-SCOPE", "request")
		if reqFP.JA4H != "" {
			req.Header.Set("X-HTTP-JA4H", reqFP.JA4H)
		}
		if reqFP.HeaderOrder != "" {
			req.Header.Set("X-HTTP-HEADER-ORDER", reqFP.HeaderOrder)
		}
		if reqFP.HTTPVersion != "" {
			req.Header.Set("X-HTTP-VERSION", reqFP.HTTPVersion)
		}
		if reqFP.PseudoOrder != "" {
			req.Header.Set("X-H2-PSEUDO-ORDER", reqFP.PseudoOrder)
		}
		if reqFP.HeaderPriority != "" {
			req.Header.Set("X-H2-HEADER-PRIORITY", reqFP.HeaderPriority)
		}
		if reqFP.HTTPVersion == "HTTP/2.0" {
			req.Header.Set("X-H2-TE-TRAILERS", strconv.FormatBool(reqFP.HasTeTrailers))
			if reqFP.HpackLiteralCount > 0 {
				req.Header.Set("X-H2-HPACK-HUFFMAN", strconv.FormatBool(reqFP.HpackHuffmanCount > 0))
				req.Header.Set("X-H2-HPACK-STATS", strconv.Itoa(reqFP.HpackHuffmanCount)+"/"+strconv.Itoa(reqFP.HpackLiteralCount))
			}
		}
	} else {
		// Відбиток саме цього запиту не знайдено — нічого не успадковуємо.
		req.Header.Set("X-HTTP-FP-SCOPE", "unavailable")
		if req.ProtoMajor == 2 {
			req.Header.Set("X-HTTP-VERSION", "HTTP/2.0")
		} else if req.Proto != "" {
			req.Header.Set("X-HTTP-VERSION", req.Proto)
		}
	}
	if nav := navs.get(fp.RemoteIP, req.UserAgent()); nav != nil {
		if nav.Accept != "" {
			req.Header.Set("X-NAV-ACCEPT", nav.Accept)
		}
		if nav.HeaderOrder != "" {
			req.Header.Set("X-NAV-HEADER-ORDER", nav.HeaderOrder)
		}
		if nav.SecFetchUser != "" {
			req.Header.Set("X-NAV-SEC-FETCH-USER", nav.SecFetchUser)
		}
		if nav.UpgradeInsecureRequests != "" {
			req.Header.Set("X-NAV-UIR", nav.UpgradeInsecureRequests)
		}
		if nav.Priority != "" {
			req.Header.Set("X-NAV-PRIORITY", nav.Priority)
		}
	}
	if qfp := quics.getForTLS(fp.RemoteIP, fp.TLS); qfp != nil {
		if qfp.Version != "" {
			req.Header.Set("X-QUIC-VERSION", qfp.Version)
		}
		if qfp.JA4 != "" {
			req.Header.Set("X-QUIC-JA4", qfp.JA4)
		}
		if qfp.JA4Raw != "" {
			req.Header.Set("X-QUIC-JA4-RAW", qfp.JA4Raw)
		}
		if qfp.TransportParamsOrder != "" {
			req.Header.Set("X-QUIC-TP", qfp.TransportParamsOrder)
		}
		req.Header.Set("X-QUIC-GREASE-BIT", strconv.FormatBool(qfp.HasGreaseBit))
		req.Header.Set("X-QUIC-GOOGLE-PARAM", strconv.FormatBool(qfp.HasGoogleParam))
		if qfp.InitialMaxData > 0 {
			req.Header.Set("X-QUIC-MAX-DATA", strconv.FormatUint(qfp.InitialMaxData, 10))
		}
		if qfp.MaxIdleTimeout > 0 {
			req.Header.Set("X-QUIC-IDLE-TIMEOUT", strconv.FormatUint(qfp.MaxIdleTimeout, 10))
		}
	}
	if fp.TCP.Source != "" {
		req.Header.Set("X-TCP-SOURCE", fp.TCP.Source)
	}
	if fp.TCP.IPVersion > 0 {
		req.Header.Set("X-TCP-IP-VERSION", strconv.Itoa(fp.TCP.IPVersion))
	}
	if fp.TCP.TTL > 0 {
		ttl := fp.TCP.TTL
		// У мостовій мережі Docker хост пересилає SYN у контейнер і зменшує
		// TTL на 1; TCP_TTL_HOP_ADJUST повертає спостережене значення.
		if strings.HasPrefix(fp.TCP.Source, "syn_exact") && ttlHopAdjust > 0 {
			ttl += ttlHopAdjust
			req.Header.Set("X-TCP-TTL-ADJUST", strconv.Itoa(ttlHopAdjust))
		}
		req.Header.Set("X-TCP-TTL", strconv.Itoa(ttl))
	}
	if fp.TCP.RTTMicros > 0 {
		req.Header.Set("X-TCP-RTT-US", strconv.Itoa(fp.TCP.RTTMicros))
	}
	if fp.TCP.MSS > 0 {
		req.Header.Set("X-TCP-MSS", strconv.Itoa(fp.TCP.MSS))
	}
	if fp.TCP.MTU > 0 {
		req.Header.Set("X-TCP-MTU", strconv.Itoa(fp.TCP.MTU))
	}
	if fp.TCP.Window > 0 {
		req.Header.Set("X-TCP-Window", strconv.Itoa(fp.TCP.Window))
	}
	if fp.TCP.WScale > 0 {
		req.Header.Set("X-TCP-WSCALE", strconv.Itoa(fp.TCP.WScale))
	}
	if fp.TCP.Options != "" {
		req.Header.Set("X-TCP-OPTIONS", fp.TCP.Options)
	}
	if fp.TCP.JA4T != "" {
		req.Header.Set("X-TCP-JA4T", fp.TCP.JA4T)
	}
	if fp.TCP.OS != "" {
		req.Header.Set("X-TCP-OS", fp.TCP.OS)
	}
	if fp.TCP.P0f != "" {
		req.Header.Set("X-TCP-P0F", fp.TCP.P0f)
	}
	if fp.TCP.DFKnown {
		req.Header.Set("X-TCP-DF", strconv.FormatBool(fp.TCP.DF))
	}
	if strings.HasPrefix(fp.TCP.Source, "syn_exact") {
		req.Header.Set("X-TCP-ECN", strconv.FormatBool(fp.TCP.HasECN))
		if fp.TCP.HasTimestamp {
			req.Header.Set("X-TCP-TS-VAL", strconv.FormatUint(uint64(fp.TCP.TSVal), 10))
		}
	}
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "antidetect-proxy.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "antidetect-proxy.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

func stripUntrustedHeaders(h http.Header) {
	for key := range h {
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "X-TLS-") ||
			strings.HasPrefix(upper, "X-H2-") ||
			strings.HasPrefix(upper, "X-HTTP-") ||
			strings.HasPrefix(upper, "X-TCP-") ||
			strings.HasPrefix(upper, "X-NAV-") ||
			strings.HasPrefix(upper, "X-QUIC-") ||
			upper == "X-PROXY-SECRET" {
			h.Del(key)
		}
	}
}

// ttlHopAdjust — кількість хопів між мережевим інтерфейсом хоста та
// контейнером (TCP_TTL_HOP_ADJUST; 1 для мостової мережі Docker).
var ttlHopAdjust int

// logFingerprints — журналювати відбитки кожного запиту (PROXY_LOG_FINGERPRINTS).
var logFingerprints bool

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	listenAddr := envOr("PROXY_LISTEN_ADDR", ":8443")
	upstreamRaw := envOr("UPSTREAM_URL", "http://127.0.0.1:3000")
	p0fSocket := envOr("P0F_SOCKET_PATH", "/var/run/p0f.sock")
	synCaptureMode := envOr("TCP_SYN_CAPTURE", "auto")
	sharedSecret := strings.TrimSpace(os.Getenv("PROXY_SHARED_SECRET"))
	certFile := strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
	selfSigned := strings.EqualFold(strings.TrimSpace(os.Getenv("TLS_SELF_SIGNED")), "true")
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("TCP_TTL_HOP_ADJUST"))); err == nil && v >= 0 && v <= 8 {
		ttlHopAdjust = v
	}
	logFingerprints = strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_LOG_FINGERPRINTS")), "true")

	upstreamURL, err := url.Parse(upstreamRaw)
	if err != nil {
		log.Fatalf("invalid UPSTREAM_URL: %v", err)
	}

	acmePath := strings.TrimSpace(os.Getenv("TLS_ACME_JSON"))
	acmeDomain := strings.TrimSpace(os.Getenv("TLS_ACME_DOMAIN"))

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	stopAcme := make(chan struct{})
	defer close(stopAcme)

	switch {
	case certFile != "" && keyFile != "":
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Fatalf("failed loading TLS cert/key: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	case acmePath != "":
		// Сертифікат Traefik/Coolify з acme.json; поки його немає — самопідписаний.
		fallback, err := generateSelfSignedCert()
		if err != nil {
			log.Fatalf("failed generating fallback self-signed cert: %v", err)
		}
		store := newAcmeCertStore(acmePath, acmeDomain, &fallback)
		if n, err := store.reload(); err != nil {
			log.Printf("WARN: acme: %s not readable yet (%v); serving self-signed until Traefik issues a certificate", acmePath, err)
		} else {
			log.Printf("acme: loaded %d certificate(s) from %s", n, acmePath)
		}
		go store.watch(time.Minute, stopAcme)
		tlsCfg.GetCertificate = store.GetCertificate
	case selfSigned:
		cert, err := generateSelfSignedCert()
		if err != nil {
			log.Fatalf("failed generating self-signed cert: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
		log.Println("WARN: running with auto-generated self-signed TLS certificate")
	default:
		log.Fatal("TLS_CERT_FILE + TLS_KEY_FILE, TLS_ACME_JSON or TLS_SELF_SIGNED=true is required")
	}

	cache := newSynCache()
	stopSyn := startSynCapture(listenAddr, synCaptureMode, cache)
	defer stopSyn()

	navs := newNavCache()
	tlsOrders := newTlsOrderCache()
	quics := newQuicCache()
	quicEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_QUIC_PROBE")), "true")
	quicPort := ""
	if quicEnabled {
		if _, p, err := net.SplitHostPort(listenAddr); err == nil {
			quicPort = p
		}
	}
	stopQuic := startQuicSniffer(listenAddr, quicEnabled, quics)
	defer stopQuic()

	rp := httputil.NewSingleHostReverseProxy(upstreamURL)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		// Довірені адреси формуємо заново з TCP-з'єднання: клієнтські
		// X-Forwarded-For / X-Real-IP / CF-Connecting-IP не пропускаємо.
		req.Header.Del("X-Real-IP")
		req.Header.Del("CF-Connecting-IP")
		req.Header.Del("Forwarded")
		if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
			req.Header.Set("X-Real-IP", host)
		}
		applyFingerprintHeaders(req, sharedSecret, navs, quics)
	}
	// ReverseProxy дописує X-Forwarded-For з RemoteAddr; попереднє значення
	// від клієнта прибираємо, щоб ланцюг починався з перевіреної адреси.
	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Forwarded-For")
		rp.ServeHTTP(w, r)
	})

	tcpLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("failed listening on %s: %v", listenAddr, err)
	}

	handler := fingerprintHandler(baseHandler, navs, quicPort)
	h1Ln := newChanListener(tcpLn.Addr())
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*trackedConn); ok {
				return context.WithValue(ctx, connCtxKey{}, tc.fp)
			}
			return ctx
		},
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	cs := &connServer{
		tlsConfig:     tlsCfg,
		p0fSocket:     p0fSocket,
		synCache:      cache,
		tlsOrderCache: tlsOrders,
		handler:       handler,
		h1Server:      srv,
		h1Ln:          h1Ln,
		h2Server:      &http2.Server{IdleTimeout: 120 * time.Second},
		baseCtx:       baseCtx,
		h2Conns:       make(map[net.Conn]struct{}),
	}

	go func() {
		if err := srv.Serve(h1Ln); err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
			log.Printf("http/1.1 server error: %v", err)
		}
	}()

	go func() {
		log.Printf("antidetect Go TLS/H2/JA4H/JA4T inspector listening on %s -> %s", listenAddr, upstreamRaw)
		if err := cs.serve(tcpLn); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	_ = tcpLn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	cs.closeH2Conns()
	cancelBase()
}
