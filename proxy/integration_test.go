package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// startTestProxy піднімає справжній connServer на loopback. Обробник
// повертає службові заголовки, які отримав би upstream.
func startTestProxy(t *testing.T) (addr string, stop func()) {
	t.Helper()
	cert, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	navs := newNavCache()
	quics := newQuicCache()
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		out := r.Clone(r.Context())
		out.Header = r.Header.Clone()
		applyFingerprintHeaders(out, "", navs, quics)
		for _, k := range []string{
			"X-Http-Ja4h", "X-Http-Version", "X-Http-Fp-Scope", "X-Tls-Version",
			"X-Tls-Negotiated-Alpn", "X-Tls-Did-Resume", "X-Tls-Rtt-Us",
			"X-H2-Fp", "X-H2-Init-Window", "X-H2-Conn-Wu-Count",
			"X-H2-Te-Trailers", "X-H2-Hpack-Huffman", "X-H2-Hpack-Stats",
			"X-Nav-Accept",
		} {
			fmt.Fprintf(w, "%s=%s\n", k, out.Header.Get(k))
		}
	})
	handler := fingerprintHandler(echo, navs, "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h1Ln := newChanListener(ln.Addr())
	srv := &http.Server{
		Handler: handler,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*trackedConn); ok {
				return context.WithValue(ctx, connCtxKey{}, tc.fp)
			}
			return ctx
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cs := &connServer{
		tlsConfig:     tlsCfg,
		synCache:      newSynCache(),
		tlsOrderCache: newTlsOrderCache(),
		handler:       handler,
		h1Server:      srv,
		h1Ln:          h1Ln,
		h2Server:      &http2.Server{},
		baseCtx:       ctx,
		h2Conns:       map[net.Conn]struct{}{},
	}
	go func() { _ = srv.Serve(h1Ln) }()
	go func() { _ = cs.serve(ln) }()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		_ = srv.Close()
		cs.closeH2Conns()
		cancel()
	}
}

func parseEcho(t *testing.T, body string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			out[line[:i]] = line[i+1:]
		}
	}
	return out
}

func doReq(t *testing.T, c *http.Client, method, url string, body string) (*http.Response, map[string]string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Accept-Language", "uk-UA,uk;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, parseEcho(t, string(b))
}

func TestProxyHTTP2NegotiatedAndServed(t *testing.T) {
	addr, stop := startTestProxy(t)
	defer stop()

	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
		ForceAttemptHTTP2: true,
	}
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, h := doReq(t, c, "GET", "https://"+addr+"/a", "")
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatalf("expected 200 over HTTP/2, got %d %s", resp.StatusCode, resp.Proto)
	}
	if !strings.HasPrefix(h["X-Http-Ja4h"], "ge20") || h["X-Http-Fp-Scope"] != "request" {
		t.Fatalf("unexpected h2 GET fingerprint: %+v", h)
	}
	if h["X-Tls-Version"] != "TLS 1.3" || h["X-Tls-Negotiated-Alpn"] != "h2" {
		t.Fatalf("unexpected negotiated TLS: %+v", h)
	}
	if h["X-H2-Fp"] == "" || h["X-H2-Init-Window"] == "" {
		t.Fatalf("missing Akamai/H2 init window fingerprint: %+v", h)
	}
	if h["X-Tls-Did-Resume"] != "false" {
		t.Fatalf("expected X-Tls-Did-Resume=false on initial conn, got %q", h["X-Tls-Did-Resume"])
	}
	if h["X-H2-Te-Trailers"] != "false" && h["X-H2-Te-Trailers"] != "true" {
		t.Fatalf("expected X-H2-Te-Trailers header on h2 request, got %q", h["X-H2-Te-Trailers"])
	}
	if h["X-Tls-Rtt-Us"] == "" {
		t.Fatalf("expected X-Tls-Rtt-Us header, got empty")
	}
	if h["X-H2-Hpack-Huffman"] == "" || h["X-H2-Hpack-Stats"] == "" {
		t.Fatalf("expected X-H2-Hpack-Huffman and X-H2-Hpack-Stats headers on h2 request: %+v", h)
	}

	// Повторне використання з'єднання: POST має власний JA4H.
	_, h2 := doReq(t, c, "POST", "https://"+addr+"/b", `{"x":1}`)
	if !strings.HasPrefix(h2["X-Http-Ja4h"], "po20") {
		t.Fatalf("POST on reused h2 conn inherited fingerprint: %+v", h2)
	}

	// Паралельні потоки.
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			method := "GET"
			if i%2 == 1 {
				method = "POST"
			}
			_, h := doReq(t, c, method, fmt.Sprintf("https://%s/p%d", addr, i), map[bool]string{true: "", false: "body"}[method == "GET"])
			want := map[string]string{"GET": "ge20", "POST": "po20"}[method]
			if !strings.HasPrefix(h["X-Http-Ja4h"], want) {
				errs <- fmt.Sprintf("stream %d: %+v", i, h)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestProxyHTTP11KeepAlivePerRequestJA4H(t *testing.T) {
	addr, stop := startTestProxy(t)
	defer stop()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxConnsPerHost: 1,
	}
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, h := doReq(t, c, "GET", "https://"+addr+"/first", "")
	if resp.StatusCode != 200 || resp.ProtoMajor != 1 {
		t.Fatalf("expected 200 over HTTP/1.1, got %d %s", resp.StatusCode, resp.Proto)
	}
	if !strings.HasPrefix(h["X-Http-Ja4h"], "ge11") {
		t.Fatalf("unexpected GET fingerprint: %+v", h)
	}
	_, h2 := doReq(t, c, "POST", "https://"+addr+"/second", strings.Repeat("z", 5000))
	if !strings.HasPrefix(h2["X-Http-Ja4h"], "po11") {
		t.Fatalf("POST on keep-alive conn inherited GET fingerprint: %+v", h2)
	}
	_, h3 := doReq(t, c, "GET", "https://"+addr+"/third", "")
	if !strings.HasPrefix(h3["X-Http-Ja4h"], "ge11") {
		t.Fatalf("GET after body not parsed: %+v", h3)
	}
}

func TestPeekClientHelloFragmented(t *testing.T) {
	// ClientHello, розбитий на два TLS-записи, має розбиратися повністю,
	// а всі прочитані байти — повертатися TLS-серверу.
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	var exts []byte
	exts = appendExt(exts, 0x0000, []byte{0, 0})
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})
	exts = appendExt(exts, 0x0015, make([]byte, 600)) // padding
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)

	split := 100
	rec := func(p []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(p) >> 8), byte(len(p))}, p...)
	}
	wire := append(rec(hs[:split]), rec(hs[split:])...)

	server, client := net.Pipe()
	go func() { _, _ = client.Write(wire); _ = client.Close() }()
	conn, fp := peekClientHello(server)
	if fp == nil || !strings.HasPrefix(fp.JA4, "t13") {
		t.Fatalf("fragmented ClientHello not parsed: %+v", fp)
	}
	replayed, _ := io.ReadAll(conn)
	if string(replayed) != string(wire) {
		t.Fatalf("replayed %d bytes, want %d", len(replayed), len(wire))
	}
}
