package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeAcmeEntry(t *testing.T, main string, sans []string, notAfter time.Time) map[string]any {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: main},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     append([]string{main}, sans...),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return map[string]any{
		"domain":      map[string]any{"main": main, "sans": sans},
		"certificate": base64.StdEncoding.EncodeToString(certPEM),
		"key":         base64.StdEncoding.EncodeToString(keyPEM),
		"Store":       "default",
	}
}

func writeAcme(t *testing.T, path string, entries ...map[string]any) {
	t.Helper()
	doc := map[string]any{
		"letsencrypt": map[string]any{
			"Account":      map[string]any{"Email": ""},
			"Certificates": entries,
		},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func cn(c *tls.Certificate) string {
	if c == nil || c.Leaf == nil {
		return ""
	}
	return c.Leaf.Subject.CommonName
}

func TestAcmeStorePicksBySNI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.json")
	future := time.Now().Add(60 * 24 * time.Hour)
	writeAcme(t, path,
		makeAcmeEntry(t, "inspector.test", nil, future),
		makeAcmeEntry(t, "*.wild.test", nil, future),
		makeAcmeEntry(t, "expired.test", nil, time.Now().Add(-time.Hour)),
		map[string]any{"domain": map[string]any{"main": "broken.test"}, "certificate": "!!", "key": "!!"},
	)
	fallback, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	s := newAcmeCertStore(path, "", &fallback)
	n, err := s.reload()
	if err != nil || n != 2 {
		t.Fatalf("reload = %d, %v; want 2 valid certs", n, err)
	}

	got, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "Inspector.Test"})
	if cn(got) != "inspector.test" {
		t.Fatalf("SNI inspector.test -> %q", cn(got))
	}
	got, _ = s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.wild.test"})
	if cn(got) != "*.wild.test" {
		t.Fatalf("wildcard -> %q", cn(got))
	}
	for _, name := range []string{"a.b.wild.test", "expired.test", "other.test", ""} {
		got, _ = s.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if got != &fallback {
			t.Fatalf("SNI %q must use fallback, got %q", name, cn(got))
		}
	}
}

func TestAcmeStoreDomainRestrictionAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.json")
	future := time.Now().Add(60 * 24 * time.Hour)
	writeAcme(t, path, makeAcmeEntry(t, "other.test", nil, future))

	fallback, _ := generateSelfSignedCert()
	s := newAcmeCertStore(path, "inspector.test", &fallback)
	if _, err := s.reload(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "inspector.test"}); got != &fallback {
		t.Fatal("no cert for inspector.test yet: fallback expected")
	}

	// Traefik видав сертифікат — файл змінився.
	time.Sleep(10 * time.Millisecond)
	writeAcme(t, path,
		makeAcmeEntry(t, "other.test", nil, future),
		makeAcmeEntry(t, "inspector.test", nil, future),
	)
	_ = os.Chtimes(path, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if n, err := s.reload(); err != nil || n != 2 {
		t.Fatalf("reload after change = %d, %v", n, err)
	}
	if got, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "inspector.test"}); cn(got) != "inspector.test" {
		t.Fatalf("after reload -> %q", cn(got))
	}
	// Доступ за IP (без SNI) отримує сертифікат заданого домену.
	if got, _ := s.GetCertificate(&tls.ClientHelloInfo{}); cn(got) != "inspector.test" {
		t.Fatalf("empty SNI with TLS_ACME_DOMAIN -> %q", cn(got))
	}
	// Інші домени сервера через проксі не віддаються.
	if got, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.test"}); got != &fallback {
		t.Fatal("other.test must not be served when TLS_ACME_DOMAIN is set")
	}
}
