package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// acmeCertStore читає сертифікати, які Traefik (проксі Coolify) отримав у
// Let's Encrypt і зберіг у acme.json, і віддає їх за SNI. Так домен достатньо
// вказати в Coolify: Traefik сам отримує й оновлює сертифікат, а Go-проксі,
// що приймає TLS напряму (щоб бачити відбиток браузера), бере той самий.
type acmeCertStore struct {
	path     string
	domain   string // якщо задано, віддаємо лише сертифікат цього домену
	fallback *tls.Certificate

	mu      sync.RWMutex
	certs   []acmeLoadedCert
	modTime time.Time
	size    int64
}

type acmeLoadedCert struct {
	names []string // main + sans, у нижньому регістрі
	cert  *tls.Certificate
}

// Формат Traefik v2/v3: { "<resolver>": { "Certificates": [ { "domain": {
// "main", "sans" }, "certificate": base64(PEM), "key": base64(PEM) } ] } }.
type acmeResolver struct {
	Certificates []struct {
		Domain struct {
			Main string   `json:"main"`
			SANs []string `json:"sans"`
		} `json:"domain"`
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	} `json:"Certificates"`
}

func newAcmeCertStore(path, domain string, fallback *tls.Certificate) *acmeCertStore {
	return &acmeCertStore{
		path:     path,
		domain:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")),
		fallback: fallback,
	}
}

// parseAcmeJSON розбирає вміст acme.json. Пошкоджені або прострочені записи
// пропускаються, щоб один поганий сертифікат не ламав решту.
func parseAcmeJSON(data []byte, now time.Time) ([]acmeLoadedCert, error) {
	var resolvers map[string]json.RawMessage
	if err := json.Unmarshal(data, &resolvers); err != nil {
		return nil, fmt.Errorf("acme.json: %w", err)
	}
	var out []acmeLoadedCert
	for _, raw := range resolvers {
		var r acmeResolver
		if err := json.Unmarshal(raw, &r); err != nil {
			continue
		}
		for _, c := range r.Certificates {
			certPEM, err1 := base64.StdEncoding.DecodeString(c.Certificate)
			keyPEM, err2 := base64.StdEncoding.DecodeString(c.Key)
			if err1 != nil || err2 != nil {
				continue
			}
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				continue
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil || now.After(leaf.NotAfter) {
				continue
			}
			pair.Leaf = leaf
			names := []string{strings.ToLower(c.Domain.Main)}
			for _, s := range c.Domain.SANs {
				names = append(names, strings.ToLower(s))
			}
			p := pair
			out = append(out, acmeLoadedCert{names: names, cert: &p})
		}
	}
	return out, nil
}

func hostMatches(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(host, suffix) {
			label := strings.TrimSuffix(host, suffix)
			return label != "" && !strings.Contains(label, ".")
		}
	}
	return false
}

// pick повертає сертифікат для імені або nil.
func (s *acmeCertStore) pick(name string) *tls.Certificate {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if s.domain != "" {
		if name != "" && name != s.domain {
			return nil
		}
		name = s.domain
	}
	if name == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best *tls.Certificate
	for _, c := range s.certs {
		for _, n := range c.names {
			if hostMatches(n, name) {
				// Точний збіг переважає wildcard; серед однакових — найпізніший термін.
				if best == nil || n == name || c.cert.Leaf.NotAfter.After(best.Leaf.NotAfter) {
					best = c.cert
				}
				if n == name {
					return best
				}
			}
		}
	}
	return best
}

// reload перечитує файл, якщо він змінився. Повертає кількість сертифікатів.
func (s *acmeCertStore) reload() (int, error) {
	st, err := os.Stat(s.path)
	if err != nil {
		return 0, err
	}
	s.mu.RLock()
	unchanged := st.ModTime().Equal(s.modTime) && st.Size() == s.size
	n := len(s.certs)
	s.mu.RUnlock()
	if unchanged {
		return n, nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return 0, err
	}
	certs, err := parseAcmeJSON(data, time.Now())
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.certs = certs
	s.modTime = st.ModTime()
	s.size = st.Size()
	s.mu.Unlock()
	return len(certs), nil
}

func (s *acmeCertStore) watch(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			before := s.count()
			n, err := s.reload()
			if err != nil {
				log.Printf("acme: reload %s: %v", s.path, err)
			} else if n != before {
				log.Printf("acme: loaded %d certificate(s) from %s", n, s.path)
			}
		}
	}
}

func (s *acmeCertStore) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.certs)
}

// GetCertificate для tls.Config: сертифікат Traefik за SNI, інакше —
// запасний (самопідписаний), щоб проксі працював, доки Traefik ще не отримав
// сертифікат.
func (s *acmeCertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := s.pick(hello.ServerName); c != nil {
		return c, nil
	}
	if s.fallback != nil {
		return s.fallback, nil
	}
	return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
}
