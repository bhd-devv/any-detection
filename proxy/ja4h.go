package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const ja4hZeroHash = "000000000000"

type WireHeader struct {
	Name  string
	Value string
}

type JA4HRequest struct {
	Method  string
	Version string
	HTTP2   bool
	Headers []WireHeader
}

func sha12(input string) string {
	if input == "" {
		return ja4hZeroHash
	}
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])[:12]
}

func clamp99(n int) string {
	if n < 0 {
		n = 0
	}
	if n > 99 {
		n = 99
	}
	return fmt.Sprintf("%02d", n)
}

func twoLower(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) >= 2 {
		return s[:2]
	}
	for len(s) < 2 {
		s += "0"
	}
	return s
}

func httpLanguage(lang string) string {
	if lang == "" {
		return "0000"
	}
	lang = strings.ReplaceAll(lang, "-", "")
	lang = strings.ReplaceAll(lang, ";", ",")
	lang = strings.ToLower(strings.TrimSpace(lang))
	if i := strings.IndexByte(lang, ','); i >= 0 {
		lang = lang[:i]
	}
	lang = strings.TrimSpace(lang)
	if lang == "" {
		return "0000"
	}
	if len(lang) > 4 {
		lang = lang[:4]
	}
	for len(lang) < 4 {
		lang += "0"
	}
	return lang
}

// computeJA4H computes the FoxIO JA4H fingerprint and wire header order list.
func computeJA4H(req *JA4HRequest) (string, string) {
	if req == nil {
		return "", ""
	}

	method := twoLower(req.Method)

	version := "11"
	if req.HTTP2 {
		version = "20"
	} else if req.Version != "" {
		v := strings.TrimSpace(req.Version)
		if i := strings.LastIndex(v, "/"); i >= 0 {
			v = v[i+1:]
		}
		v = strings.ReplaceAll(v, ".", "")
		if len(v) == 1 {
			v += "0"
		}
		if len(v) >= 2 {
			version = v[:2]
		}
	}

	cookieFlag := "n"
	refererFlag := "n"
	lang := ""
	langFound := false
	var cookieTokens []string
	var headerNamesForHash []string
	var allWireHeaderNames []string

	for _, h := range req.Headers {
		name := h.Name
		if name == "" || strings.HasPrefix(name, ":") {
			continue
		}
		allWireHeaderNames = append(allWireHeaderNames, name)

		ln := strings.ToLower(name)
		switch {
		case ln == "referer":
			refererFlag = "r"
		case strings.HasPrefix(ln, "cookie"):
			cookieFlag = "c"
			for _, part := range strings.Split(h.Value, ";") {
				if t := strings.TrimSpace(part); t != "" {
					cookieTokens = append(cookieTokens, t)
				}
			}
		default:
			if ln == "accept-language" && !langFound {
				lang = h.Value
				langFound = true
			}
			headerNamesForHash = append(headerNamesForHash, name)
		}
	}

	headerCount := clamp99(len(headerNamesForHash))
	a := method + version + cookieFlag + refererFlag + headerCount + httpLanguage(lang)
	b := sha12(strings.Join(headerNamesForHash, ","))

	type pair struct {
		name string
		kv   string
	}
	var pairs []pair
	for _, tok := range cookieTokens {
		name := tok
		if i := strings.IndexByte(tok, '='); i >= 0 {
			name = tok[:i]
		}
		pairs = append(pairs, pair{name: strings.TrimSpace(name), kv: tok})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].name < pairs[j].name
	})

	c := ja4hZeroHash
	d := ja4hZeroHash
	if cookieFlag == "c" && len(pairs) > 0 {
		names := make([]string, len(pairs))
		kvs := make([]string, len(pairs))
		for i, p := range pairs {
			names[i] = p.name
			kvs[i] = p.kv
		}
		c = sha12(strings.Join(names, ","))
		d = sha12(strings.Join(kvs, ","))
	}

	ja4h := a + "_" + b + "_" + c + "_" + d
	headerOrder := strings.Join(allWireHeaderNames, ",")
	if len(headerOrder) > 512 {
		headerOrder = headerOrder[:512]
	}

	return ja4h, headerOrder
}
