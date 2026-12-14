package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf

	maxQuicCacheEntries  = 1024
	quicCacheTTL         = 60 * time.Second
	maxQuicCryptoPending = 256
	maxQuicAsmChunks     = 32
	maxQuicStacksPerIP   = 4
)

var (
	// RFC 9001 §5.2 Initial Salt for QUIC v1
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	// RFC 9369 §3.3.1 Initial Salt for QUIC v2
	quicV2InitialSalt = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xdb,
	}
)

type QUICFingerprint struct {
	Version              string
	JA4                  string
	JA4Raw               string
	TransportParamsOrder string
	HasGreaseBit         bool
	HasGoogleParam       bool
	InitialMaxData       uint64
	MaxIdleTimeout       uint64
	CapturedAt           time.Time
}

type quicCryptoAssembler struct {
	chunks    map[uint64][]byte
	updatedAt time.Time
}

type quicCache struct {
	mu      sync.Mutex
	byIP    map[string][]*QUICFingerprint
	pending map[string]*quicCryptoAssembler
}

func newQuicCache() *quicCache {
	return &quicCache{
		byIP:    make(map[string][]*QUICFingerprint),
		pending: make(map[string]*quicCryptoAssembler),
	}
}

func quicStackKey(fp *QUICFingerprint) string {
	if fp == nil {
		return ""
	}
	if fp.HasGoogleParam || strings.Contains(fp.JA4Raw, "44cd") || strings.Contains(fp.JA4Raw, "4469") {
		return "chrome"
	}
	if !fp.HasGreaseBit && (strings.Contains(fp.JA4Raw, "001c") || strings.Contains(fp.JA4Raw, "0022")) {
		return "firefox"
	}
	return fp.JA4
}

func (c *quicCache) set(ip string, fp *QUICFingerprint) {
	if c == nil || ip == "" || fp == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.byIP) >= maxQuicCacheEntries {
		cutoff := now.Add(-quicCacheTTL)
		for k, list := range c.byIP {
			var alive []*QUICFingerprint
			for _, item := range list {
				if !item.CapturedAt.Before(cutoff) {
					alive = append(alive, item)
				}
			}
			if len(alive) == 0 {
				delete(c.byIP, k)
			} else {
				c.byIP[k] = alive
			}
		}
		if len(c.byIP) >= maxQuicCacheEntries {
			for k := range c.byIP {
				delete(c.byIP, k)
				break
			}
		}
	}
	fp.CapturedAt = now
	stackKey := quicStackKey(fp)
	var updated []*QUICFingerprint
	for _, existing := range c.byIP[ip] {
		if now.Sub(existing.CapturedAt) <= quicCacheTTL && quicStackKey(existing) != stackKey {
			updated = append(updated, existing)
		}
	}
	if len(updated) >= maxQuicStacksPerIP {
		updated = updated[len(updated)-maxQuicStacksPerIP+1:]
	}
	updated = append(updated, fp)
	c.byIP[ip] = updated
}

func (c *quicCache) getForTLS(ip string, tlsFP *TLSFingerprint) *QUICFingerprint {
	if c == nil || ip == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.byIP[ip]
	if len(list) == 0 {
		return nil
	}
	now := time.Now()
	var alive []*QUICFingerprint
	for _, item := range list {
		if now.Sub(item.CapturedAt) <= quicCacheTTL {
			alive = append(alive, item)
		}
	}
	if len(alive) == 0 {
		delete(c.byIP, ip)
		return nil
	}
	c.byIP[ip] = alive
	if len(alive) == 1 {
		return alive[0]
	}

	// За NAT на одному IP можуть співіснувати Chrome і Firefox: зіставляємо зі
	// стеком TLS або повертаємо nil при неоднозначності.
	if tlsFP == nil {
		return nil
	}
	tlsIsChrome := tlsFP.HasGREASE || strings.Contains(tlsFP.JA4Raw, "44cd") || strings.Contains(tlsFP.JA4Raw, "4469")
	tlsIsFirefox := !tlsFP.HasGREASE && (strings.Contains(tlsFP.JA4Raw, "001c") || strings.Contains(tlsFP.JA4Raw, "0022"))
	if !tlsIsChrome && !tlsIsFirefox {
		return nil
	}
	var matched *QUICFingerprint
	for _, candidate := range alive {
		sk := quicStackKey(candidate)
		if (tlsIsChrome && sk == "chrome") || (tlsIsFirefox && sk == "firefox") {
			if matched != nil {
				return nil
			}
			matched = candidate
		}
	}
	return matched
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	var info []byte
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)

	var okm []byte
	var prev []byte
	for counter := byte(1); len(okm) < length; counter++ {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

func deriveQuicInitialKeys(version uint32, dcid []byte) (key, iv, hp []byte, ok bool) {
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case quicVersion1:
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return nil, nil, nil, false
	}
	initialSecret := hkdfExtract(salt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	key = hkdfExpandLabel(clientSecret, keyLabel, nil, 16)
	iv = hkdfExpandLabel(clientSecret, ivLabel, nil, 12)
	hp = hkdfExpandLabel(clientSecret, hpLabel, nil, 16)
	return key, iv, hp, true
}

func readQuicVarint(b []byte) (val uint64, n int, ok bool) {
	if len(b) < 1 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, true
}

func parseQuicTransportParams(raw []byte) (orderHex string, hasGreaseBit, hasGoogleParam bool, maxData, maxIdle uint64) {
	var order []string
	pos := 0
	for pos < len(raw) {
		id, n1, ok1 := readQuicVarint(raw[pos:])
		if !ok1 {
			break
		}
		pos += n1
		pLen, n2, ok2 := readQuicVarint(raw[pos:])
		if !ok2 || uint64(pos+n2)+pLen > uint64(len(raw)) {
			break
		}
		pos += n2
		valBytes := raw[pos : pos+int(pLen)]
		pos += int(pLen)

		order = append(order, fmt.Sprintf("%x", id))
		switch id {
		case 0x01:
			if v, _, ok := readQuicVarint(valBytes); ok {
				maxIdle = v
			}
		case 0x04:
			if v, _, ok := readQuicVarint(valBytes); ok {
				maxData = v
			}
		case 0x2ab2:
			hasGreaseBit = true
		case 0x4752, 0x3129, 0x1823:
			hasGoogleParam = true
		}
	}
	return strings.Join(order, ","), hasGreaseBit, hasGoogleParam, maxData, maxIdle
}

type decryptedInitial struct {
	version uint32
	dcidHex string
	chunks  map[uint64][]byte
}

func decryptQuicInitialPacket(pkt []byte) *decryptedInitial {
	if len(pkt) < 20 {
		return nil
	}
	first := pkt[0]
	// Long header (bit 0x80) and fixed bit (0x40)
	if first&0xc0 != 0xc0 {
		return nil
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	pktType := (first >> 4) & 0x03
	switch version {
	case quicVersion1:
		if pktType != 0x00 {
			return nil
		}
	case quicVersion2:
		if pktType != 0x01 {
			return nil
		}
	default:
		return nil
	}

	pos := 5
	if pos >= len(pkt) {
		return nil
	}
	dcidLen := int(pkt[pos])
	pos++
	if pos+dcidLen >= len(pkt) || dcidLen > 20 {
		return nil
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if pos+scidLen > len(pkt) || scidLen > 20 {
		return nil
	}
	pos += scidLen

	tokenLen, nTok, okTok := readQuicVarint(pkt[pos:])
	if !okTok || uint64(pos+nTok)+tokenLen > uint64(len(pkt)) {
		return nil
	}
	pos += nTok + int(tokenLen)

	pktLen, nLen, okLen := readQuicVarint(pkt[pos:])
	if !okLen {
		return nil
	}
	pos += nLen

	pnOffset := pos
	if pnOffset+20 > len(pkt) || uint64(pnOffset)+pktLen > uint64(len(pkt)) {
		return nil
	}

	key, iv, hp, ok := deriveQuicInitialKeys(version, dcid)
	if !ok {
		return nil
	}

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil
	}
	sample := pkt[pnOffset+4 : pnOffset+20]
	mask := make([]byte, aes.BlockSize)
	hpBlock.Encrypt(mask, sample)

	unmaskedFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unmaskedFirst&0x03) + 1
	if pnOffset+pnLen >= len(pkt) || pktLen <= uint64(pnLen+16) {
		return nil
	}

	pnBytes := make([]byte, pnLen)
	for i := 0; i < pnLen; i++ {
		pnBytes[i] = pkt[pnOffset+i] ^ mask[1+i]
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = unmaskedFirst
	copy(aad[pnOffset:], pnBytes)

	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[len(nonce)-pnLen+i] ^= pnBytes[i]
	}

	payloadEnd := pnOffset + int(pktLen)
	ciphertext := pkt[pnOffset+pnLen : payloadEnd]

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil
	}

	chunks := make(map[uint64][]byte)
	fpos := 0
	for fpos < len(plaintext) {
		frameType, nFt, okFt := readQuicVarint(plaintext[fpos:])
		if !okFt {
			break
		}
		fpos += nFt
		switch frameType {
		case 0x00, 0x01: // PADDING / PING
			continue
		case 0x06: // CRYPTO
			offset, nOff, okOff := readQuicVarint(plaintext[fpos:])
			if !okOff {
				fpos = len(plaintext)
				break
			}
			fpos += nOff
			cLen, nCl, okCl := readQuicVarint(plaintext[fpos:])
			if !okCl || uint64(fpos+nCl)+cLen > uint64(len(plaintext)) {
				fpos = len(plaintext)
				break
			}
			fpos += nCl
			chunks[offset] = append([]byte(nil), plaintext[fpos:fpos+int(cLen)]...)
			fpos += int(cLen)
		default:
			fpos = len(plaintext)
		}
	}
	if len(chunks) == 0 {
		return nil
	}
	return &decryptedInitial{
		version: version,
		dcidHex: hex.EncodeToString(dcid),
		chunks:  chunks,
	}
}

func buildQuicFingerprint(version uint32, cryptoStream []byte) *QUICFingerprint {
	tlsFP := parseClientHelloRecord(cryptoStream)
	if tlsFP == nil {
		return nil
	}
	ja4 := tlsFP.JA4
	if strings.HasPrefix(ja4, "t") {
		ja4 = "q" + ja4[1:]
	}
	ja4Raw := tlsFP.JA4Raw
	if strings.HasPrefix(ja4Raw, "t") {
		ja4Raw = "q" + ja4Raw[1:]
	}
	tpOrder, hasGreaseBit, hasGoogleParam, maxData, maxIdle := parseQuicTransportParams(tlsFP.QuicTransportRaw)
	verName := "QUIC v1"
	if version == quicVersion2 {
		verName = "QUIC v2"
	}
	return &QUICFingerprint{
		Version:              verName,
		JA4:                  ja4,
		JA4Raw:               ja4Raw,
		TransportParamsOrder: tpOrder,
		HasGreaseBit:         hasGreaseBit,
		HasGoogleParam:       hasGoogleParam,
		InitialMaxData:       maxData,
		MaxIdleTimeout:       maxIdle,
	}
}

// parseQuicInitialPacket розшифровує одиночний (або повний) QUIC Initial пакет.
func parseQuicInitialPacket(pkt []byte) *QUICFingerprint {
	dec := decryptQuicInitialPacket(pkt)
	if dec == nil {
		return nil
	}
	firstChunk, ok := dec.chunks[0]
	if !ok || len(firstChunk) < 4 || firstChunk[0] != 0x01 {
		return nil
	}
	msgLen := int(firstChunk[1])<<16 | int(firstChunk[2])<<8 | int(firstChunk[3])
	total := 4 + msgLen
	if total > maxClientHelloBytes || total < 8 {
		return nil
	}
	buf := make([]byte, total)
	filled := make([]bool, total)
	for off, chunk := range dec.chunks {
		for i, b := range chunk {
			idx := int(off) + i
			if idx < total {
				buf[idx] = b
				filled[idx] = true
			}
		}
	}
	for _, f := range filled {
		if !f {
			return nil
		}
	}
	return buildQuicFingerprint(dec.version, buf)
}

func (c *quicCache) feedPacket(ip string, pkt []byte) *QUICFingerprint {
	dec := decryptQuicInitialPacket(pkt)
	if dec == nil || c == nil {
		return nil
	}

	c.mu.Lock()
	if len(c.pending) >= maxQuicCryptoPending {
		cutoff := time.Now().Add(-5 * time.Second)
		for k, v := range c.pending {
			if v.updatedAt.Before(cutoff) {
				delete(c.pending, k)
			}
		}
		for len(c.pending) >= maxQuicCryptoPending {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range c.pending {
				if oldestKey == "" || v.updatedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.updatedAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(c.pending, oldestKey)
		}
	}
	asm, exists := c.pending[dec.dcidHex]
	if !exists {
		asm = &quicCryptoAssembler{chunks: make(map[uint64][]byte)}
		c.pending[dec.dcidHex] = asm
	}
	asm.updatedAt = time.Now()
	for off, chunk := range dec.chunks {
		if off >= maxClientHelloBytes || off+uint64(len(chunk)) > maxClientHelloBytes {
			continue
		}
		if _, hasOff := asm.chunks[off]; !hasOff && len(asm.chunks) >= maxQuicAsmChunks {
			continue
		}
		asm.chunks[off] = chunk
	}

	head := asm.chunks[0]
	var assembled []byte
	complete := false
	if len(head) >= 4 && head[0] == 0x01 {
		msgLen := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		total := 4 + msgLen
		if total >= 8 && total <= maxClientHelloBytes {
			buf := make([]byte, total)
			filled := make([]bool, total)
			for off, chunk := range asm.chunks {
				for i, b := range chunk {
					idx := int(off) + i
					if idx < total {
						buf[idx] = b
						filled[idx] = true
					}
				}
			}
			complete = true
			for _, ok := range filled {
				if !ok {
					complete = false
					break
				}
			}
			if complete {
				assembled = buf
				delete(c.pending, dec.dcidHex)
			}
		}
	}
	c.mu.Unlock()

	if !complete {
		return nil
	}
	fp := buildQuicFingerprint(dec.version, assembled)
	if fp != nil {
		c.set(ip, fp)
	}
	return fp
}

// startQuicSniffer запускає пасивний UDP-приймач QUIC Initial (без повної HTTP/3
// реалізації — достатньо для зняття q13* JA4 та quic_transport_parameters).
func startQuicSniffer(listenAddr string, enabled bool, cache *quicCache) func() {
	if !enabled || cache == nil {
		return func() {}
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		log.Printf("quic sniffer disabled (addr %s): %v", listenAddr, err)
		return func() {}
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Printf("quic sniffer disabled (listen %s): %v", listenAddr, err)
		return func() {}
	}
	log.Printf("QUIC Initial sniffer listening on udp %s", listenAddr)

	stopCh := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if n < 20 || addr == nil {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			cache.feedPacket(addr.IP.String(), pkt)
		}
	}()

	return func() {
		close(stopCh)
		_ = pc.Close()
	}
}
