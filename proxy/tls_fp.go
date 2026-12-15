package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

type TLSFingerprint struct {
	JA3                string
	JA3Text            string
	JA4                string
	JA4Raw             string
	RawExtsOrderHex    string
	ALPN               string
	TLSVersion         string
	HasGREASE          bool
	CiphersCount       int
	ExtensionsCount    int
	SupportedGroupsHex string
	CertCompAlgs       string
	HasECH             bool
	HasPQKeyExchange   bool
	HasLegacyKyber     bool
	FirstCipherHex     string
	KeyShareGroupsHex  string
	KeyShareTotalLen   int
	HasPQKeyShare      bool
	HasPadding         bool
	SessionIDLen       int
	HasSessionTicket   bool
	HasPSK             bool
	HasEarlyData       bool
	PSKModesHex        string
	QuicTransportRaw   []byte
}

type prefixConn struct {
	net.Conn
	prefix []byte
	offset int
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.offset < len(c.prefix) {
		n := copy(p, c.prefix[c.offset:])
		c.offset += n
		return n, nil
	}
	return c.Conn.Read(p)
}

func isGREASE(v uint16) bool {
	return (v & 0x0f0f) == 0x0a0a
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func tlsVersionLabel(code string) string {
	switch code {
	case "13":
		return "TLS 1.3"
	case "12":
		return "TLS 1.2"
	case "11":
		return "TLS 1.1"
	case "10":
		return "TLS 1.0"
	default:
		return ""
	}
}

// maxClientHelloBytes обмежує обсяг буферизованого ClientHello (кілька
// TLS-записів, напр. постквантові key_share розміром >16 КіБ).
const maxClientHelloBytes = 64 * 1024

// peekClientHello читає ClientHello (з урахуванням фрагментації на кілька
// TLS-записів) і повертає з'єднання, яке віддасть усі вже прочитані байти
// TLS-серверу. Викликається в горутині з'єднання, а не в Accept.
func peekClientHello(conn net.Conn) (net.Conn, *TLSFingerprint) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var raw []byte       // усі прочитані байти (для повернення TLS-серверу)
	var handshake []byte // склеєні payload записів типу handshake
	wrap := func() net.Conn {
		if len(raw) == 0 {
			return conn
		}
		return &prefixConn{Conn: conn, prefix: raw}
	}

	for {
		header := make([]byte, 5)
		n, err := io.ReadFull(conn, header)
		raw = append(raw, header[:n]...)
		if err != nil {
			return wrap(), nil
		}
		// 0x16 = TLS Handshake record
		if header[0] != 0x16 {
			return wrap(), nil
		}
		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recLen <= 0 || recLen > 16384+2048 || len(raw)+recLen > maxClientHelloBytes {
			return wrap(), nil
		}
		payload := make([]byte, recLen)
		n, err = io.ReadFull(conn, payload)
		raw = append(raw, payload[:n]...)
		if err != nil {
			return wrap(), nil
		}
		handshake = append(handshake, payload...)

		if len(handshake) >= 4 {
			msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			total := 4 + msgLen
			if total > maxClientHelloBytes {
				return wrap(), nil
			}
			if len(handshake) >= total {
				return wrap(), parseClientHelloRecord(handshake[:total])
			}
		}
	}
}

func parseClientHelloRecord(data []byte) *TLSFingerprint {
	// Handshake header: type (1) + length (3)
	if len(data) < 4+2+32+1 {
		return nil
	}
	if data[0] != 0x01 {
		return nil
	}

	pos := 4
	legacyVersion := binary.BigEndian.Uint16(data[pos : pos+2])
	pos += 2
	// Skip 32-byte client random
	pos += 32

	// Session ID
	if pos >= len(data) {
		return nil
	}
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return nil
	}

	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || pos+csLen > len(data) {
		return nil
	}

	hasGREASE := false
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(data[pos+i : pos+i+2])
		if isGREASE(cs) {
			hasGREASE = true
		} else {
			ciphers = append(ciphers, cs)
		}
	}
	pos += csLen

	// Compression methods
	if pos >= len(data) {
		return nil
	}
	cmLen := int(data[pos])
	pos += 1 + cmLen

	var extensions []uint16
	var curves []uint16
	var keyShareGroups []uint16
	var pointFormats []uint8
	var sigAlgs []uint16
	var supportedVersions []uint16
	var certCompAlgs []uint16
	var pskModes []uint8
	var quicTransportRaw []byte
	hasSNI := false
	hasECH := false
	hasPQKeyExchange := false
	hasLegacyKyber := false
	hasX25519MLKEM768 := false
	hasPQKeyShare := false
	hasPadding := false
	keyShareTotalLen := 0
	hasSessionTicket := false
	hasPSK := false
	hasEarlyData := false
	alpn := ""

	if pos+2 <= len(data) {
		extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		extEnd := pos + extTotalLen
		if extEnd > len(data) {
			extEnd = len(data)
		}

		for pos+4 <= extEnd {
			extType := binary.BigEndian.Uint16(data[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				break
			}
			extData := data[pos : pos+extLen]
			pos += extLen

			if isGREASE(extType) {
				hasGREASE = true
			} else {
				extensions = append(extensions, extType)
			}

			switch extType {
			case 0x0000: // server_name
				hasSNI = true
			case 0x000a: // supported_groups
				if len(extData) >= 2 {
					l := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+l <= len(extData) {
						for i := 2; i+1 < 2+l; i += 2 {
							g := binary.BigEndian.Uint16(extData[i : i+2])
							if isGREASE(g) {
								hasGREASE = true
							} else {
								curves = append(curves, g)
								if g == 0x11ec || g == 0x6399 {
									hasPQKeyExchange = true
								}
								if g == 0x11ec {
									hasX25519MLKEM768 = true
								} else if g == 0x6399 {
									hasLegacyKyber = true
								}
							}
						}
					}
				}
			case 0x000b: // ec_point_formats
				if len(extData) >= 1 {
					l := int(extData[0])
					if 1+l <= len(extData) {
						for i := 1; i < 1+l; i++ {
							pointFormats = append(pointFormats, extData[i])
						}
					}
				}
			case 0x000d: // signature_algorithms
				if len(extData) >= 2 {
					l := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+l <= len(extData) {
						for i := 2; i+1 < 2+l; i += 2 {
							sa := binary.BigEndian.Uint16(extData[i : i+2])
							if isGREASE(sa) {
								hasGREASE = true
							} else {
								sigAlgs = append(sigAlgs, sa)
							}
						}
					}
				}
			case 0x0010: // ALPN
				if len(extData) >= 2 {
					l := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+l <= len(extData) && l > 1 {
						protoLen := int(extData[2])
						if 3+protoLen <= 2+l {
							alpn = string(extData[3 : 3+protoLen])
						}
					}
				}
			case 0x0015: // padding
				hasPadding = true
			case 0x001b: // compress_certificate
				if len(extData) >= 1 {
					l := int(extData[0])
					if 1+l <= len(extData) {
						for i := 1; i+1 < 1+l; i += 2 {
							certCompAlgs = append(certCompAlgs, binary.BigEndian.Uint16(extData[i:i+2]))
						}
					}
				}
			case 0x0023: // session_ticket
				hasSessionTicket = true
			case 0x0029: // pre_shared_key
				hasPSK = true
			case 0x002a: // early_data
				hasEarlyData = true
			case 0x002d: // psk_key_exchange_modes
				if len(extData) >= 1 {
					l := int(extData[0])
					if 1+l <= len(extData) {
						for i := 1; i < 1+l; i++ {
							pskModes = append(pskModes, extData[i])
						}
					}
				}
			case 0x002b: // supported_versions
				if len(extData) >= 1 {
					l := int(extData[0])
					if 1+l <= len(extData) {
						for i := 1; i+1 < 1+l; i += 2 {
							sv := binary.BigEndian.Uint16(extData[i : i+2])
							if isGREASE(sv) {
								hasGREASE = true
							} else {
								supportedVersions = append(supportedVersions, sv)
							}
						}
					}
				}
			case 0x0033: // key_share
				if len(extData) >= 2 {
					l := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+l <= len(extData) {
						kpos := 2
						kend := 2 + l
						for kpos+4 <= kend {
							grp := binary.BigEndian.Uint16(extData[kpos : kpos+2])
							klen := int(binary.BigEndian.Uint16(extData[kpos+2 : kpos+4]))
							kpos += 4
							if kpos+klen > kend {
								break
							}
							kpos += klen
							if isGREASE(grp) {
								hasGREASE = true
							} else {
								keyShareGroups = append(keyShareGroups, grp)
								keyShareTotalLen += klen
								if (grp == 0x11ec || grp == 0x6399) && klen >= 1000 {
									hasPQKeyShare = true
								}
							}
						}
					}
				}
			case 0x0039: // quic_transport_parameters
				quicTransportRaw = append([]byte(nil), extData...)
			case 0xfe0d: // encrypted_client_hello
				hasECH = true
			}
		}
	}

	// Build JA3
	ja3Text := strings.Join([]string{
		strconv.Itoa(int(legacyVersion)),
		joinUint16Dec(ciphers, "-"),
		joinUint16Dec(extensions, "-"),
		joinUint16Dec(curves, "-"),
		joinUint8Dec(pointFormats, "-"),
	}, ",")
	ja3Sum := md5.Sum([]byte(ja3Text))
	ja3Hash := hex.EncodeToString(ja3Sum[:])

	// Build JA4
	bestVer := legacyVersion
	for _, sv := range supportedVersions {
		if sv > bestVer {
			bestVer = sv
		}
	}
	verCode := tlsVersionCode(bestVer)
	sniChar := 'i'
	if hasSNI {
		sniChar = 'd'
	}

	cCount := len(ciphers)
	if cCount > 99 {
		cCount = 99
	}
	eCount := len(extensions)
	if eCount > 99 {
		eCount = 99
	}

	alpn2 := "00"
	if len(alpn) >= 2 {
		alpn2 = string([]byte{alpn[0], alpn[len(alpn)-1]})
	} else if len(alpn) == 1 {
		alpn2 = alpn + alpn
	}

	sortedCiphers := make([]string, 0, len(ciphers))
	for _, c := range ciphers {
		sortedCiphers = append(sortedCiphers, fmt.Sprintf("%04x", c))
	}
	sort.Strings(sortedCiphers)
	cipherHash12 := "000000000000"
	if len(sortedCiphers) > 0 {
		h := sha256.Sum256([]byte(strings.Join(sortedCiphers, ",")))
		cipherHash12 = hex.EncodeToString(h[:])[:12]
	}

	sortedExts := make([]string, 0, len(extensions))
	for _, e := range extensions {
		if e == 0x0000 || e == 0x0010 {
			continue
		}
		sortedExts = append(sortedExts, fmt.Sprintf("%04x", e))
	}
	sort.Strings(sortedExts)

	extInput := strings.Join(sortedExts, ",")
	if len(sigAlgs) > 0 {
		sigHex := make([]string, 0, len(sigAlgs))
		for _, sa := range sigAlgs {
			sigHex = append(sigHex, fmt.Sprintf("%04x", sa))
		}
		extInput = extInput + "_" + strings.Join(sigHex, ",")
	}
	extHash12 := "000000000000"
	if len(sortedExts) > 0 || len(sigAlgs) > 0 {
		h := sha256.Sum256([]byte(extInput))
		extHash12 = hex.EncodeToString(h[:])[:12]
	}

	ja4Prefix := fmt.Sprintf("t%s%c%02d%02d%s", verCode, sniChar, cCount, eCount, alpn2)
	ja4 := fmt.Sprintf("%s_%s_%s", ja4Prefix, cipherHash12, extHash12)
	ja4Raw := fmt.Sprintf("%s_%s_%s", ja4Prefix, strings.Join(sortedCiphers, ","), extInput)

	groupsHex := make([]string, 0, len(curves))
	for _, g := range curves {
		groupsHex = append(groupsHex, fmt.Sprintf("%04x", g))
	}

	ksGroupsHex := make([]string, 0, len(keyShareGroups))
	for _, g := range keyShareGroups {
		ksGroupsHex = append(ksGroupsHex, fmt.Sprintf("%04x", g))
	}

	rawExtsHex := make([]string, 0, len(extensions))
	for _, e := range extensions {
		rawExtsHex = append(rawExtsHex, fmt.Sprintf("%04x", e))
	}

	pskModesHexParts := make([]string, 0, len(pskModes))
	for _, m := range pskModes {
		pskModesHexParts = append(pskModesHexParts, fmt.Sprintf("%02x", m))
	}

	firstCipherHex := ""
	if len(ciphers) > 0 {
		firstCipherHex = fmt.Sprintf("%04x", ciphers[0])
	}

	return &TLSFingerprint{
		JA3:                ja3Hash,
		JA3Text:            ja3Text,
		JA4:                ja4,
		JA4Raw:             ja4Raw,
		RawExtsOrderHex:    strings.Join(rawExtsHex, ","),
		ALPN:               alpn,
		TLSVersion:         tlsVersionLabel(verCode),
		HasGREASE:          hasGREASE,
		CiphersCount:       len(ciphers),
		ExtensionsCount:    len(extensions),
		SupportedGroupsHex: strings.Join(groupsHex, ","),
		CertCompAlgs:       joinUint16Dec(certCompAlgs, ","),
		HasECH:             hasECH,
		HasPQKeyExchange:   hasPQKeyExchange,
		HasLegacyKyber:     hasLegacyKyber && !hasX25519MLKEM768,
		FirstCipherHex:     firstCipherHex,
		KeyShareGroupsHex:  strings.Join(ksGroupsHex, ","),
		KeyShareTotalLen:   keyShareTotalLen,
		HasPQKeyShare:      hasPQKeyShare,
		HasPadding:         hasPadding,
		SessionIDLen:       sidLen,
		HasSessionTicket:   hasSessionTicket,
		HasPSK:             hasPSK,
		HasEarlyData:       hasEarlyData,
		PSKModesHex:        strings.Join(pskModesHexParts, ","),
		QuicTransportRaw:   quicTransportRaw,
	}
}

func joinUint16Dec(vals []uint16, sep string) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, sep)
}

func joinUint8Dec(vals []uint8, sep string) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, sep)
}
