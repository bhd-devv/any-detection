package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	p0fQueryMagic = 0x50304601
	p0fRespMagic  = 0x50304602
	p0fStatusOK   = 0x10
)

type P0fResult struct {
	OSName      string
	OSFlavor    string
	LinkType    string
	Distance    int16
	InferredTTL int
	Summary     string
}

func cstr(b []byte) string {
	idx := bytes.IndexByte(b, 0)
	if idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

func queryP0f(socketPath string, ip net.IP) (*P0fResult, error) {
	if socketPath == "" || ip == nil {
		return nil, nil
	}

	conn, err := net.DialTimeout("unix", socketPath, 25*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(40 * time.Millisecond))

	var req [21]byte
	binary.LittleEndian.PutUint32(req[0:4], p0fQueryMagic)

	if v4 := ip.To4(); v4 != nil {
		req[4] = 0x04
		copy(req[5:9], v4)
	} else if v6 := ip.To16(); v6 != nil {
		req[4] = 0x06
		copy(req[5:21], v6)
	} else {
		return nil, fmt.Errorf("unsupported IP")
	}

	if _, err := conn.Write(req[:]); err != nil {
		return nil, err
	}

	var resp [232]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return nil, err
	}

	magic := binary.LittleEndian.Uint32(resp[0:4])
	status := binary.LittleEndian.Uint32(resp[4:8])
	if magic != p0fRespMagic || status != p0fStatusOK {
		return nil, nil
	}

	dist := int16(binary.LittleEndian.Uint16(resp[36:38]))
	osName := cstr(resp[40:72])
	osFlavor := cstr(resp[72:104])
	linkType := cstr(resp[168:200])

	inferredTTL := 0
	lowerOS := strings.ToLower(osName)
	if dist >= 0 && dist < 64 {
		if strings.Contains(lowerOS, "windows") {
			inferredTTL = 128 - int(dist)
		} else if osName != "" {
			inferredTTL = 64 - int(dist)
		}
	}

	summary := strings.TrimSpace(osName + " " + osFlavor)
	if linkType != "" {
		summary = fmt.Sprintf("%s (link=%s, dist=%d)", summary, linkType, dist)
	} else if summary != "" {
		summary = fmt.Sprintf("%s (dist=%d)", summary, dist)
	}

	return &P0fResult{
		OSName:      osName,
		OSFlavor:    osFlavor,
		LinkType:    linkType,
		Distance:    dist,
		InferredTTL: inferredTTL,
		Summary:     summary,
	}, nil
}
