//go:build !linux

package main

import "net"

func extractTCPFingerprint(
	conn net.Conn,
	remoteIP net.IP,
	remotePort uint16,
	p0fSocket string,
	cache *synCache,
) TCPFingerprint {
	var fp TCPFingerprint

	if rec := cache.Lookup(remoteIP, remotePort); rec != nil {
		fp.IPVersion = rec.IPVersion
		fp.TTL = rec.TTL
		fp.Window = int(rec.Window)
		fp.MSS = int(rec.MSS)
		fp.WScale = int(rec.WindowScale)
		fp.Options = rec.OptionsStr
		fp.JA4T = rec.JA4T
		fp.OS = rec.InferredOS
		fp.P0f = rec.Summary
		fp.DFKnown = rec.IPVersion == 4
		fp.DF = rec.DF
		fp.HasECN = rec.HasECN
		fp.HasTimestamp = rec.HasTimestamp
		fp.TSVal = rec.TSVal
		fp.Source = "syn_exact"
		if rec.MSS > 0 {
			overhead := 40
			if rec.IPVersion == 6 {
				overhead = 60
			}
			fp.MTU = int(rec.MSS) + overhead
		}
	}

	fp.RTTMicros = socketRTTMicros(conn)

	if p0fRes, err := queryP0f(p0fSocket, remoteIP); err == nil && p0fRes != nil {
		// TTL, який p0f виводить з припущеної ОС, не підставляємо як
		// спостережений: інакше він стає «доказом» власної ж гіпотези.
		if p0fRes.OSName != "" && fp.OS == "" {
			fp.OS = p0fRes.OSName
		}
		if fp.Source == "" {
			fp.Source = "p0f"
		} else {
			fp.Source += "+p0f"
		}
		if p0fRes.Summary != "" {
			if fp.P0f != "" {
				fp.P0f = fp.P0f + " | p0f: " + p0fRes.Summary
			} else {
				fp.P0f = p0fRes.Summary
			}
		}
	}

	return fp
}
