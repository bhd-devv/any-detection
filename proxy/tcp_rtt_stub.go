//go:build !linux && !darwin

package main

import "net"

func socketRTTMicros(_ net.Conn) int { return 0 }
