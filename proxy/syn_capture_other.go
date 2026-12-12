//go:build !linux

package main

func startSynCapture(_ string, _ string, _ *synCache) func() {
	return func() {}
}
