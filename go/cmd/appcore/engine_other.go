//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func driverSelftest() []checkResult {
	return []checkResult{
		{"WinDivert SOCKET open (sniff|recv_only)", errSkipDriver},
		{"WinDivert NETWORK open + SetParam", errSkipDriver},
	}
}

func runEngine(cfg *config, proc *processor, rel *relay, lg *logger,
	stop <-chan struct{}, onReady func()) (int, error) {
	return 8, errors.New("appcore capture engine is Windows-only (WinDivert); use --selftest on this platform")
}
