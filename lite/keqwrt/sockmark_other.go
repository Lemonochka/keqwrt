//go:build !linux

package keqwrt

import (
	"sync"
	"syscall"
)

var inProcStateMu sync.Mutex

func systemMemoryBytes() uint64 {
	return 0
}

func setSocketMarkRaw(_ syscall.RawConn, _ int) error {
	return nil
}

func lockStateFile(_ string) func() {
	inProcStateMu.Lock()
	return func() { inProcStateMu.Unlock() }
}

func hasLowFlashSpace(_ string) bool {
	return false
}
