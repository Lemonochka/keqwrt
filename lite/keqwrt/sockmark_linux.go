//go:build linux

package keqwrt

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var inProcStateMu sync.Mutex

func systemMemoryBytes() uint64 {
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) != nil {
		return 0
	}
	return uint64(info.Totalram) * uint64(info.Unit)
}

func setSocketMarkRaw(c syscall.RawConn, mark int) error {
	var sysErr error
	if err := c.Control(func(fd uintptr) {
		sysErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return sysErr
}

func lockStateFile(lockPath string) func() {
	inProcStateMu.Lock()
	_ = os.MkdirAll(filepath.Dir(lockPath), 0755)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return func() { inProcStateMu.Unlock() }
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		inProcStateMu.Unlock()
	}
}

func hasLowFlashSpace(dir string) bool {
	if _, err := os.Stat("/tmp/keqwrt/xray.sqfs"); err == nil {
		return true
	}
	checkDir := dir
	for checkDir != "/" && checkDir != "." {
		if _, err := os.Stat(checkDir); err == nil {
			break
		}
		checkDir = filepath.Dir(checkDir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(checkDir, &st); err != nil {
		return false
	}
	return uint64(st.Bavail)*uint64(st.Bsize) < 4<<20
}
