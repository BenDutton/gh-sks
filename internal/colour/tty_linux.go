package colour

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether f is a terminal. Like isatty, it asks the
// kernel for terminal attributes: a character device such as /dev/null is
// not a terminal and fails this.
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
