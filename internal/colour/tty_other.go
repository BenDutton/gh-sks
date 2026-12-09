//go:build !linux

package colour

import "os"

// isTerminal is false off Linux, where gh-sks does not run; colour can
// still be forced with CLICOLOR_FORCE or FORCE_COLOR.
func isTerminal(*os.File) bool { return false }
