// Package colour adds ANSI colours to terminal output.
//
// Colour is used only when the output is a terminal, and can be turned off
// with NO_COLOR (https://no-color.org) or forced on with CLICOLOR_FORCE or
// FORCE_COLOR. Every styled string carries escape codes of the same length,
// so a tabwriter column whose cells are all styled stays aligned.
package colour

import (
	"io"
	"os"
)

// Style is a two-digit SGR parameter. Keeping every parameter two digits
// long keeps every escape sequence the same length.
type Style string

const (
	None   Style = "39" // default foreground: a no-op that keeps widths even
	Bold   Style = "01"
	Dim    Style = "02"
	Red    Style = "31"
	Green  Style = "32"
	Yellow Style = "33"
	Cyan   Style = "36"
)

const reset = "\x1b[0m"

// Palette paints strings when enabled. The zero value paints nothing.
type Palette struct {
	Enabled bool
}

// Off is a palette that leaves text unchanged.
var Off = Palette{}

// For returns a palette for w, enabled if w is a colour-capable terminal.
func For(w io.Writer) Palette {
	return Palette{Enabled: enabled(w, os.Getenv)}
}

func enabled(w io.Writer, getenv func(string) string) bool {
	if getenv("NO_COLOR") != "" {
		return false
	}
	for _, k := range []string{"CLICOLOR_FORCE", "FORCE_COLOR"} {
		if v := getenv(k); v != "" && v != "0" && v != "false" {
			return true
		}
	}
	if getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// Paint wraps s in style s.
func (p Palette) Paint(st Style, s string) string {
	if !p.Enabled {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + reset
}

func (p Palette) Bold(s string) string   { return p.Paint(Bold, s) }
func (p Palette) Dim(s string) string    { return p.Paint(Dim, s) }
func (p Palette) Red(s string) string    { return p.Paint(Red, s) }
func (p Palette) Green(s string) string  { return p.Paint(Green, s) }
func (p Palette) Yellow(s string) string { return p.Paint(Yellow, s) }
func (p Palette) Cyan(s string) string   { return p.Paint(Cyan, s) }
