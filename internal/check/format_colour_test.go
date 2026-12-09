package check

import (
	"testing"

	"github.com/BenDutton/gh-sks/internal/colour"
)

func TestFormatColour(t *testing.T) {
	p := Problem{Line: 3, Severity: Error, Message: "bad\x1b line"}
	if got, want := p.FormatColour("f", colour.Off), p.Format("f"); got != want {
		t.Fatalf("FormatColour(Off) = %q, want %q", got, want)
	}
	want := `f:3: ` + "\x1b[31merror\x1b[0m" + `: bad\x1b line`
	if got := p.FormatColour("f", colour.Palette{Enabled: true}); got != want {
		t.Fatalf("FormatColour = %q, want %q", got, want)
	}
}
