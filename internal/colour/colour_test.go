package colour

import (
	"bytes"
	"strings"
	"testing"
	"text/tabwriter"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestEnabled(t *testing.T) {
	var buf bytes.Buffer
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"not a terminal", nil, false},
		{"forced", map[string]string{"CLICOLOR_FORCE": "1"}, true},
		{"force_color", map[string]string{"FORCE_COLOR": "1"}, true},
		{"force zero", map[string]string{"FORCE_COLOR": "0"}, false},
		{"no_color wins", map[string]string{"NO_COLOR": "1", "FORCE_COLOR": "1"}, false},
	}
	for _, tc := range cases {
		if got := enabled(&buf, env(tc.env)); got != tc.want {
			t.Errorf("%s: enabled = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOffLeavesTextAlone(t *testing.T) {
	if got := Off.Red("x"); got != "x" {
		t.Fatalf("Off.Red = %q", got)
	}
}

func TestPaint(t *testing.T) {
	p := Palette{Enabled: true}
	if got, want := p.Red("err"), "\x1b[31merr\x1b[0m"; got != want {
		t.Fatalf("Red = %q, want %q", got, want)
	}
}

// Every style adds the same number of bytes, so tabwriter columns line up
// once escape codes are stripped.
func TestTabwriterAlignment(t *testing.T) {
	p := Palette{Enabled: true}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	tw.Write([]byte(p.Bold("NAME") + "\t" + p.Bold("STATUS") + "\n"))
	tw.Write([]byte(p.Paint(None, "alice") + "\t" + p.Green("ok") + "\n"))
	tw.Write([]byte(p.Paint(None, "bo") + "\t" + p.Red("failed") + "\n"))
	tw.Flush()

	out := strip(b.String())
	want := "NAME   STATUS\nalice  ok\nbo     failed\n"
	if out != want {
		t.Fatalf("columns misaligned:\n%s\nwant:\n%s", out, want)
	}
}

func strip(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
