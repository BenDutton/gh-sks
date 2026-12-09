package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/BenDutton/gh-sks/internal/colour"
)

// consoleHandler formats slog records for human reading in terminals and
// systemd journalctl. When journal is true, each line is prefixed with a
// syslog priority tag (<3>, <4>, <6>, <7>) so journalctl applies native
// severity filtering and coloring without duplicating timestamps.
type consoleHandler struct {
	mu      *sync.Mutex
	w       io.Writer
	level   slog.Leveler
	journal bool
	colour  colour.Palette
	attrs   []slog.Attr
	groups  []string
}

func newLogger(w io.Writer) *slog.Logger {
	h := &consoleHandler{
		mu:      &sync.Mutex{},
		w:       w,
		level:   slog.LevelInfo,
		journal: os.Getenv("JOURNAL_STREAM") != "",
	}
	// journalctl colours by priority itself.
	if !h.journal {
		h.colour = colour.For(w)
	}
	return slog.New(h)
}

func (h *consoleHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *consoleHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	if h.journal {
		b.WriteString(journalPrefix(r.Level))
	}
	b.WriteString(h.colour.Paint(levelStyle(r.Level), levelLabel(r.Level)))
	b.WriteString("  ")
	b.WriteString(r.Message)

	var errVal string
	var fields []string
	collect := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		key := a.Key
		if len(h.groups) > 0 {
			key = strings.Join(h.groups, ".") + "." + key
		}
		if key == "err" && errVal == "" {
			errVal = a.Value.String()
			return
		}
		fields = append(fields, key+"="+formatValue(a.Value))
	}
	for _, a := range h.attrs {
		collect(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collect(a)
		return true
	})

	if len(fields) > 0 {
		b.WriteString("  ")
		b.WriteString(h.colour.Dim(strings.Join(fields, " ")))
	}
	if errVal != "" {
		b.WriteString(": ")
		b.WriteString(errVal)
	}
	b.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *consoleHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := *h
	cp.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &cp
}

func (h *consoleHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	cp := *h
	cp.groups = append(append([]string(nil), h.groups...), name)
	return &cp
}

func levelLabel(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN "
	case l >= slog.LevelInfo:
		return "INFO "
	default:
		return "DEBUG"
	}
}

func levelStyle(l slog.Level) colour.Style {
	switch {
	case l >= slog.LevelError:
		return colour.Red
	case l >= slog.LevelWarn:
		return colour.Yellow
	case l >= slog.LevelInfo:
		return colour.Cyan
	default:
		return colour.Dim
	}
}

func journalPrefix(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "<3>"
	case l >= slog.LevelWarn:
		return "<4>"
	case l >= slog.LevelInfo:
		return "<6>"
	default:
		return "<7>"
	}
}

func formatValue(v slog.Value) string {
	s := fmt.Sprint(v.Any())
	if s == "" || strings.ContainsAny(s, " \t\n\r\"") {
		return strconv.Quote(s)
	}
	return s
}
