package terminal

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func startReader(l *Listener) (<-chan string, <-chan error) {
	ch, done := make(chan string, 32), make(chan error, 1)
	go func() {
		defer close(ch)
		buf := make([]byte, 4096)
		for {
			n, err := l.Read(buf)
			if n > 0 {
				ch <- string(buf[:n])
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	return ch, done
}

func waitFor(t *testing.T, ch <-chan string, prefix, needle string) {
	t.Helper()
	var b strings.Builder
	b.WriteString(prefix)
	if strings.Contains(b.String(), needle) {
		return
	}
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case s, ok := <-ch:
			if !ok {
				t.Fatalf("stream ended before %q; got:\n%s", needle, b.String())
			}
			b.WriteString(s)
			if strings.Contains(b.String(), needle) {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %q; got:\n%s", needle, b.String())
		}
	}
}

func TestReplayRingAndFilterUTF8(t *testing.T) {
	input := []byte("abcğüşiöç🚀\uE0B0XYZ")
	for capSize := 1; capSize <= len(input)+2; capSize++ {
		r := newReplayRing(capSize)
		for i := 0; i < len(input); i += 3 {
			end := i + 3
			if end > len(input) {
				end = len(input)
			}
			r.write(input[i:end])
		}
		got := r.snapshotUTF8()

		// Independently derive the exact expected trailing valid UTF-8 suffix.
		start := len(input) - capSize
		if start < 0 {
			start = 0
		}
		want := input[start:]
		for len(want) > 0 && !utf8.RuneStart(want[0]) {
			want = want[1:]
		}
		if !bytes.Equal(got, want) || !utf8.Valid(got) {
			t.Fatalf("cap=%d: got %x (%q), want %x (%q)", capSize, got, got, want, want)
		}
	}

	filterCases := []struct {
		in   []byte
		want string
	}{
		{nil, ""},
		{[]byte{0xFF, 0xFE, 0x80}, ""},
		{[]byte{0xC4}, ""},                                       // truncated 2-byte rune
		{append([]byte("ok 🚀 \uE0B0 ğüş"), 0xFF, 0x80, '!'), "ok 🚀 \uE0B0 ğüş!"},
	}
	for _, tc := range filterCases {
		cp := append([]byte(nil), tc.in...)
		if got := string(FilterInvalidUTF8(cp)); got != tc.want {
			t.Fatalf("FilterInvalidUTF8(%x) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWindowsTerminalMultiListenerReplayAndExit(t *testing.T) {
	term, cmd, err := Create("cotunnel", "1234")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer term.Close()
	if cmd != nil || !term.IsAlive() {
		t.Fatalf("unexpected initial state: cmd=%v alive=%v", cmd, term.IsAlive())
	}

	l1, err := term.Attach("L1")
	if err != nil {
		t.Fatalf("Attach L1 failed: %v", err)
	}
	l1Ch, l1Done := startReader(l1)
	// Use computed output (40+2 -> 42) so the assertion cannot pass on input echo.
	l1.Write([]byte("Write-Output ('REPLAY_' + (40+2) + '_ğüş')\r"))
	waitFor(t, l1Ch, "", "REPLAY_42_ğüş")

	// Detach L1; shell must stay alive.
	l1.Close()
	if err := <-l1Done; err != io.EOF {
		t.Fatalf("L1 expected io.EOF, got %v", err)
	}
	if !term.IsAlive() {
		t.Fatal("terminal should stay alive after detaching last listener")
	}

	// Re-attach L2 (exercising 1-byte pending slice) + concurrent L3 fan-out.
	l2, err := term.Attach("L2")
	if err != nil {
		t.Fatalf("Attach L2 failed: %v", err)
	}
	firstByte := make([]byte, 1)
	if n, err := l2.Read(firstByte); err != nil || n != 1 {
		t.Fatalf("1-byte Read failed: n=%d err=%v", n, err)
	}
	l2Ch, l2Done := startReader(l2)
	waitFor(t, l2Ch, string(firstByte), "REPLAY_42_ğüş")

	l3, err := term.Attach("L3")
	if err != nil {
		t.Fatalf("Attach L3 failed: %v", err)
	}
	l3Ch, l3Done := startReader(l3)

	l2.Write([]byte("Write-Output ('FANOUT_' + (20+22))\r"))
	waitFor(t, l2Ch, "", "FANOUT_42")
	waitFor(t, l3Ch, "", "FANOUT_42")

	// Natural shell exit must deliver EOF to all listeners, release PTY, and mark dead.
	l2.Write([]byte("exit\r"))
	for name, done := range map[string]<-chan error{"L2": l2Done, "L3": l3Done} {
		select {
		case err := <-done:
			if err != io.EOF {
				t.Fatalf("%s expected io.EOF after exit, got %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s timed out waiting for EOF after exit", name)
		}
	}
	if term.IsAlive() {
		t.Fatal("expected IsAlive() == false after shell exit")
	}
}
