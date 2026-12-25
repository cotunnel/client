package terminal

import (
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func startReader(l *Listener) (<-chan string, <-chan error) {
	ch, done := make(chan string, 32), make(chan error, 1)
	go func() {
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

func waitFor(t *testing.T, ch <-chan string, needle string) {
	t.Helper()
	var b strings.Builder
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case s := <-ch:
			b.WriteString(s)
			if strings.Contains(b.String(), needle) {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %q; got:\n%s", needle, b.String())
		}
	}
}

func TestReplayRingUTF8(t *testing.T) {
	input := []byte("abcğüşiöçXYZ")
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
		if len(got) > capSize || !utf8.Valid(got) {
			t.Fatalf("cap=%d: invalid replay (len=%d, valid=%v)", capSize, len(got), utf8.Valid(got))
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
	l1.Write([]byte("echo COTUNNEL_REPLAY_ğüş\r"))
	waitFor(t, l1Ch, "COTUNNEL_REPLAY_ğüş")

	// Detach L1; shell must stay alive.
	l1.Close()
	if err := <-l1Done; err != io.EOF {
		t.Fatalf("L1 expected io.EOF, got %v", err)
	}
	if !term.IsAlive() {
		t.Fatal("terminal should stay alive after detaching last listener")
	}

	// Re-attach L2 (with 1-byte read for UTF-8 boundary slicing) + concurrent L3 fan-out.
	l2, err := term.Attach("L2")
	if err != nil {
		t.Fatalf("Attach L2 failed: %v", err)
	}
	if n, err := l2.Read(make([]byte, 1)); err != nil || n != 1 {
		t.Fatalf("1-byte Read failed: n=%d err=%v", n, err)
	}
	l2Ch, l2Done := startReader(l2)
	waitFor(t, l2Ch, "COTUNNEL_REPLAY_ğüş")

	l3, err := term.Attach("L3")
	if err != nil {
		t.Fatalf("Attach L3 failed: %v", err)
	}
	l3Ch, l3Done := startReader(l3)

	l2.Write([]byte("echo COTUNNEL_FANOUT_OK\r"))
	waitFor(t, l2Ch, "COTUNNEL_FANOUT_OK")
	waitFor(t, l3Ch, "COTUNNEL_FANOUT_OK")

	// Natural shell exit must deliver EOF to all listeners and mark terminal dead.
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
