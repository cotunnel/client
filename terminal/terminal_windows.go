package terminal

import (
	"client/pty"
	"client/utils"
	"io"
	"os"
	"os/exec"
	"os/user"
	"sync"
	"time"
	"unicode/utf8"

	cmap "github.com/orcaman/concurrent-map"
	"github.com/pkg/errors"
)

const (
	// maxReplayBytes keeps recent terminal output in a fixed ring buffer so
	// re-attaching or switching dashboard tabs restores visible context.
	maxReplayBytes = 32 * 1024

	// listenerQueueSize bounds per-listener buffered output chunks.
	listenerQueueSize = 128
)

type replayRing struct {
	buf  []byte
	pos  int
	full bool
}

func newReplayRing(capacity int) replayRing {
	return replayRing{buf: make([]byte, capacity)}
}

func (r *replayRing) write(p []byte) {
	if len(r.buf) == 0 || len(p) == 0 {
		return
	}
	if len(p) >= len(r.buf) {
		copy(r.buf, p[len(p)-len(r.buf):])
		r.pos = 0
		r.full = true
		return
	}
	n := copy(r.buf[r.pos:], p)
	if n < len(p) {
		copy(r.buf, p[n:])
		r.pos = len(p) - n
		r.full = true
		return
	}
	r.pos += n
	if r.pos == len(r.buf) {
		r.pos = 0
		r.full = true
	}
}

func (r *replayRing) snapshotUTF8() []byte {
	var out []byte
	if r.full {
		out = make([]byte, len(r.buf))
		n := copy(out, r.buf[r.pos:])
		copy(out[n:], r.buf[:r.pos])
	} else if r.pos > 0 {
		out = make([]byte, r.pos)
		copy(out, r.buf[:r.pos])
	} else {
		return nil
	}

	// Advance past any split leading UTF-8 continuation bytes after wrap-around.
	skip := 0
	for skip < len(out) && !utf8.RuneStart(out[skip]) {
		skip++
	}
	if skip == 0 {
		return out
	}
	return out[skip:]
}

type Terminal struct {
	TagName   string
	Id        string
	Listeners cmap.ConcurrentMap

	pty      *pty.PTY
	mu       sync.Mutex
	subs     map[string]*Listener
	history  replayRing
	closed   bool
	done     chan struct{}
	closeSeq sync.Once
}

type Listener struct {
	Id  string
	Cmd *exec.Cmd
	Pty *pty.PTY

	terminal  *Terminal
	outCh     chan []byte
	pending   []byte
	closedCh  chan struct{}
	closeOnce sync.Once
}

func resolveHomeDir() string {
	var home string
	if currentUser, err := user.Current(); err == nil {
		home = currentUser.HomeDir
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		if fi, err := os.Stat(home); err == nil && fi.IsDir() {
			return home
		}
	}
	return ""
}

func Create(terminalTagName string, terminalId string) (*Terminal, *exec.Cmd, error) {
	homeDir := resolveHomeDir()

	var (
		ptyIo   *pty.PTY
		lastErr error
	)
	for _, shellPath := range utils.GetShellCandidates() {
		cmd := exec.Command(shellPath)
		if homeDir != "" {
			cmd.Dir = homeDir
		}
		ptyIo, lastErr = pty.NewPTY(cmd)
		if lastErr == nil {
			break
		}
	}
	if ptyIo == nil {
		return nil, nil, lastErr
	}

	t := &Terminal{
		TagName:   terminalTagName,
		Id:        terminalId,
		Listeners: cmap.New(),
		pty:       ptyIo,
		subs:      make(map[string]*Listener),
		history:   newReplayRing(maxReplayBytes),
		done:      make(chan struct{}),
	}

	go t.readLoop()

	// On Windows, Terminal owns the ConPTY process lifecycle directly, so cmd is
	// nil and utils.CmdExit(nil) is a no-op.
	return t, nil, nil
}

func (t *Terminal) closeAllListeners(markClosed bool) (*pty.PTY, chan struct{}) {
	t.mu.Lock()
	if markClosed {
		t.closed = true
	}
	subs := make([]*Listener, 0, len(t.subs))
	for id, l := range t.subs {
		subs = append(subs, l)
		delete(t.subs, id)
	}
	ptyIo, done := t.pty, t.done
	t.mu.Unlock()

	for _, l := range subs {
		l.signalClosed()
		t.Listeners.Remove(l.Id)
	}
	return ptyIo, done
}

func (t *Terminal) readLoop() {
	defer close(t.done)

	buf := make([]byte, 4096)
	for {
		n, err := t.pty.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			t.broadcast(chunk)
		}
		if err != nil {
			break
		}
	}

	ptyIo, _ := t.closeAllListeners(true)
	// Release Win32 process/job/pipe handles and terminate any background
	// children immediately on natural shell exit (not just on explicit Delete).
	if ptyIo != nil {
		_ = ptyIo.Close()
	}
}

func (t *Terminal) broadcast(chunk []byte) {
	t.mu.Lock()
	t.history.write(chunk)
	for _, l := range t.subs {
		l.enqueue(chunk)
	}
	t.mu.Unlock()
}

func (t *Terminal) Attach(listenerId string) (*Listener, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed || t.pty == nil {
		return nil, errors.New("terminal is closed")
	}

	if old, exists := t.subs[listenerId]; exists {
		old.signalClosed()
	}

	l := &Listener{
		Id:       listenerId,
		Pty:      t.pty,
		terminal: t,
		outCh:    make(chan []byte, listenerQueueSize),
		pending:  t.history.snapshotUTF8(),
		closedCh: make(chan struct{}),
	}

	t.subs[listenerId] = l
	return l, nil
}

func (t *Terminal) IsAlive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && t.pty != nil
}

func (t *Terminal) DetachAll() {
	t.closeAllListeners(false)
}

func (t *Terminal) Close() {
	t.closeSeq.Do(func() {
		ptyIo, done := t.closeAllListeners(true)
		if ptyIo != nil {
			_ = ptyIo.Close()
		}
		if done != nil {
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-done:
			case <-timer.C:
			}
			timer.Stop()
		}
	})
}

func (l *Listener) enqueue(chunk []byte) {
	select {
	case <-l.closedCh:
		return
	default:
	}

	select {
	case l.outCh <- chunk:
	default:
		// Drop the oldest chunk for a stalled listener so it cannot block the
		// ConPTY reader or other healthy listeners.
		select {
		case <-l.outCh:
		default:
		}
		select {
		case l.outCh <- chunk:
		default:
		}
	}
}

func (l *Listener) signalClosed() {
	l.closeOnce.Do(func() {
		close(l.closedCh)
	})
}

func (l *Listener) deliver(buff, chunk []byte) int {
	n := copy(buff, chunk)
	if n < len(chunk) {
		l.pending = chunk[n:]
	}
	return n
}

func (l *Listener) Read(buff []byte) (int, error) {
	if len(buff) == 0 {
		return 0, nil
	}
	if len(l.pending) > 0 {
		n := copy(buff, l.pending)
		l.pending = l.pending[n:]
		if len(l.pending) == 0 {
			l.pending = nil
		}
		return n, nil
	}

	// Drain any buffered output before returning EOF so final bytes emitted
	// right before shell exit are not dropped.
	select {
	case chunk := <-l.outCh:
		return l.deliver(buff, chunk), nil
	default:
	}

	select {
	case chunk := <-l.outCh:
		return l.deliver(buff, chunk), nil
	case <-l.closedCh:
		select {
		case chunk := <-l.outCh:
			return l.deliver(buff, chunk), nil
		default:
			return 0, io.EOF
		}
	}
}

func (l *Listener) Write(buff []byte) {
	if l == nil || l.Pty == nil || len(buff) == 0 {
		return
	}
	_, _ = l.Pty.Write(buff)
}

func (l *Listener) Close() {
	if l == nil {
		return
	}
	if l.terminal != nil {
		l.terminal.mu.Lock()
		if cur, ok := l.terminal.subs[l.Id]; ok && cur == l {
			delete(l.terminal.subs, l.Id)
		}
		l.terminal.mu.Unlock()
	}
	l.signalClosed()
}

// FilterInvalidUTF8 strips invalid UTF-8 byte sequences in-place while preserving
// all valid Unicode runes (including emojis and Nerd Font / Powerline glyphs).
func FilterInvalidUTF8(buf []byte) []byte {
	i := 0
	j := 0
	for i < len(buf) {
		r, l := utf8.DecodeRune(buf[i:])
		if l == 0 {
			break
		}
		if !(r == utf8.RuneError && l == 1) {
			if i != j {
				copy(buf[j:], buf[i:i+l])
			}
			j += l
		}
		i += l
	}
	return buf[:j]
}
