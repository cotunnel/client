package pty

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNewPTYResizeAndUTF8(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}
	shell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}

	p, err := NewPTY(exec.Command(shell, "-NoLogo", "-NoProfile"))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}
	defer p.Close()

	p.SetSize(42, 137)

	outCh := make(chan string, 32)
	go func() {
		defer close(outCh)
		buf := make([]byte, 4096)
		for {
			n, rerr := p.Read(buf)
			if n > 0 {
				outCh <- string(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()

	waitFor := func(needle string) {
		t.Helper()
		var b strings.Builder
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for {
			select {
			case s, ok := <-outCh:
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

	waitFor("PS ")
	if _, err := p.Write([]byte("Write-Output \"SIZE=$($Host.UI.RawUI.WindowSize.Width)x$($Host.UI.RawUI.WindowSize.Height) UTF8=merhaba_ğüşiöç\"\r")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	waitFor("SIZE=137x42 UTF8=merhaba_ğüşiöç")
}

func TestNewPTYCloseKillsChildProcess(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}
	p, err := NewPTY(exec.Command("cmd.exe", "/c", "ping -n 30 127.0.0.1"))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			if _, rerr := p.Read(buf); rerr != nil {
				return
			}
		}
	}()

	time.Sleep(250 * time.Millisecond)
	start := time.Now()
	_ = p.Close()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Close took too long (%v)", elapsed)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not unblock after Close")
	}
}
