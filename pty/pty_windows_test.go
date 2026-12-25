package pty

import (
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

func TestNewPTYCloseKillsGrandchildProcess(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}
	shell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found")
	}

	// Launch a grandchild ping.exe and print its PID so we verify the Job Object
	// kills the entire process tree (not just the shell).
	script := `$p = Start-Process -PassThru -NoNewWindow ping.exe -ArgumentList '-n','30','127.0.0.1'; Write-Output ('GRANDCHILD_PID=' + $p.Id); Wait-Process -Id $p.Id`
	p, err := NewPTY(exec.Command(shell, "-NoLogo", "-NoProfile", "-Command", script))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}

	pidRe := regexp.MustCompile(`GRANDCHILD_PID=(\d+)`)
	pidCh := make(chan int, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		var b strings.Builder
		buf := make([]byte, 4096)
		sent := false
		for {
			n, rerr := p.Read(buf)
			if n > 0 && !sent {
				b.Write(buf[:n])
				if m := pidRe.FindStringSubmatch(b.String()); len(m) == 2 {
					if pid, convErr := strconv.Atoi(m[1]); convErr == nil {
						pidCh <- pid
						sent = true
					}
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	var grandchildPID int
	select {
	case grandchildPID = <-pidCh:
	case <-time.After(15 * time.Second):
		_ = p.Close()
		t.Fatal("timed out waiting for grandchild PID")
	}

	hChild, openErr := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(grandchildPID))
	if openErr == nil {
		defer windows.CloseHandle(hChild)
	}

	start := time.Now()
	_ = p.Close()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Close took too long (%v)", elapsed)
	}

	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not unblock after Close")
	}

	if openErr == nil {
		waitRes, _ := windows.WaitForSingleObject(hChild, 3000)
		if waitRes != windows.WAIT_OBJECT_0 {
			t.Fatalf("grandchild ping.exe (pid %d) survived PTY.Close (wait=%d)", grandchildPID, waitRes)
		}
	}
}

func TestNewPTYCloseDoesNotDeadlockWithFullPipe(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}
	// Emit >16 KB without reading outFile to verify Close() does not deadlock
	// inside ClosePseudoConsole on a full 4 KB pipe.
	p, err := NewPTY(exec.Command("cmd.exe", "/c", "for /L %i in (1,1,400) do @echo 0123456789abcdef0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		_ = p.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("PTY.Close deadlocked with unread full output pipe")
	}
}
