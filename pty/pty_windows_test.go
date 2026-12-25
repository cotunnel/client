package pty

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procPeekNamedPipe = kernel32.NewProc("PeekNamedPipe")

func systemExe(t *testing.T, rel string) string {
	t.Helper()
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("GetSystemDirectory failed: %v", err)
	}
	return filepath.Join(sysDir, rel)
}

func TestNewPTYResizeAndUTF8(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}

	p, err := NewPTY(exec.Command(systemExe(t, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile"))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}
	defer p.Close()

	// Out-of-range sizes must be safely ignored; valid size must take effect.
	p.SetSize(0, 0)
	p.SetSize(40000, 40000)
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

	if _, err := p.Write([]byte("Write-Output \"SIZE=$($Host.UI.RawUI.WindowSize.Width)x$($Host.UI.RawUI.WindowSize.Height) UTF8=merhaba_ğüşiöç\"\r")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	waitFor("SIZE=137x42 UTF8=merhaba_ğüşiöç")
}

func TestNewPTYCloseKillsGrandchildProcess(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}

	script := `$p = Start-Process -PassThru -NoNewWindow ping.exe -ArgumentList '-n','30','127.0.0.1'; Write-Output ('GRANDCHILD_PID=' + $p.Id); Wait-Process -Id $p.Id`
	p, err := NewPTY(exec.Command(systemExe(t, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile", "-Command", script))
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
	if openErr != nil {
		_ = p.Close()
		t.Fatalf("OpenProcess(%d) failed: %v", grandchildPID, openErr)
	}
	defer windows.CloseHandle(hChild)

	// Prove the grandchild is still alive before Close().
	if preWait, err := windows.WaitForSingleObject(hChild, 0); preWait != uint32(windows.WAIT_TIMEOUT) {
		_ = p.Close()
		t.Fatalf("grandchild pid %d was not running before Close (wait=%d err=%v)", grandchildPID, preWait, err)
	}

	start := time.Now()
	if err := p.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Close took too long (%v)", elapsed)
	}

	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not unblock after Close")
	}

	waitRes, waitErr := windows.WaitForSingleObject(hChild, 3000)
	if waitRes != windows.WAIT_OBJECT_0 {
		t.Fatalf("grandchild ping.exe (pid %d) survived PTY.Close (wait=%d err=%v)", grandchildPID, waitRes, waitErr)
	}
}

func TestNewPTYCloseDoesNotDeadlockWithFullPipe(t *testing.T) {
	if !conptySupported() {
		t.Skip("ConPTY not supported")
	}

	p, err := NewPTY(exec.Command(systemExe(t, "cmd.exe"), "/c", "for /L %i in (1,1,400) do @echo 0123456789abcdef0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewPTY failed: %v", err)
	}

	// Deterministically wait until the 4 KB output pipe is actually full.
	deadline := time.Now().Add(5 * time.Second)
	filled := false
	for time.Now().Before(deadline) {
		var avail uint32
		r1, _, _ := procPeekNamedPipe.Call(p.outFile.Fd(), 0, 0, 0, uintptr(unsafe.Pointer(&avail)), 0)
		if r1 != 0 && avail >= 4096 {
			filled = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !filled {
		_ = p.Close()
		t.Fatal("output pipe did not fill to 4096 bytes before Close test")
	}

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
