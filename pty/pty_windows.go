package pty

import (
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	defaultRows = 30
	defaultCols = 120
	maxCoord    = 32767 // Win32 COORD fields are signed SHORT (int16)

	procThreadAttributePseudoConsole = 0x00020016
	extendedStartupInfoPresent       = 0x00080000
	heapZeroMemory                   = 0x00000008

	gracefulShutdownTimeout = 250 * time.Millisecond
	forceShutdownTimeout    = 2 * time.Second
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procCreatePseudoConsole               = kernel32.NewProc("CreatePseudoConsole")
	procResizePseudoConsole               = kernel32.NewProc("ResizePseudoConsole")
	procClosePseudoConsole                = kernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttributeList = kernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = kernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = kernel32.NewProc("DeleteProcThreadAttributeList")
	procCreateProcessW                    = kernel32.NewProc("CreateProcessW")
	procSetInformationJobObject           = kernel32.NewProc("SetInformationJobObject")
	procGetProcessHeap                    = kernel32.NewProc("GetProcessHeap")
	procHeapAlloc                         = kernel32.NewProc("HeapAlloc")
	procHeapFree                          = kernel32.NewProc("HeapFree")
)

type startupInfoEx struct {
	StartupInfo   windows.StartupInfo
	AttributeList uintptr
}

// PTY wraps a Windows ConPTY (Pseudo Console) session and its child shell process.
type PTY struct {
	Master *os.File
	No     int

	inFile  *os.File
	outFile *os.File

	hpcMu     sync.Mutex
	hPC       windows.Handle
	hpcClosed bool
	hpcDone   chan struct{}

	jobMu sync.Mutex
	job   windows.Handle

	process  windows.Handle
	waitDone chan struct{}

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func conptySupported() bool {
	return procCreatePseudoConsole.Find() == nil &&
		procResizePseudoConsole.Find() == nil &&
		procClosePseudoConsole.Find() == nil &&
		procInitializeProcThreadAttributeList.Find() == nil &&
		procUpdateProcThreadAttribute.Find() == nil &&
		procDeleteProcThreadAttributeList.Find() == nil
}

func packCoord(rows, cols uint16) uintptr {
	return uintptr(uint32(rows)<<16 | uint32(cols))
}

func resolveAppAndCommandLine(cmd *exec.Cmd) (string, string, error) {
	if cmd == nil {
		return "", "", errors.New("cmd is nil")
	}
	if cmd.Path == "" {
		return "", "", errors.New("command path is empty")
	}
	if !filepath.IsAbs(cmd.Path) {
		return "", "", fmt.Errorf("command path must be absolute: %q", cmd.Path)
	}

	args := cmd.Args
	if len(args) == 0 {
		args = []string{cmd.Path}
	}

	escaped := make([]string, len(args))
	for i, a := range args {
		if i == 0 {
			a = cmd.Path
		}
		escaped[i] = syscall.EscapeArg(a)
	}
	return cmd.Path, strings.Join(escaped, " "), nil
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	// Call via LazyProc.Call (which carries //go:uintptrescapes) rather than
	// windows.SetInformationJobObject so &info cannot be invalidated by stack
	// movement in older x/sys wrappers.
	r1, _, callErr := procSetInformationJobObject.Call(
		uintptr(job),
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	runtime.KeepAlive(&info)
	if r1 == 0 {
		_ = windows.CloseHandle(job)
		return 0, callErr
	}
	return job, nil
}

func allocNativeAttrList(hPC windows.Handle) (uintptr, func(), error) {
	var attrSize uintptr
	_, _, _ = procInitializeProcThreadAttributeList.Call(
		0, 1, 0, uintptr(unsafe.Pointer(&attrSize)),
	)
	if attrSize == 0 {
		return 0, nil, errors.New("InitializeProcThreadAttributeList returned zero size")
	}

	heap, _, err := procGetProcessHeap.Call()
	if heap == 0 {
		return 0, nil, fmt.Errorf("GetProcessHeap failed: %w", err)
	}

	buf, _, err := procHeapAlloc.Call(heap, heapZeroMemory, attrSize)
	if buf == 0 {
		return 0, nil, fmt.Errorf("HeapAlloc failed: %w", err)
	}

	r1, _, err := procInitializeProcThreadAttributeList.Call(
		buf, 1, 0, uintptr(unsafe.Pointer(&attrSize)),
	)
	if r1 == 0 {
		_, _, _ = procHeapFree.Call(heap, 0, buf)
		return 0, nil, fmt.Errorf("InitializeProcThreadAttributeList failed: %w", err)
	}

	// PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE takes the HPCON value directly as
	// lpValue (not &hPC), with cbSize = sizeof(HPCON).
	r1, _, err = procUpdateProcThreadAttribute.Call(
		buf, 0, procThreadAttributePseudoConsole, uintptr(hPC), unsafe.Sizeof(hPC), 0, 0,
	)
	if r1 == 0 {
		_, _, _ = procDeleteProcThreadAttributeList.Call(buf)
		_, _, _ = procHeapFree.Call(heap, 0, buf)
		return 0, nil, fmt.Errorf("UpdateProcThreadAttribute failed: %w", err)
	}

	return buf, func() {
		_, _, _ = procDeleteProcThreadAttributeList.Call(buf)
		_, _, _ = procHeapFree.Call(heap, 0, buf)
	}, nil
}

func NewPTY(cmd *exec.Cmd) (*PTY, error) {
	if !conptySupported() {
		return nil, errors.New("Windows ConPTY is not supported on this OS version (requires Windows 10 1809+)")
	}

	appPath, cmdLineStr, err := resolveAppAndCommandLine(cmd)
	if err != nil {
		return nil, err
	}
	appPathPtr, err := windows.UTF16PtrFromString(appPath)
	if err != nil {
		return nil, err
	}
	cmdLineUTF16, err := windows.UTF16FromString(cmdLineStr)
	if err != nil {
		return nil, err
	}

	var dirPtr *uint16
	if cmd.Dir != "" {
		dirPtr, err = windows.UTF16PtrFromString(cmd.Dir)
		if err != nil {
			return nil, err
		}
	}

	var ptyInRead, ptyInWrite, ptyOutRead, ptyOutWrite, hPC windows.Handle
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		if hPC != 0 {
			_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		}
		for _, h := range []windows.Handle{ptyInRead, ptyInWrite, ptyOutRead, ptyOutWrite} {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
		}
	}()

	if err := windows.CreatePipe(&ptyInRead, &ptyInWrite, nil, 0); err != nil {
		return nil, fmt.Errorf("create input pipe: %w", err)
	}
	if err := windows.CreatePipe(&ptyOutRead, &ptyOutWrite, nil, 0); err != nil {
		return nil, fmt.Errorf("create output pipe: %w", err)
	}

	hr, _, _ := procCreatePseudoConsole.Call(
		packCoord(defaultRows, defaultCols),
		uintptr(ptyInRead),
		uintptr(ptyOutWrite),
		0,
		uintptr(unsafe.Pointer(&hPC)),
	)
	if hr != 0 {
		return nil, fmt.Errorf("CreatePseudoConsole failed with HRESULT 0x%x", uint32(hr))
	}

	attrList, cleanupAttr, err := allocNativeAttrList(hPC)
	if err != nil {
		return nil, err
	}
	defer cleanupAttr()

	var siEx startupInfoEx
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	// STARTF_USESTDHANDLES with zeroed standard handles prevents the child from
	// inheriting the parent's redirected pipes (e.g. under a Windows service)
	// and forces it onto the attached ConPTY console handles.
	siEx.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
	siEx.AttributeList = attrList

	var pi windows.ProcessInformation
	// Start suspended so the process is placed inside the kill-on-close Job
	// Object before it can spawn any grandchildren, and pass explicit
	// lpApplicationName to avoid CWD binary hijacking.
	r1, _, createErr := procCreateProcessW.Call(
		uintptr(unsafe.Pointer(appPathPtr)),
		uintptr(unsafe.Pointer(&cmdLineUTF16[0])),
		0,
		0,
		0, // bInheritHandles = FALSE
		extendedStartupInfoPresent|windows.CREATE_SUSPENDED,
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&siEx)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(appPathPtr)
	runtime.KeepAlive(cmdLineUTF16)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(&siEx)
	runtime.KeepAlive(&pi)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateProcessW failed: %w", createErr)
	}

	// Attach the suspended shell to a kill-on-close Job Object before resuming
	// so tearing down the terminal terminates the entire process tree.
	var job windows.Handle
	if j, jerr := createKillOnCloseJob(); jerr == nil {
		if aerr := windows.AssignProcessToJobObject(j, pi.Process); aerr == nil {
			job = j
		} else {
			_ = windows.CloseHandle(j)
		}
	}

	if _, rerr := windows.ResumeThread(pi.Thread); rerr != nil {
		_ = windows.TerminateProcess(pi.Process, 0)
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("ResumeThread failed: %w", rerr)
	}
	_ = windows.CloseHandle(pi.Thread)

	// Close PTY-owned pipe ends in the parent now that ConPTY and the child are
	// attached, so closing hPC delivers EOF to outFile.
	_ = windows.CloseHandle(ptyInRead)
	_ = windows.CloseHandle(ptyOutWrite)
	succeeded = true

	inFile := os.NewFile(uintptr(ptyInWrite), "conpty-in")
	outFile := os.NewFile(uintptr(ptyOutRead), "conpty-out")

	p := &PTY{
		Master:   outFile,
		inFile:   inFile,
		outFile:  outFile,
		hPC:      hPC,
		hpcDone:  make(chan struct{}),
		process:  pi.Process,
		job:      job,
		waitDone: make(chan struct{}),
	}

	// When the child shell exits on its own (e.g. user typed "exit"), signal
	// waitDone, close the kill-on-close Job Object so lingering background
	// grandchildren cannot hold ConPTY open on pre-24H2 Windows, then close the
	// pseudo console so outFile drains and returns EOF cleanly.
	go func() {
		_, _ = windows.WaitForSingleObject(p.process, windows.INFINITE)
		close(p.waitDone)
		p.closeJob()
		p.closePseudoConsole()
	}()

	return p, nil
}

func (p *PTY) closeJob() {
	p.jobMu.Lock()
	job := p.job
	p.job = 0
	p.jobMu.Unlock()
	if job != 0 {
		_ = windows.CloseHandle(job)
	}
}

func (p *PTY) closePseudoConsole() {
	// Claim hPC and unlock before invoking Win32 ClosePseudoConsole so SetSize
	// and concurrent Close calls cannot stall on p.hpcMu on pre-24H2 Windows.
	// Only the winning caller closes p.hpcDone after ClosePseudoConsole returns.
	p.hpcMu.Lock()
	if p.hpcClosed || p.hPC == 0 {
		p.hpcMu.Unlock()
		return
	}
	hPC := p.hPC
	p.hPC = 0
	p.hpcClosed = true
	p.hpcMu.Unlock()

	defer close(p.hpcDone)
	_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
}

func (p *PTY) Read(buf []byte) (int, error) {
	if p == nil || p.outFile == nil {
		return 0, io.EOF
	}
	return p.outFile.Read(buf)
}

func (p *PTY) Write(buf []byte) (int, error) {
	if p == nil || p.inFile == nil {
		return 0, io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.inFile.Write(buf)
}

func (p *PTY) Ioctl(a2, a3 uintptr) error {
	return errors.New("ioctl is not supported on windows")
}

func (p *PTY) SetSize(rows, cols uint16) {
	if p == nil || rows == 0 || cols == 0 || rows > maxCoord || cols > maxCoord {
		return
	}
	p.hpcMu.Lock()
	defer p.hpcMu.Unlock()
	if p.hpcClosed || p.hPC == 0 {
		return
	}
	_, _, _ = procResizePseudoConsole.Call(uintptr(p.hPC), packCoord(rows, cols))
}

func (p *PTY) Close() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		// 1. Drain outFile concurrently while ClosePseudoConsole runs so an
		//    undrained 4 KB pipe cannot deadlock conhost.exe, without calling
		//    outFile.Close() concurrently with an active synchronous Read.
		drainDone := make(chan struct{})
		if p.outFile != nil {
			go func() {
				defer close(drainDone)
				_, _ = io.Copy(ioutil.Discard, p.outFile)
			}()
		} else {
			close(drainDone)
		}

		// 2. Run ClosePseudoConsole asynchronously so pre-24H2 Windows builds
		//    cannot block before the grace timeout tears down p.job.
		go p.closePseudoConsole()

		// 3. Give the shell a brief window to exit on CTRL_CLOSE_EVENT, then
		//    force-kill the Job Object tree and process.
		waitExited := false
		graceTimer := time.NewTimer(gracefulShutdownTimeout)
		select {
		case <-p.waitDone:
			waitExited = true
		case <-graceTimer.C:
			p.closeJob()
			if p.process != 0 {
				_ = windows.TerminateProcess(p.process, 0)
			}
			forceTimer := time.NewTimer(forceShutdownTimeout)
			select {
			case <-p.waitDone:
				waitExited = true
			case <-forceTimer.C:
			}
			forceTimer.Stop()
		}
		graceTimer.Stop()

		p.closeJob()

		// 4. Share a single deadline waiting for the winning ClosePseudoConsole
		//    call (p.hpcDone) and outFile drain to observe EOF from conhost.exe
		//    before closing the parent pipe handles.
		waitCh := func(ch <-chan struct{}, deadline time.Time) {
			if ch == nil {
				return
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				select {
				case <-ch:
				default:
				}
				return
			}
			timer := time.NewTimer(rem)
			select {
			case <-ch:
			case <-timer.C:
			}
			timer.Stop()
		}

		cleanupDeadline := time.Now().Add(forceShutdownTimeout)
		waitCh(p.hpcDone, cleanupDeadline)
		waitCh(drainDone, cleanupDeadline)

		// Only close p.process once WaitForSingleObject in the watcher goroutine
		// has returned, avoiding closing a handle while another goroutine waits on it.
		if waitExited && p.process != 0 {
			_ = windows.CloseHandle(p.process)
			p.process = 0
		}
		if p.inFile != nil {
			_ = p.inFile.Close()
		}
		if p.outFile != nil {
			_ = p.outFile.Close()
		}
	})
	return nil
}
