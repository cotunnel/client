package utils

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"golang.org/x/sys/windows"
)

func GetTerminals(terminalTagName string, idSize int) []string {
	return []string{}
}

func isRegularFile(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

// safeLookPath resolves an executable from PATH while rejecting relative paths
// and binaries in the current working directory (protecting Go 1.14–1.18 builds
// from CWD executable hijacking).
func safeLookPath(name string) string {
	p, err := exec.LookPath(name)
	if err != nil || !isRegularFile(p) {
		return ""
	}
	if cwd, err := os.Getwd(); err == nil {
		if strings.EqualFold(filepath.Clean(filepath.Dir(p)), filepath.Clean(cwd)) {
			return ""
		}
	}
	return p
}

// GetShellCandidates returns ordered absolute Windows shell paths to try for
// interactive ConPTY sessions: PowerShell 7 (pwsh), Windows PowerShell,
// COMSPEC, and System32\cmd.exe.
func GetShellCandidates() []string {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		sysDir = `C:\Windows\System32`
	}

	var candidates []string
	seen := make(map[string]struct{})
	add := func(p string) {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if !isRegularFile(p) {
			return
		}
		key := strings.ToLower(filepath.Clean(p))
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, p)
	}

	add(safeLookPath("pwsh.exe"))
	add(filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe"))
	add(safeLookPath("powershell.exe"))
	add(os.Getenv("COMSPEC"))
	add(filepath.Join(sysDir, "cmd.exe"))

	if len(candidates) == 0 {
		candidates = append(candidates, filepath.Join(sysDir, "cmd.exe"))
	}
	return candidates
}

func GetDefaultShell(username string) string {
	return GetShellCandidates()[0]
}

func CmdExit(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Kill()
	return cmd.Wait()
}

func CmdRestart() error {
	return errors.New("not supported operation system")
}
