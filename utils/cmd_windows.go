package utils

import (
	"os"
	"os/exec"

	"github.com/pkg/errors"
)

func GetTerminals(terminalTagName string, idSize int) []string {
	return []string{}
}

// GetDefaultShell picks the best available Windows shell for interactive ConPTY
// sessions: PowerShell 7 (pwsh) when installed, falling back to Windows
// PowerShell (powershell.exe), then COMSPEC / cmd.exe.
func GetDefaultShell(username string) string {
	for _, candidate := range []string{"pwsh.exe", "powershell.exe"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	if comspec := os.Getenv("COMSPEC"); comspec != "" {
		return comspec
	}
	return "cmd.exe"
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
