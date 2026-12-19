//go:build darwin || linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"kotowatch/internal/secfile"
)

func defaultConfigPath() string {
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat("rules.macos.yaml"); err == nil {
			return "rules.macos.yaml"
		}
	case "linux":
		if _, err := os.Stat("rules.linux.yaml"); err == nil {
			return "rules.linux.yaml"
		}
	}
	return "rules.yaml"
}

func enableANSI() {
	// macOS / Linux terminals natively support ANSI escape sequences.
}

func relaunchAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		return err
	}

	args := []string{"sudo", exe}
	for _, a := range os.Args[1:] {
		if a != "--elevate" && a != "-elevate" {
			args = append(args, a)
		}
	}
	return syscall.Exec(sudoPath, args, os.Environ())
}

func startBackgroundProcess(pidFile string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	childArgs := buildDaemonChildArgs(os.Args[1:])
	cmd := exec.Command(exe, childArgs...)
	cmd.Dir, _ = os.Getwd()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = secfile.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"))
	_ = cmd.Process.Release()
	return pid, nil
}

func stopBackgroundProcess(pidFile string) (int, error) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, fmt.Errorf("PIDファイル (%s) が見つかりません: %w", pidFile, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("不正なPIDです: %s", string(data))
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pidFile)
		return pid, err
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		_ = proc.Kill()
	}
	_ = os.Remove(pidFile)
	return pid, nil
}
