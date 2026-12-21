//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"kotowatch/internal/secfile"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

func defaultConfigPath() string {
	return "rules.yaml"
}

func enableANSI() {
	hOut := windows.Stdout
	var mode uint32
	if err := windows.GetConsoleMode(hOut, &mode); err == nil {
		_ = windows.SetConsoleMode(hOut, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}
}

func relaunchAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cwd, _ := os.Getwd()

	var args []string
	for _, a := range os.Args[1:] {
		if a != "--elevate" && a != "-elevate" {
			args = append(args, a)
		}
	}
	argStr := strings.Join(args, " ")

	verbPtr, _ := windows.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(exe)
	argPtr, _ := windows.UTF16PtrFromString(argStr)
	cwdPtr, _ := windows.UTF16PtrFromString(cwd)

	return windows.ShellExecute(0, verbPtr, exePtr, argPtr, cwdPtr, windows.SW_SHOWNORMAL)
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
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | createNoWindow,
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
		if errors.Is(err, os.ErrPermission) {
			return 0, fmt.Errorf("PIDファイル (%s) を読み取る権限がありません: %w", pidFile, err)
		}
		return 0, fmt.Errorf("PIDファイル (%s) が見つかりません: %w", pidFile, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("不正なPIDです: %s", string(data))
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			// 管理者権限で動作中のプロセス: PIDファイルは残したまま呼び出し元に昇格を委ねる
			return pid, fmt.Errorf("プロセス (PID: %d) を停止する権限がありません: %w", pid, err)
		}
		_ = os.Remove(pidFile)
		return pid, err
	}
	if err := proc.Kill(); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return pid, fmt.Errorf("プロセス (PID: %d) を停止する権限がありません: %w", pid, err)
		}
		_ = os.Remove(pidFile)
		return pid, err
	}
	_ = os.Remove(pidFile)
	return pid, nil
}
