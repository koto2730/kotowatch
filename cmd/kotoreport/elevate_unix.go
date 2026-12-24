//go:build darwin || linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// elevate re-runs the current command line as root via sudo, replacing this
// process. It returns nil without doing anything when already running as root.
// -elevate is kept in the arguments so that the root process knows it has to
// call dropPrivileges.
func elevate() error {
	if os.Geteuid() == 0 {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		return err
	}
	args := append([]string{"sudo", "--", exe}, os.Args[1:]...)
	return syscall.Exec(sudoPath, args, os.Environ())
}

// dropPrivileges permanently switches from root back to the user who invoked
// sudo, so that the report is created with that user's ownership and
// permissions. It does nothing when root was not obtained through sudo.
func dropPrivileges() error {
	if os.Geteuid() != 0 || os.Getenv("SUDO_UID") == "" {
		return nil
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil {
		return fmt.Errorf("SUDO_UID が不正です: %w", err)
	}
	gid, err := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil {
		return fmt.Errorf("SUDO_GID が不正です: %w", err)
	}
	if uid == 0 {
		return nil
	}

	// The order matters: groups can only be changed while still root.
	if err := syscall.Setgroups(supplementaryGroups(uid, gid)); err != nil {
		// e.g. more groups than the OS accepts; the primary group is enough.
		if err := syscall.Setgroups([]int{gid}); err != nil {
			return err
		}
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}

func supplementaryGroups(uid, gid int) []int {
	groups := []int{gid}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return groups
	}
	ids, err := u.GroupIds()
	if err != nil {
		return groups
	}
	for _, s := range ids {
		if id, err := strconv.Atoi(s); err == nil && id != gid {
			groups = append(groups, id)
		}
	}
	return groups
}

// ownByCurrentUser sets the owner and group of f to the current user, since a
// setgid directory or an already existing file may have a different group.
func ownByCurrentUser(f *os.File) error {
	return f.Chown(os.Getuid(), os.Getgid())
}
