// Package secfile creates files readable and writable by the owner only (0600).
//
// The permission passed to os.OpenFile is applied only when the file is newly
// created (and is further reduced by umask), so an existing file with looser
// permissions would otherwise keep them. These helpers chmod the file
// explicitly after opening it so that existing files are tightened as well.
package secfile

import "os"

// Mode is the permission used for every file kotowatch / kotoreport writes.
const Mode os.FileMode = 0o600

// OpenFile opens path with flag and forces its permission to Mode.
func OpenFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag, Mode)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(Mode); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenAppend opens path for appending, creating it if needed.
func OpenAppend(path string) (*os.File, error) {
	return OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
}

// Create creates or truncates path for writing.
func Create(path string) (*os.File, error) {
	return OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
}

// WriteFile writes data to path, creating or truncating it.
func WriteFile(path string, data []byte) error {
	f, err := Create(path)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
