//go:build !windows

package selfupdate

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// commitBinary on Unix backs up the running executable with a hard link and
// atomically renames the verified staging file over it. A running process keeps
// the old inode, so the restart is what switches versions.
func commitBinary(executable, staged string) (*Applied, error) {
	backup := executable + ".bak"
	_ = os.Remove(backup)
	if err := os.Link(executable, backup); err != nil {
		// Fall back to a copy if the filesystem does not support hard links.
		if copyErr := copyFile(executable, backup); copyErr != nil {
			return nil, fmt.Errorf("back up current agent: hardlink: %v; copy: %w", err, copyErr)
		}
	}
	if err := os.Rename(staged, executable); err != nil {
		_ = os.Remove(backup)
		return nil, fmt.Errorf("replace agent executable: %w", err)
	}
	if dir, err := os.Open(filepath.Dir(executable)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return &Applied{NewPath: executable, BackupPath: backup}, nil
}

func copyFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
