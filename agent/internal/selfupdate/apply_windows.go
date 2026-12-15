//go:build windows

package selfupdate

import (
	"fmt"
	"io"
	"os"
)

// commitBinary on Windows cannot replace a running executable. The verified
// binary is staged as <executable>.new and the restart helper swaps it after
// the service stops.
func commitBinary(executable, staged string) (*Applied, error) {
	newPath := executable + ".new"
	backup := executable + ".bak"
	if err := copyOrRename(staged, newPath); err != nil {
		return nil, fmt.Errorf("stage new agent executable: %w", err)
	}
	return &Applied{NewPath: newPath, BackupPath: backup}, nil
}

func copyOrRename(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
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
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(source)
}
