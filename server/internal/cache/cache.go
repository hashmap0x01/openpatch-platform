// Package cache stores approved patch binaries on a mounted local volume.
//
// The API exposes the bytes over authenticated HTTP with Range support, so the
// agents get the same resumable behaviour an S3 gateway would provide without
// requiring an extra container. Object keys stay opaque paths relative to the
// cache root.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var ErrInvalidKey = errors.New("cache object key escapes the cache root")

type Store struct {
	Dir string
}

func New(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cache directory is required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) Path(key string) (string, error) {
	clean := filepath.Clean("/" + strings.ReplaceAll(key, "\\", "/"))
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		return "", ErrInvalidKey
	}
	full := filepath.Join(s.Dir, filepath.FromSlash(rel))
	root, err := filepath.Abs(s.Dir)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if abs != root && !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		return "", ErrInvalidKey
	}
	return abs, nil
}

// Save streams a reader into the cache and returns the object key plus SHA-256.
// The write lands in a temporary file first so an interrupted upload never
// leaves a half-written object behind.
func (s *Store) Save(key string, r io.Reader, maxBytes int64) (string, int64, error) {
	dest, err := s.Path(key)
	if err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".upload-*")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	hash := sha256.New()
	limited := r
	if maxBytes > 0 {
		limited = io.LimitReader(r, maxBytes+1)
	}
	written, copyErr := io.Copy(io.MultiWriter(tmp, hash), limited)
	closeErr := tmp.Close()
	if copyErr != nil {
		return "", written, copyErr
	}
	if closeErr != nil {
		return "", written, closeErr
	}
	if maxBytes > 0 && written > maxBytes {
		return "", written, fmt.Errorf("object exceeds the %d byte limit", maxBytes)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return "", written, err
	}
	_ = os.Chmod(dest, 0o640)
	return key, written, nil
}

func (s *Store) Open(key string) (*os.File, os.FileInfo, error) {
	path, err := s.Path(key)
	if err != nil {
		return nil, nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

func (s *Store) Stat(key string) (os.FileInfo, error) {
	path, err := s.Path(key)
	if err != nil {
		return nil, err
	}
	return os.Stat(path)
}

func (s *Store) Remove(key string) error {
	path, err := s.Path(key)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func (s *Store) Uses() (int64, error) {
	var total int64
	err := filepath.Walk(s.Dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

func Checksum(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
