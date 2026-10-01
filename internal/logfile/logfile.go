// Package logfile is a size-capped log destination. A network daemon on a bad
// day writes the same failure thousands of times: on 2026-08-06 the SOCKS log
// reached 30 MB in a single session. Rotation keeps one previous file, which is
// enough to investigate an incident, and makes the worst case bounded.
package logfile

import (
	"os"
	"path/filepath"
	"sync"
)

const DefaultMaxBytes = 8 << 20 // 8 MB per file, 16 MB worst case with the backup

type Writer struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	size     int64
	file     *os.File
}

// Open creates (or reopens) the log file, creating its directory if needed.
func Open(path string, maxBytes int64) (*Writer, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Writer{path: path, maxBytes: maxBytes, size: info.Size(), file: f}, nil
}

func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// rotate keeps exactly one previous file: <path>.1. A daemon that is failing
// loudly must never be the reason the disk fills up.
func (w *Writer) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	backup := w.path + ".1"
	_ = os.Remove(backup)
	if err := os.Rename(w.path, backup); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.file.Close()
}

// Path reports where the log is being written, so the daemon can say it out
// loud at startup instead of leaving you to guess.
func (w *Writer) Path() string { return w.path }

// Dir is the standard location for SmartLB logs: ~/Library/Logs/smartlb.
func Dir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "/tmp"
	}
	return filepath.Join(home, "Library", "Logs", "smartlb")
}
