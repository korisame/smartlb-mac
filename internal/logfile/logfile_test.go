package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriterRotatesAndStaysBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	w, err := Open(path, 64)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer w.Close()

	line := strings.Repeat("x", 32) + "\n"
	for i := 0; i < 10; i++ {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	cur, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if cur.Size() > 64 {
		t.Fatalf("il file corrente ha superato il tetto: %d byte", cur.Size())
	}
	backup, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("nessun backup dopo la rotazione: %v", err)
	}
	if backup.Size() > 64 {
		t.Fatalf("il backup ha superato il tetto: %d byte", backup.Size())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("attesi 2 file (corrente + backup), trovati %d", len(entries))
	}
}

func TestWriterAppendsToAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	if err := os.WriteFile(path, []byte("prima\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := Open(path, DefaultMaxBytes)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("dopo\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "prima\ndopo\n" {
		t.Fatalf("storia persa alla riapertura: %q", data)
	}
}
