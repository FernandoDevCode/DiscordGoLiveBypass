package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoundedLogRotatesWhileRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	writer, err := newBoundedLog(path, 32)
	if err != nil { t.Fatal(err) }
	defer writer.Close()
	for i := 0; i < 100; i++ {
		if _, err := writer.Write([]byte("linha123\n")); err != nil { t.Fatal(err) }
	}
	for _, name := range []string{path, path+".1"} {
		info, err := os.Stat(name)
		if err != nil || info.Size() > 32 { t.Fatalf("log excedeu limite: %v, %v", info, err) }
	}
}
