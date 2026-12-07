//go:build windows

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallSourceBloqueado(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installer.exe")
	raw := []byte("MZsentinela")
	if err := os.WriteFile(path, raw, 0600); err != nil { t.Fatal(err) }
	f, err := lockInstallSource(path)
	if err != nil { t.Fatal(err) }
	defer f.Close()
	if err := os.Rename(path, path+".renomeado"); err == nil {
		t.Fatal("executável pôde ser renomeado enquanto estava protegido")
	}
	if f2, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		f2.Close()
		t.Fatal("executável pôde ser aberto para escrita")
	}
	got, digest, err := readInstallSource(f)
	if err != nil || string(got) != string(raw) || digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("leitura do handle protegido falhou: %v", err)
	}
}

func TestInstallSourceRecusaSymlink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "original.exe"), filepath.Join(dir, "link.exe")
	if err := os.WriteFile(target, []byte("MZteste"), 0600); err != nil { t.Fatal(err) }
	if err := os.Symlink(target, link); err != nil { t.Skipf("criação de symlink indisponível: %v", err) }
	if f, err := lockInstallSource(link); err == nil {
		f.Close()
		t.Fatal("instalador aceitou arquivo redirecionado")
	}
}
