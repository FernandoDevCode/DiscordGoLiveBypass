//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

const maxInstallerBytes = 128 * 1024 * 1024

// Lock antes da confirmação UAC; não permitir escrita ou renomeação do arquivo.
func lockInstallSource(path string) (*os.File, error) {
	h, err := openLocalFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func readInstallSource(file *os.File) ([]byte, string, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxInstallerBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(raw) < 2 || len(raw) > maxInstallerBytes || raw[0] != 'M' || raw[1] != 'Z' {
		return nil, "", errors.New("executável de instalação inválido")
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}
