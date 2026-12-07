package main

import (
	"errors"
	"os"
	"sync"
)

// Log do serviço só pode ocupar dois arquivos limitados, inclusive em execução contínua.
type boundedLog struct {
	mu sync.Mutex
	path string
	file *os.File
	size int64
	max int64
}

func newBoundedLog(path string, max int64) (*boundedLog, error) {
	if max <= 0 {
		return nil, errors.New("limite de log inválido")
	}
	// Um log antigo de antes da rotação em execução não pode ocupar espaço sem limite.
	for _, name := range []string{path, path+".1"} {
		if info, err := os.Stat(name); err == nil && info.Size() > max {
			if err := os.Truncate(name, max); err != nil { return nil, err }
		}
	}
	l := &boundedLog{path: path, max: max}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *boundedLog) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil { return err }
	info, err := f.Stat()
	if err != nil { f.Close(); return err }
	l.file, l.size = f, info.Size()
	return nil
}

func (l *boundedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	original := len(p)
	if int64(len(p)) > l.max { p = p[:l.max] }
	if l.file == nil {
		if err := l.open(); err != nil { return 0, err }
	}
	if l.size+int64(len(p)) > l.max {
		if err := l.file.Close(); err != nil { l.file = nil; return 0, err }
		l.file = nil
		// Remover somente o backup dentro do diretório já protegido.
		if err := os.Remove(l.path+".1"); err != nil && !os.IsNotExist(err) { return 0, err }
		if err := os.Rename(l.path, l.path+".1"); err != nil { return 0, err }
		if err := l.open(); err != nil { return 0, err }
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	if err == nil && n == len(p) { return original, nil }
	return n, err
}

func (l *boundedLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil { return nil }
	err := l.file.Close()
	l.file = nil
	return err
}
