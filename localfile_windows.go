//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Abre só arquivos locais regulares, sem seguir junctions, symlinks ou outros reparse
// points. Manter os diretórios abertos sem compartilhamento de escrita/remoção impede
// a troca de um componente entre sua validação e a abertura do arquivo final.
func openLocalFile(path string, access, share uint32) (windows.Handle, error) {
	path = filepath.Clean(path)
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(path) ||
		strings.Contains(path[len(volume):], ":") {
		return windows.InvalidHandle, fmt.Errorf("caminho não local")
	}
	root := volume + `\`
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil || windows.GetDriveType(rootName) != windows.DRIVE_FIXED {
		return windows.InvalidHandle, fmt.Errorf("unidade não local")
	}
	var parents []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		parents = append(parents, dir)
		if dir == root || filepath.Dir(dir) == dir {
			break
		}
	}
	var locked []windows.Handle
	defer func() {
		for i := len(locked)-1; i >= 0; i-- {
			windows.CloseHandle(locked[i])
		}
	}()
	for i := len(parents)-1; i >= 0; i-- {
		name, err := windows.UTF16PtrFromString(parents[i])
		if err != nil {
			return windows.InvalidHandle, err
		}
		h, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return windows.InvalidHandle, err
		}
		locked = append(locked, h)
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			return windows.InvalidHandle, err
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return windows.InvalidHandle, fmt.Errorf("diretório redirecionado")
		}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	kind, err := windows.GetFileType(h)
	var info windows.ByHandleFileInformation
	if err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		info.NumberOfLinks != 1 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("arquivo não regular ou redirecionado")
	}
	return h, nil
}
