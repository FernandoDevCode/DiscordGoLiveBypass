//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func trustedFileOwner(sid *windows.SID) bool {
	return sid != nil && (sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.String() == trustedInstallerSID)
}

// Conferir pelo handle aberto sem seguir reparse points. Um arquivo com vários links pode
// fazer uma gravação de log atingir outro arquivo; um dono não confiável pode mudar a ACL.
func checkProtectedEntry(path string, directory, publicRead bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		(!directory && info.NumberOfLinks != 1) {
		return fmt.Errorf("tipo de arquivo ou link inesperado: %s", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !trustedFileOwner(owner) {
		return fmt.Errorf("dono não confiável: %s", path)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("ACL ausente ou inválida: %s", path)
	}
	// Não aceitar permissões de gravação fora dos três principais de confiança,
	// mesmo que uma ACE de negação também exista. Para dados privados nem leitura.
	allowed := windows.ACCESS_MASK(0)
	if publicRead {
		allowed = windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("ACE inesperada: %s", path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustedFileOwner(sid) {
			continue
		}
		// CREATOR OWNER herdado não concede acesso a este objeto. Cada filho é
		// conferido separadamente, inclusive seu dono e as ACLs efetivas.
		if sid.IsWellKnown(windows.WinCreatorOwnerSid) && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask & ^allowed != 0 {
			return fmt.Errorf("ACL permite acesso não confiável: %s", path)
		}
	}
	return nil
}

func checkFolderParent(path string) error {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) {
		return fmt.Errorf("pasta do sistema indisponível: %s", path)
	}
	// Known folders devem ser locais e não atravessar junctions/symlinks.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		p, err := windows.UTF16PtrFromString(parent)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(p)
		if err != nil {
			return err
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf("pasta do sistema redirecionada: %s", parent)
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	return nil
}

// Cria com o proprietário e ACL definitivos de uma vez, ou valida a instalação
// existente sem tomar posse de arquivos potencialmente preparados por outro usuário.
func prepareProtectedDir(dir string, publicRead, create bool) error {
	if err := checkFolderParent(dir); err != nil {
		return err
	}
	if create {
		p, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return err
		}
		sddl := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
		if publicRead {
			sddl += "(A;OICI;FRFX;;;BU)"
		}
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return err
		}
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		if err := windows.CreateDirectory(p, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
	}
	if err := checkProtectedEntry(dir, true, publicRead); err != nil {
		if !create && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := checkProtectedEntry(filepath.Join(dir, entry.Name()), false, publicRead); err != nil {
			return err
		}
	}
	return nil
}

func protectDataDir(dir string) error { return prepareProtectedDir(dir, false, true) }
