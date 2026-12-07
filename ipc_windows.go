//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

// Não inclui FILE_APPEND_DATA, que em um named pipe também significa FILE_CREATE_PIPE_INSTANCE.
const pipeClientAccess = windows.FILE_GENERIC_READ | windows.FILE_WRITE_DATA

var (
	errServiceAbsent = errors.New("o serviço do túnel não está rodando")
	errServiceDenied = errors.New("este usuário não tem permissão para controlar o túnel. Ele foi instalado por outra conta do Windows")
)

// Dono explícito, o sistema: é isso que a janela confere antes de mandar a chave da VPN.
// Além do sistema e dos administradores, só o usuário que instalou conversa com o serviço.
func listenIPC(ownerSID string) (net.Listener, error) {
	sddl := "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if sid, err := windows.StringToSid(ownerSID); err == nil && sid.IsValid() {
		sddl += fmt.Sprintf("(A;;0x%x;;;%s)", pipeClientAccess, sid.String())
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(pipePath)
}

const maxIPCConnections = 8

func serveIPC(listener net.Listener, handle func(ipcRequest) ipcResponse) {
	slots := make(chan struct{}, maxIPCConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func(conn net.Conn) {
			defer func() { <-slots }()
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return
			}

			var req ipcRequest
			if err := readMessage(conn, &req); err != nil {
								return
			}
			if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
				return
			}
			writeMessage(conn, handle(req))
		}(conn)
	}
}

// Confere o dono e o PID do servidor na própria conexão, antes de mandar qualquer
// pedido. QueryServiceStatusEx exige apenas SERVICE_QUERY_STATUS, não administrador.
func verifyPipeServer(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !owner.IsWellKnown(windows.WinLocalSystemSid) {
		return windows.ERROR_ACCESS_DENIED
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(serviceName)
	service, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return err
	}
	if pid == 0 || status.ProcessId != pid || status.CurrentState != windows.SERVICE_RUNNING {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}

func openPipeClient(path string, timeout time.Duration) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(name, pipeClientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			if !time.Now().Before(deadline) {
				return nil, os.ErrDeadlineExceeded
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := verifyPipeServer(h); err != nil {
			windows.CloseHandle(h)
			return nil, err
		}
		f := os.NewFile(uintptr(h), path)
		if f == nil {
			windows.CloseHandle(h)
			return nil, errors.New("canal inválido")
		}
		return f, nil
	}
}

func callService(req ipcRequest, timeout time.Duration) (ipcResponse, error) {
	conn, err := openPipeClient(pipePath, 2*time.Second)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return ipcResponse{}, errServiceAbsent
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return ipcResponse{}, errServiceDenied
	case err != nil:
		return ipcResponse{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ipcResponse{}, err
	}

	if err := writeMessage(conn, req); err != nil {
		return ipcResponse{}, err
	}
	var resp ipcResponse
	if err := readMessage(conn, &resp); err != nil {
		return ipcResponse{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}
