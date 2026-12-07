//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

func TestPipeRights(t *testing.T) {
	if pipeClientAccess&windows.FILE_APPEND_DATA != 0 {
		t.Fatal("cliente pode criar instâncias do pipe")
	}
	if pipeClientAccess&(windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.READ_CONTROL) !=
		windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.READ_CONTROL {
		t.Fatal("cliente não pode trocar mensagens ou examinar o dono")
	}
}

func TestRejectFakePipe(t *testing.T) {
	path := fmt.Sprintf("%s-teste-%d", pipePath, os.Getpid())
	sid := currentUserSID()
	if sid == "" {
		t.Fatal("SID de teste indisponível")
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
		accepted <- err
	}()
	if conn, err := openPipeClient(path, 2*time.Second); err == nil {
		conn.Close()
		t.Fatal("servidor não registrado aceito")
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("servidor falso rejeitado por erro inesperado: %v", err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("teste não chegou a se conectar ao fake pipe")
	}
}

func TestProtectedEntryRejectsHardlink(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "arquivo"), filepath.Join(dir, "link")
	if err := os.WriteFile(file, []byte("sentinela"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, link); err != nil {
		t.Fatal(err)
	}
	if err := checkProtectedEntry(link, false, true); err == nil {
		t.Fatal("hardlink aceito")
	}
}

func TestProtectedEntryRejectsUntrustedOwner(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString("O:WDD:(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	if trustedFileOwner(owner) {
		t.Fatal("Everyone não é dono confiável")
	}
}

// Só executado em VM hospedada pelo GitHub, depois de instalar o binário recém-compilado.
// Exercita o canal verdadeiro com o serviço LocalSystem, escrita atômica, reinício lógico
// das preferências e limpeza, sem conectar VPN ou consultar o Proton.
func TestInstalledServiceIPC(t *testing.T) {
	if os.Getenv("DGLB_TEST_SERVICE") != "1" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("teste de integração reservado ao runner descartável")
	}
	resp, err := callService(ipcRequest{Cmd: cmdStatus}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Status.Version != os.Getenv("DGLB_TEST_VERSION") || resp.Status.Enabled || resp.Status.HasConf != (os.Getenv("DGLB_TEST_EXPECT_CONF") == "1") {
		t.Fatalf("estado inicial inesperado: %+v", resp)
	}
	if os.Getenv("DGLB_TEST_EXPECT_CONF") == "1" {
		if resp.Status.Mode != modeFull || resp.Status.Endpoint != "203.0.113.10:51820" {
			t.Fatalf("configuração não preservada na atualização: %+v", resp.Status)
		}
	}

	for _, mode := range []string{modeFull, modeStream} {
		resp, err := callService(ipcRequest{Cmd: cmdSetMode, Mode: mode}, 5*time.Second)
		if err != nil || resp.Status.Mode != mode {
			t.Fatalf("modo %s: %+v, %v", mode, resp, err)
		}
	}
	if err := prepareProtectedDir(programDir(), true, false); err != nil {
		t.Fatal(err)
	}
	if err := protectDataDir(serviceDataDir()); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupInstalledService(t *testing.T) {
	if os.Getenv("DGLB_TEST_SERVICE") != "1" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("teste de integração reservado ao runner descartável")
	}
	if err := uninstallService(0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(serviceDataDir()); !os.IsNotExist(err) {
		t.Fatalf("dados não removidos: %v", err)
	}
	if _, err := os.Stat(programDir()); !os.IsNotExist(err) {
		t.Fatalf("programa não removido: %v", err)
	}
}

var (
	ipcTestExpect = flag.String("dglb-ipc-expect", "", "conta a testar na VM descartável")
	ipcTestSID = flag.String("dglb-ipc-sid", "", "SID esperado na VM descartável")
)

func TestUnprivilegedInstalledIPC(t *testing.T) {
	expect := *ipcTestExpect
	if expect == "" { t.Skip("teste de integração de usuário comum") }
	if isElevated() { t.Fatal("teste precisa rodar sem elevação") }
	if *ipcTestSID == "" || currentUserSID() != *ipcTestSID {
		t.Fatal("teste não rodou com a identidade Windows esperada")
	}
	resp, err := callService(ipcRequest{Cmd: cmdStatus}, 5*time.Second)
	switch expect {
	case "owner":
		if err != nil || !resp.OK { t.Fatalf("dono não conseguiu acesso: %v", err) }
		resp, err = callService(ipcRequest{Cmd: cmdSetConf, Conf: sampleConf}, 10*time.Second)
		if err != nil || !resp.Status.HasConf || resp.Status.Enabled { t.Fatalf("dono não guardou configuração sem ativar: %v", err) }
		resp, err = callService(ipcRequest{Cmd: cmdSetMode, Mode: modeFull}, 10*time.Second)
		if err != nil || resp.Status.Mode != modeFull { t.Fatalf("modo não guardado: %v", err) }
	case "stranger":
		if !errors.Is(err, errServiceDenied) { t.Fatalf("conta estranha não foi recusada: %v", err) }
		_, err = callService(ipcRequest{Cmd: cmdDisable}, 5*time.Second)
		if !errors.Is(err, errServiceDenied) { t.Fatalf("conta estranha conseguiu enviar comando: %v", err) }
	default:
		t.Fatal("expectativa de teste não reconhecida")
	}
}
