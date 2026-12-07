//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/driver"
)

const (
	serviceName        = "DiscordGoLiveBypass"
	serviceDisplayName = "DiscordGoLiveBypass"
	serviceDescription = "Mantém o túnel WireGuard que leva só o tráfego do Discord para fora do Brasil."

	serviceConfName = "wireguard.conf"
	maxLogBytes     = 1024 * 1024
)

// Não usar as variáveis de ambiente do chamador como fallback em operações elevadas.
func knownFolderChild(id *windows.KNOWNFOLDERID, name string) string {
	path, err := windows.KnownFolderPath(id, 0)
	if err != nil || !filepath.IsAbs(path) {
		return ""
	}
	return filepath.Join(path, name)
}

func programDir() string {
	return knownFolderChild(windows.FOLDERID_ProgramFiles, "DiscordGoLiveBypass")
}
func installedExe() string {
	dir := programDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "DiscordGoLiveBypass.exe")
}
func serviceDataDir() string {
	return knownFolderChild(windows.FOLDERID_ProgramData, "DiscordGoLiveBypass")
}
func startMenuShortcut() string {
	return knownFolderChild(windows.FOLDERID_CommonPrograms, "DiscordGoLiveBypass.lnk")
}

type serviceSettings struct {
	Enabled  bool   `json:"enabled"`
	OwnerSID string `json:"owner_sid,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

func loadSettings(dir string) serviceSettings {
	var settings serviceSettings
	if raw, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		json.Unmarshal(raw, &settings)
	}
	return settings
}

func saveSettings(dir string, settings serviceSettings) error {
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "settings.json"), raw)
}

func writeAtomic(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".dglb-*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	_, writeErr := file.Write(raw)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, path)
}

type tunnelService struct {
	mu       sync.Mutex
	dir      string
	engine   *Engine
	settings serviceSettings
	closing bool
}

func (s *tunnelService) readConf() (string, bool) {
	raw, err := os.ReadFile(filepath.Join(s.dir, serviceConfName))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

// O dono é quem instalou, e é no AppData dele que o Discord escreve o log.
func (s *tunnelService) start(text string) {
	s.engine.Start(text, effectiveMode(s.settings.Mode), discordLogPaths(s.settings.OwnerSID))
}

func (s *tunnelService) status() ServiceStatus {
	engine := s.engine.Status()
	status := ServiceStatus{
		Version:   version,
		Enabled:   s.settings.Enabled,
		State:     engine.State,
		Error:     engine.Error,
		Endpoint:  engine.Endpoint,
		Mode:      effectiveMode(s.settings.Mode),
		Routes:    engine.Routes,
		LogsAvailable: engine.LogsAvailable,
		Streams:   engine.Streams,
		Handshake: -1,
		Rx:        engine.Rx,
		Tx:        engine.Tx,
	}
	if engine.Handshake >= 0 {
		status.Handshake = int64(engine.Handshake.Seconds())
	}
	if text, ok := s.readConf(); ok {
		status.HasConf = true
		if cfg, err := parseConf(text, "guardado"); err == nil {
			summary := summarize(cfg, text)
			status.Server = summary.Server
			if status.Endpoint == "" {
				status.Endpoint = summary.Endpoint
			}
		}
	}
	return status
}

func (s *tunnelService) handle(req ipcRequest) ipcResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	fail := func(err error) ipcResponse {
		return ipcResponse{Error: err.Error(), Status: s.status()}
	}

	if s.closing {
		return ipcResponse{Error: "serviço está encerrando"}
	}

	switch req.Cmd {
	case cmdStatus:
	case cmdSetConf:
		if _, err := parseConf(req.Conf, "enviado"); err != nil {
			return fail(err)
		}
		if err := writeAtomic(filepath.Join(s.dir, serviceConfName), []byte(req.Conf)); err != nil {
			return fail(fmt.Errorf("não consegui guardar o arquivo da VPN: %v", err))
		}
		log.Printf("arquivo da VPN trocado")
		if s.settings.Enabled {
			s.start(req.Conf)
		}
	case cmdEnable:
		text, ok := s.readConf()
		if !ok {
			return fail(errors.New("falta o arquivo da VPN"))
		}
		s.settings.Enabled = true
		if err := saveSettings(s.dir, s.settings); err != nil {
			log.Printf("guardando a preferência: %v", err)
		}
		s.start(text)
	case cmdSetMode:
		if !validMode(req.Mode) {
			return fail(fmt.Errorf("modo desconhecido: %q", req.Mode))
		}
		s.settings.Mode = req.Mode
		if err := saveSettings(s.dir, s.settings); err != nil {
			return fail(fmt.Errorf("não consegui guardar o modo: %v", err))
		}
		log.Printf("modo trocado para %s", req.Mode)
		s.engine.SetMode(req.Mode)
	case cmdDisable:
		s.settings.Enabled = false
		if err := saveSettings(s.dir, s.settings); err != nil {
			log.Printf("guardando a preferência: %v", err)
		}
		s.engine.Stop()
	default:
		return fail(fmt.Errorf("pedido desconhecido: %q", req.Cmd))
	}
	return ipcResponse{OK: true, Status: s.status()}
}

func (s *tunnelService) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	listener, err := listenIPC(s.settings.OwnerSID)
	if err != nil {
		log.Printf("não consegui abrir o canal da janela: %v", err)
		return true, 1
	}
	go serveIPC(listener, s.handle)

	if s.settings.Enabled {
		if text, ok := s.readConf(); ok {
			s.start(text)
		}
	}
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			changes <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			listener.Close()
			s.mu.Lock()
			s.closing = true
			s.engine.Stop()
			s.mu.Unlock()
			log.Printf("serviço parado")
			return false, 0
		}
	}
	return false, 0
}

func runService() error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("o serviço precisa rodar como LocalSystem")
	}
	running, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !running {
		return errors.New("o serviço deve ser iniciado pelo Windows")
	}
	dir := serviceDataDir()
	if err := protectDataDir(dir); err != nil {
		return err
	}

	logPath := filepath.Join(dir, "tunnel.log")
	if file, err := newBoundedLog(logPath, maxLogBytes); err == nil {
		defer file.Close()
		log.SetOutput(file)
	}
	log.SetFlags(log.Ldate | log.Ltime)
	log.Printf("serviço iniciando, versão %s", version)

	s := &tunnelService{dir: dir, engine: NewEngine(), settings: loadSettings(dir)}
	return svc.Run(serviceName, s)
}

func waitServiceState(service *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("o serviço não chegou ao estado esperado a tempo")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func stopService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitServiceState(service, svc.Stopped, 30*time.Second)
}

// Um executável em uso não pode ser sobrescrito, mas pode ser renomeado. A janela antiga
// pode estar aberta a partir da pasta instalada justamente durante uma atualização.
func replaceFile(src, dest string, raw []byte) error {
	if same, _ := sameFile(src, dest); same {
		return nil
	}
	old := dest + ".antigo"
	os.Remove(old)
	if _, err := os.Stat(dest); err == nil {
		if err := os.Rename(dest, old); err != nil {
			return err
		}
	}
	if err := writeAtomic(dest, raw); err != nil {
		os.Rename(old, dest)
		return err
	}
	if err := os.Remove(old); err != nil {
		deleteOnReboot(old)
	}
	return nil
}

func deleteOnReboot(path string) {
	if p, err := windows.UTF16PtrFromString(path); err == nil {
		windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
}

func hiddenCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

func createShortcut(link, target string) error {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	script := fmt.Sprintf("$s = (New-Object -ComObject WScript.Shell).CreateShortcut(%s); $s.TargetPath = %s; $s.WorkingDirectory = %s; $s.Description = 'Go Live de volta no Discord'; $s.Save()",
		quote(link), quote(target), quote(filepath.Dir(target)))
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	if link == "" || target == "" {
		return errors.New("pasta do sistema indisponível")
	}
	if err := checkFolderParent(link); err != nil {
		return err
	}
	if _, err := os.Lstat(link); err == nil {
		if err := checkProtectedEntry(link, false, true); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	cmd := hiddenCommand(filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Dir = systemDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installService copia o executável para Arquivos de Programas, registra o serviço e o
// atalho no menu Iniciar. Serve também de atualização: rodado por uma versão mais nova,
// troca o executável e reinicia o serviço com a configuração que já estava guardada.
func installService(ownerSID, expectedSHA string) error {
	if !isElevated() {
		return errors.New("a instalação precisa de permissão de administrador")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	// Ler e validar o mesmo handle bloqueado antes de parar ou alterar o serviço.
	source, err := lockInstallSource(exe)
	if err != nil {
		return err
	}
	defer source.Close()
	raw, digest, err := readInstallSource(source)
	if err != nil {
		return err
	}
	if expectedSHA == "" || !strings.EqualFold(digest, expectedSHA) {
		return errors.New("o executável mudou ou a instalação não foi iniciada pela janela normal")
	}

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("não consegui falar com o gerenciador de serviços: %v", err)
	}
	defer manager.Disconnect()

	if err := prepareProtectedDir(programDir(), true, true); err != nil {
		return fmt.Errorf("pasta do programa insegura ou indisponível: %w", err)
	}
	dir := serviceDataDir()
	if err := protectDataDir(dir); err != nil {
		return fmt.Errorf("pasta de dados insegura ou indisponível: %w", err)
	}
	if ownerSID != "" {
		sid, err := windows.StringToSid(ownerSID)
		if err != nil || !sid.IsValid() {
			return errors.New("usuário de instalação inválido")
		}
	}
	existing, err := manager.OpenService(serviceName)
	if err == nil {
		defer existing.Close()
		if err := stopService(existing); err != nil {
			return err
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	if err := replaceFile(exe, installedExe(), raw); err != nil {
		return fmt.Errorf("não consegui copiar o programa para %s: %v", programDir(), err)
	}

	settings := loadSettings(dir)
	if ownerSID != "" {
		settings.OwnerSID = ownerSID
	}
	if err := saveSettings(dir, settings); err != nil {
		return err
	}

	config := mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  serviceDisplayName,
		Description:  serviceDescription,
	}
	service := existing
	if service == nil {
		service, err = manager.CreateService(serviceName, installedExe(), config, "-service")
		if err != nil {
			return fmt.Errorf("não consegui registrar o serviço: %v", err)
		}
		defer service.Close()
	} else {
		current, err := service.Config()
		if err != nil {
			return err
		}
		current.ServiceStartName = "LocalSystem"
		current.BinaryPathName = fmt.Sprintf("%q -service", installedExe())
		current.StartType = config.StartType
		current.DisplayName = config.DisplayName
		current.Description = config.Description
		if err := service.UpdateConfig(current); err != nil {
			return fmt.Errorf("não consegui atualizar o serviço: %v", err)
		}
	}

	// Se o serviço cair, o Windows sobe de novo: sem ele o Discord perde o túnel até a
	// próxima vez que a pessoa abrir a janela.
	service.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, uint32((24 * time.Hour).Seconds()))

	if err := service.Start(); err != nil {
		return fmt.Errorf("o serviço foi instalado mas não iniciou: %v", err)
	}
	if err := waitServiceState(service, svc.Running, 20*time.Second); err != nil {
		return fmt.Errorf("o serviço foi instalado mas não ficou de pé: %v", err)
	}

	if err := createShortcut(startMenuShortcut(), installedExe()); err != nil {
		log.Printf("atalho do menu Iniciar: %v", err)
	}
	return nil
}

// uninstallService executa a partir do programa instalado e espera a janela fechar.
// O executável que continuar em uso é removido apenas no próximo reinício.
func uninstallService(waitPID int) error {
	if !isElevated() {
		return errors.New("a desinstalação precisa de permissão de administrador")
	}
	if err := prepareProtectedDir(programDir(), true, false); err != nil {
		return err
	}
	if err := prepareProtectedDir(serviceDataDir(), false, false); err != nil {
		return err
	}
	if waitPID > 0 {
		waitProcessExit(waitPID, 30*time.Second)
	}

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("não consegui falar com o gerenciador de serviços: %v", err)
	}
	defer manager.Disconnect()

	if service, err := manager.OpenService(serviceName); err == nil {
		if err := stopService(service); err != nil {
			service.Close()
			return err
		}
		if err := service.Delete(); err != nil {
			service.Close()
			return fmt.Errorf("não consegui remover o serviço: %v", err)
		}
		service.Close()
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}

	// O serviço já fechou o adaptador. Sem nenhum outro em uso, o driver sai junto.
	func() {
		defer func() { recover() }()
		driver.Uninstall()
	}()

	if link := startMenuShortcut(); link != "" && checkFolderParent(link) == nil && checkProtectedEntry(link, false, true) == nil {
		os.Remove(link)
	}
	if err := os.RemoveAll(serviceDataDir()); err != nil {
		return fmt.Errorf("não consegui apagar os dados do serviço: %w", err)
	}
	// O que ainda estiver em uso sai na próxima reinicialização. O Windows só apaga uma
	// pasta vazia, então os arquivos vão para a fila antes dela.
	if err := os.RemoveAll(programDir()); err != nil {
		var leftovers []string
		filepath.Walk(programDir(), func(path string, info os.FileInfo, err error) error {
			if err == nil {
				leftovers = append(leftovers, path)
			}
			return nil
		})
		for i := len(leftovers) - 1; i >= 0; i-- {
			deleteOnReboot(leftovers[i])
		}
	}

	return nil
}

func waitProcessExit(pid int, timeout time.Duration) {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(handle)
	windows.WaitForSingleObject(handle, uint32(timeout.Milliseconds()))
}
