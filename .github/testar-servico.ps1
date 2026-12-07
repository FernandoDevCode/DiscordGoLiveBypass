param([string]$Versao = 'dev')
$ErrorActionPreference = 'Stop'
# Teste privilegiado somente em máquina efêmera dedicada, nunca em instalação do usuário.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Este teste requer VM descartável hospedada pelo GitHub.' }
if (Get-Service -Name DiscordGoLiveBypass -ErrorAction SilentlyContinue) { throw 'Já existe um serviço instalado.' }
$env:DGLB_TEST_SERVICE = '1'
$env:DGLB_TEST_VERSION = $Versao
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$exe = (Resolve-Path ./DiscordGoLiveBypass.exe).Path
function Install-TestService {
    $p = Start-Process -FilePath $exe -ArgumentList @('-install', '-owner', $sid) -PassThru
    if (-not $p.WaitForExit(60000)) {
        $p.Kill()
        throw 'Instalação de teste demorou demais.'
    }
    if ($p.ExitCode -ne 0) { throw "Instalação falhou: $($p.ExitCode)" }
}
try {
    Install-TestService
    go test -count=1 -run '^TestInstalledServiceIPC$' .
    if ($LASTEXITCODE -ne 0) { throw 'Teste IPC com serviço real falhou.' }
    # Atualizar novamente exercita parada, substituição e reinício com os dados existentes.
    Install-TestService
    go test -count=1 -run '^TestInstalledServiceIPC$' .
    if ($LASTEXITCODE -ne 0) { throw 'Teste IPC após atualização falhou.' }
} finally {
    if (Get-Service -Name DiscordGoLiveBypass -ErrorAction SilentlyContinue) {
        go test -count=1 -run '^TestCleanupInstalledService$' .
        if ($LASTEXITCODE -ne 0) { throw 'Teste de desinstalação falhou.' }
    }
}
