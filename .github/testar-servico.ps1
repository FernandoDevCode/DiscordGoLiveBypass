param([string]$Versao = 'dev')
$ErrorActionPreference = 'Stop'
# Apenas VM descartável. Não testar ativação de VPN real nem acessar conta Proton.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Este teste requer VM descartável hospedada pelo GitHub.' }
if (Get-Service -Name DiscordGoLiveBypass -ErrorAction SilentlyContinue) { throw 'Já existe um serviço instalado.' }
$env:DGLB_TEST_SERVICE = '1'
$env:DGLB_TEST_VERSION = $Versao
$exe = (Resolve-Path ./DiscordGoLiveBypass.exe).Path
$work = Join-Path $env:PUBLIC ("DGLB-test-" + [guid]::NewGuid().ToString('N'))
$ownerName = 'dglb-owner-' + [guid]::NewGuid().ToString('N').Substring(0,6)
$strangerName = 'dglb-other-' + [guid]::NewGuid().ToString('N').Substring(0,6)

function Install-TestService([string]$Path, [string]$Sid, [bool]$Legacy = $false) {
    $argsInstall = @('-install', '-owner', $Sid)
    if (-not $Legacy) { $argsInstall += @('-source-sha256', (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash) }
    $p = Start-Process -FilePath $Path -ArgumentList $argsInstall -PassThru
    if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'Instalação de teste demorou demais.' }
    if ($p.ExitCode -ne 0) { throw "Instalação falhou: $($p.ExitCode)" }
}

function New-TestAccount([string]$Name) {
    $plain = [guid]::NewGuid().ToString('N') + 'aA9!'
    $password = ConvertTo-SecureString $plain -AsPlainText -Force
    $user = New-LocalUser -Name $Name -Password $password
    if (-not (Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object { $_.SID.Value -eq $user.SID.Value })) { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user }
    return [pscredential]::new("$env:COMPUTERNAME\$Name", $password)
}

function Invoke-UserTest([pscredential]$Credential, [string]$Expected) {
    $script = Join-Path $work 'test-user.ps1'
    $oldOutput = Join-Path $work "results\$Expected.txt"
    if (Test-Path -LiteralPath $oldOutput) { Remove-Item -LiteralPath $oldOutput -Force }
    $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $Credential -LoadUserProfile -WorkingDirectory $work -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $script + '"'), $Expected) -PassThru
    if (-not $p.WaitForExit(45000)) { $p.Kill(); throw "Teste $Expected excedeu o prazo." }
    $output = Join-Path $work "results\$Expected.txt"
    if (Test-Path -LiteralPath $output) { Get-Content -LiteralPath $output }
    else { throw "Teste IPC $Expected não produziu evidência; código $($p.ExitCode)." }
    if ($p.ExitCode -ne 0) { throw "Teste IPC $Expected falhou: $($p.ExitCode)" }
    if (-not (Select-String -LiteralPath $output -Pattern '^--- PASS: TestUnprivilegedInstalledIPC' -Quiet)) {
        throw "Teste IPC $Expected não executou o teste esperado."
    }
}

try {
    New-Item -ItemType Directory -Path $work | Out-Null
    $owner = New-TestAccount $ownerName
    $stranger = New-TestAccount $strangerName
    $sid = (Get-LocalUser -Name $ownerName).SID.Value
    go test -c -o (Join-Path $work 'dglb.test.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'Compilação dos testes de conta comum falhou.' }
    @'
param([string]$Expected)
$env:DGLB_IPC_EXPECT = $Expected
$exe = Join-Path $PSScriptRoot 'dglb.test.exe'
$output = Join-Path $PSScriptRoot "results\$Expected.txt"
& $exe '-test.run=^TestUnprivilegedInstalledIPC$' '-test.v' *>&1 | Out-File -LiteralPath $output -Encoding UTF8
exit $LASTEXITCODE
'@ | Set-Content -LiteralPath (Join-Path $work 'test-user.ps1') -Encoding UTF8
    icacls $work /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Permissões dos testes de conta comum falharam.' }

    # Instalação limpa e ACLs com o novo binário.
    Install-TestService $exe $sid
    $env:DGLB_TEST_EXPECT_CONF = '0'
    go test -count=1 -run '^TestInstalledServiceIPC$' .
    if ($LASTEXITCODE -ne 0) { throw 'Teste IPC administrativo falhou.' }
    Invoke-UserTest $owner 'owner'
    Invoke-UserTest $stranger 'stranger'
    go test -count=1 -run '^TestCleanupInstalledService$' .
    if ($LASTEXITCODE -ne 0) { throw 'Limpeza da instalação nova falhou.' }

    # Migração real da versão publicada, com hash fixado na auditoria da v2.2.2.
    $old = Join-Path $work 'v2.2.2.exe'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/FernandoDevCode/DiscordGoLiveBypass/releases/download/v2.2.2/DiscordGoLiveBypass.exe' -OutFile $old
    if ((Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash -ne 'a706bd656f795fbca43f5216e20070adb44b2918de9b699c3be010a2931f3779') { throw 'Binário v2.2.2 não corresponde ao hash auditado.' }
    Install-TestService $old $sid $true
    Invoke-UserTest $owner 'owner'
    Install-TestService $exe $sid
    $env:DGLB_TEST_EXPECT_CONF = '1'
    go test -count=1 -run '^TestInstalledServiceIPC$' .
    if ($LASTEXITCODE -ne 0) { throw 'Migração v2.2.2 não preservou os dados.' }
    Invoke-UserTest $owner 'owner'
    Invoke-UserTest $stranger 'stranger'
} finally {
    if (Get-Service -Name DiscordGoLiveBypass -ErrorAction SilentlyContinue) {
        go test -count=1 -run '^TestCleanupInstalledService$' .
        if ($LASTEXITCODE -ne 0) { throw 'Teste de desinstalação falhou.' }
    }
    foreach ($name in @($ownerName, $strangerName)) {
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $name }
    }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
