#requires -Version 5.1
# .\install.ps1                            Build and install, or update.
# .\install.ps1 -Binary PATH               Install a prebuilt agent-vaultd.exe.
# .\install.ps1 -Uninstall
# Add -Prefix DIR to use DIR in place of LOCALAPPDATA without task or PATH changes.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [ValidateNotNullOrEmpty()][string]$Binary,
    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Uninstall,
    [ValidateNotNullOrEmpty()][string]$Prefix
)

$ErrorActionPreference = 'Stop'
$root = $env:LOCALAPPDATA
if ($Prefix) {
    $root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Prefix)
    if ($root.TrimEnd('\') -eq ([string]$env:LOCALAPPDATA).TrimEnd('\')) {
        throw 'Use a staging directory other than LOCALAPPDATA.'
    }
}
$base = Join-Path $root 'agent-vault'
$bin = Join-Path $base 'bin'
$broker = Join-Path $bin 'agent-vaultd.exe'
$cli = Join-Path $bin 'agent-vault.cmd'
$log = Join-Path $base 'agent-vault.log'

function Build-Broker {
    if (!(Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
        throw 'Install Rust from https://rustup.rs or use -Binary with a Windows broker build.'
    }
    Push-Location -LiteralPath $PSScriptRoot
    $encoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $messages = cargo.exe build --release --locked --bin agent-vaultd --target-dir target --message-format=json-render-diagnostics
        if ($LASTEXITCODE -ne 0) { throw 'Cargo could not build agent-vaultd.' }
        foreach ($line in $messages) {
            $message = ConvertFrom-Json -InputObject $line
            if ($message.reason -eq 'compiler-artifact' -and $message.target.name -eq 'agent-vaultd' -and $message.executable) {
                return $message.executable
            }
        }
        throw 'Cargo did not report an executable for agent-vaultd.'
    } finally {
        [Console]::OutputEncoding = $encoding
        Pop-Location
    }
}

function Update-PathList([string]$value) {
    $entries = @($value -split ';' | Where-Object {
        [Environment]::ExpandEnvironmentVariables($_.Trim('"')).TrimEnd('\') -ne $bin
    })
    if (!$value) { $entries = @() }
    if (!$Uninstall) { $entries = @($bin) + $entries }
    return $entries -join ';'
}

function Update-UserPath {
    # Keep references such as %USERPROFILE% and the original registry value type.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $old = $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
        $new = Update-PathList $old
        if ($new -cne [string]$old) {
            $kind = if ($null -eq $old) { 'ExpandString' } else { $key.GetValueKind('Path') }
            $key.SetValue('Path', $new, $kind)
        }
    } finally {
        $key.Dispose()
    }
    $env:Path = Update-PathList $env:Path
}

function Register-Broker {
    $definition = $scheduler.NewTask(0)
    $definition.Principal.UserId = $sid
    $definition.Principal.RunLevel = 0 # TASK_RUNLEVEL_LUA
    $trigger = $definition.Triggers.Create(9) # TASK_TRIGGER_LOGON
    $trigger.UserId = $sid
    $action = $definition.Actions.Create(0) # TASK_ACTION_EXEC
    $action.Path = $broker
    $action.WorkingDirectory = $bin
    $settings = $definition.Settings
    $settings.ExecutionTimeLimit = 'PT0S'
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $settings.RestartInterval = 'PT1M'
    $settings.RestartCount = 999
    # TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN
    $registered = $folder.RegisterTaskDefinition($taskName, $definition, 6, $sid, $null, 3)
    $null = $registered.Run($null)
    return $registered
}

function Test-Port {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect('127.0.0.1', $port)
        return $true
    } catch [Net.Sockets.SocketException] {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Wait-Broker {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        if ($task.State -eq 4 -and (Test-Port)) {
            $status = & $broker status
            if ($LASTEXITCODE -eq 0) {
                Write-Host "The broker runs. Task: $taskName. Log: $log"
                $status
                switch -Wildcard ($status | Select-Object -First 1) {
                    'The vault is locked*' { Write-Host 'Run: agent-vault unlock' }
                    'No Bitwarden account*' { Write-Host 'Run: agent-vault login' }
                }
                return
            }
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "The broker did not start on 127.0.0.1:$port. Task: $taskName. Last result: $($task.LastTaskResult). See $log."
}

if (!$Uninstall) {
    if (!$Binary) { $Binary = Build-Broker }
    if (!(Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "No broker file at $Binary." }
    $null = [IO.Directory]::CreateDirectory($bin)
    [IO.File]::Copy((Get-Item -LiteralPath $Binary).FullName, "$broker.new", $true)
}

if (!$Prefix) {
    $desktop = Join-Path $base 'agent-vault.exe'
    if (Test-Path -LiteralPath $desktop -PathType Leaf) {
        $version = (Get-Item -LiteralPath $desktop).VersionInfo.ProductVersion
        if ($version -notmatch '^(\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]'0.5.1') {
            Write-Warning 'Update the desktop app to 0.5.1 or later before you uninstall it. Older versions delete broker data.'
        }
    }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $taskName = "agent-vault-$sid"
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('\')
    try {
        $task = $folder.GetTask($taskName)
    } catch {
        if ($_.Exception.GetBaseException().HResult -ne -2147024894) { throw } # ERROR_FILE_NOT_FOUND
        $task = $null
    }
    if ($task) {
        if ($task.State -in 2, 4) { $task.Stop(0) }
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while ($task.State -in 2, 4) {
            if ([DateTime]::UtcNow -ge $deadline) { throw "Cannot stop task $taskName." }
            Start-Sleep -Milliseconds 250
        }
        if ($Uninstall) { $folder.DeleteTask($taskName, 0) }
    }
}

if ($Uninstall) {
    foreach ($file in @($broker, "$broker.new", $cli)) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
    }
    if (!$Prefix) { Update-UserPath }
    Write-Host "Removed the broker and CLI from $bin. Kept your data and logs."
    return
}

if (!$Prefix) {
    $port = if ($env:AGENT_VAULT_PORT) { [int]$env:AGENT_VAULT_PORT } else { 8787 }
    if (Test-Port) {
        Remove-Item -LiteralPath "$broker.new"
        throw "Another program uses 127.0.0.1:$port. Stop it and run install.ps1 again."
    }
}

Move-Item -LiteralPath "$broker.new" -Destination $broker -Force
$wrapper = @'
@echo off
setlocal DisableDelayedExpansion
if not "%~1"=="" goto run
"%~dp0agent-vaultd.exe" help 1>&2
exit /b 2
:run
"%~dp0agent-vaultd.exe" %*
exit /b %errorlevel%
'@
[IO.File]::WriteAllText($cli, ($wrapper -replace '\r?\n', "`r`n") + "`r`n", [Text.Encoding]::ASCII)
Write-Host "Installed $broker and $cli."
if ($Prefix) {
    Write-Host 'Staged files only. No task or PATH changes.'
    return
}

$task = Register-Broker
Update-UserPath
Write-Host 'Sign out and sign in again to use the new PATH in other applications.'
Wait-Broker
