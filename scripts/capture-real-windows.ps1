param([Parameter(Mandatory = $true)][string]$LabFolder)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Esta captura necesita una PowerShell abierta como administrador.'
}

$desktop = [Environment]::GetFolderPath('Desktop')
$resolved = [IO.Path]::GetFullPath($LabFolder).TrimEnd('\')
if (-not $resolved.StartsWith($desktop + '\SOC-Evidence-Lab-real-', [StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath $resolved -PathType Container)) {
    throw 'La carpeta debe ser una carpeta de laboratorio existente dentro del Escritorio del usuario actual.'
}
$windowsFolder = Join-Path $resolved '01-windows'
$sourceFiles = @('inventario-windows.txt', 'notas-windows.txt') | ForEach-Object { Join-Path $windowsFolder $_ }
foreach ($file in $sourceFiles) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Falta el archivo de prueba: $file" }
}

$subcategory = '{0CCE921D-69AE-11D9-BED3-505054503030}' # Audit File System
$backup = Join-Path $env:TEMP ('soc-evidence-audit-policy-' + [guid]::NewGuid().ToString('N') + '.csv')
$policyChanged = $false
$aclChanged = $false
$originalAcl = $null
$statusPath = Join-Path $resolved 'windows-audit-status.json'
$start = Get-Date
$captured = 0
$captureError = $null

try {
    & auditpol /backup "/file:$backup" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo guardar la política de auditoría anterior.' }
    & auditpol /set "/subcategory:$subcategory" /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo activar la auditoría de archivos.' }
    $policyChanged = $true

    $originalAcl = Get-Acl -LiteralPath $windowsFolder -Audit
    $acl = Get-Acl -LiteralPath $windowsFolder -Audit
    $rights = [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData
    $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $rule = [Security.AccessControl.FileSystemAuditRule]::new($everyone, $rights, $inheritance,
        [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AuditFlags]::Success)
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $windowsFolder -AclObject $acl
    $aclChanged = $true

    foreach ($file in $sourceFiles) {
        Add-Content -LiteralPath $file -Value ('Modificación auditada en Windows: ' + (Get-Date).ToString('o')) -Encoding UTF8
    }
    Start-Sleep -Seconds 2

    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $start.AddSeconds(-2) } -ErrorAction Stop)
    $matching = @($events | Where-Object {
        $xml = $_.ToXml()
        $xml.Contains($sourceFiles[0]) -or $xml.Contains($sourceFiles[1])
    })
    $captured = $matching.Count
    if ($captured -gt 0) {
        $body = "<Events>`n" + (($matching | ForEach-Object { $_.ToXml() }) -join "`n") + "`n</Events>`n"
        [IO.File]::WriteAllText((Join-Path $resolved 'windows-file-activity.xml'), $body, [Text.UTF8Encoding]::new($false))
    }
} catch {
    $captureError = $_.Exception.Message
} finally {
    $restoreErrors = @()
    if ($aclChanged) {
        try { Set-Acl -LiteralPath $windowsFolder -AclObject $originalAcl }
        catch { $restoreErrors += 'No se pudo restaurar la auditoría de la carpeta: ' + $_.Exception.Message }
    }
    if ($policyChanged) {
        try {
            & auditpol /restore "/file:$backup" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'auditpol /restore falló.' }
        } catch { $restoreErrors += 'No se pudo restaurar la política de auditoría: ' + $_.Exception.Message }
    }
    if ($restoreErrors.Count -eq 0 -and (Test-Path -LiteralPath $backup)) {
        Remove-Item -LiteralPath $backup -Force
    }
    [pscustomobject]@{
        capturedEvents = $captured
        export = if ($captured -gt 0) { 'windows-file-activity.xml' } else { $null }
        error = $captureError
        restoreErrors = $restoreErrors
        policyBackup = if ($restoreErrors.Count -gt 0) { $backup } else { $null }
    } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statusPath -Encoding UTF8
}

if ($captureError) { throw $captureError }
if ($restoreErrors.Count -gt 0) { throw ($restoreErrors -join '; ') }
if ($captured -eq 0) { throw 'No aparecieron eventos 4663 de los dos archivos; consulta windows-audit-status.json.' }
