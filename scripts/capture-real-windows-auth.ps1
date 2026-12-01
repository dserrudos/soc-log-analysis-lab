param([Parameter(Mandatory = $true)][string]$LabFolder)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'La lectura de Seguridad necesita PowerShell como administrador.'
}
$desktop = [Environment]::GetFolderPath('Desktop')
$resolved = [IO.Path]::GetFullPath($LabFolder).TrimEnd('\')
if (-not $resolved.StartsWith($desktop + '\SOC-Evidence-Lab-real-', [StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath $resolved -PathType Container)) {
    throw 'Indica la carpeta de pruebas existente del Escritorio.'
}
try {
    $selected = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625 } -MaxEvents 20 -ErrorAction Stop)
} catch {
    [IO.File]::WriteAllText((Join-Path $resolved 'windows-auth-error.txt'), $_.Exception.Message)
    throw
}
if ($selected.Count -eq 0) { throw 'No se encontraron eventos 4624/4625 recientes.' }
$body = "<Events>`n" + (($selected | ForEach-Object { $_.ToXml() }) -join "`n") + "`n</Events>`n"
[IO.File]::WriteAllText((Join-Path $resolved 'windows-auth.xml'), $body, [Text.UTF8Encoding]::new($false))
Write-Output "Exportados $($selected.Count) eventos reales de autenticación recientes."
