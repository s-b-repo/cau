param(
    [Parameter(Mandatory = $true)][string]$Payload,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Output,
    [Parameter(Mandatory = $true)][string]$Wix,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64'
)

$ErrorActionPreference = 'Stop'
if (-not $env:CAU_WINDOWS_CERT_PFX_B64 -or -not $env:CAU_WINDOWS_CERT_PASSWORD -or -not $env:CAU_WINDOWS_TIMESTAMP_URL) {
    throw 'Windows signing requires the certificate, password and timestamp URL'
}
$timestamp = [Uri]$env:CAU_WINDOWS_TIMESTAMP_URL
if ($timestamp.Scheme -ne 'https') {
    throw 'Windows timestamp URL must use HTTPS'
}
$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$signtool = Get-ChildItem -Path "$kit/*/x64/signtool.exe" -File |
    Sort-Object -Property { [version]$_.Directory.Parent.Name } -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'Windows SDK SignTool was not found' }

$work = Join-Path $env:RUNNER_TEMP ([Guid]::NewGuid().ToString('N'))
$null = New-Item -Path $work -ItemType Directory
try {
    $certificate = Join-Path $work 'signing.pfx'
    [IO.File]::WriteAllBytes($certificate, [Convert]::FromBase64String($env:CAU_WINDOWS_CERT_PFX_B64))
    Remove-Item Env:CAU_WINDOWS_CERT_PFX_B64
    $cert = Import-PfxCertificate -FilePath $certificate -CertStoreLocation Cert:\CurrentUser\My `
        -Password (ConvertTo-SecureString -AsPlainText -Force $env:CAU_WINDOWS_CERT_PASSWORD)
    Remove-Item Env:CAU_WINDOWS_CERT_PASSWORD
    if (@($cert).Count -ne 1 -or -not $cert.Thumbprint -or -not $cert.HasPrivateKey) {
        throw 'Expected one Authenticode certificate with a private key'
    }
    $signed = Join-Path $work payload
    Copy-Item -LiteralPath $Payload -Destination $signed -Recurse
    function Sign-Artifact([string]$Path) {
        & $signtool sign /sha1 $cert.Thumbprint /fd SHA256 /td SHA256 /tr $timestamp.AbsoluteUri $Path
        if ($LASTEXITCODE -ne 0) { throw "SignTool failed to sign $Path" }
        & $signtool verify /pa /tw $Path
        if ($LASTEXITCODE -ne 0) { throw "SignTool did not verify a timestamped signature for $Path" }
    }
    Sign-Artifact (Join-Path $signed 'cau.exe')
    Sign-Artifact (Join-Path $signed 'cau-mcp.exe')
    & "$PSScriptRoot/build-windows-installer.ps1" -Payload $signed -Version $Version -Output $Output -Wix $Wix -Arch $Arch
    Sign-Artifact $Output
} finally {
    if ($cert -and $cert.Thumbprint) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    Remove-Item -LiteralPath $work -Recurse -Force
}
