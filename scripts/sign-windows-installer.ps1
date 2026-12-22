param(
    [Parameter(Mandatory = $true)][string]$Payload,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Output,
    [Parameter(Mandatory = $true)][string]$Wix,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64'
)

$ErrorActionPreference = 'Stop'

# Select signing mode:
#   - 'pfx' (default when CAU_WINDOWS_CERT_PFX_B64 is set): local PFX import + SignTool /sha1
#   - 'azure-trusted-signing' (opt-in): SignTool /dlib Azure.CodeSigning.Dlib.dll /dmdf metadata.json
$mode = if ($env:CAU_WINDOWS_SIGNING_MODE) { $env:CAU_WINDOWS_SIGNING_MODE.Trim().ToLowerInvariant() } else { 'pfx' }
if ($mode -notin 'pfx', 'azure-trusted-signing') {
    throw "Unsupported CAU_WINDOWS_SIGNING_MODE '$mode' (expected 'pfx' or 'azure-trusted-signing')"
}

if ($mode -eq 'pfx') {
    if ($env:CAU_AZURE_SIGNING_ACCOUNT -or $env:CAU_AZURE_SIGNING_PROFILE -or $env:CAU_AZURE_SIGNING_DLIB) {
        throw 'Refusing ambiguous signing config: Azure Trusted Signing variables are set while mode is pfx'
    }
    if (-not $env:CAU_WINDOWS_CERT_PFX_B64 -or -not $env:CAU_WINDOWS_CERT_PASSWORD -or -not $env:CAU_WINDOWS_TIMESTAMP_URL) {
        throw 'Windows PFX signing requires CAU_WINDOWS_CERT_PFX_B64, CAU_WINDOWS_CERT_PASSWORD and CAU_WINDOWS_TIMESTAMP_URL'
    }
} else {
    if ($env:CAU_WINDOWS_CERT_PFX_B64 -or $env:CAU_WINDOWS_CERT_PASSWORD) {
        throw 'Refusing ambiguous signing config: PFX variables are set while mode is azure-trusted-signing'
    }
    foreach ($var in 'CAU_AZURE_SIGNING_ENDPOINT', 'CAU_AZURE_SIGNING_ACCOUNT', 'CAU_AZURE_SIGNING_PROFILE', 'CAU_AZURE_SIGNING_DLIB') {
        $val = [Environment]::GetEnvironmentVariable($var)
        if (-not $val -or $val -match '[\r\n\0"]') {
            throw "Azure Trusted Signing requires valid $var without quotes or control characters"
        }
    }
    $endpoint = $null
    if (-not [Uri]::TryCreate($env:CAU_AZURE_SIGNING_ENDPOINT, [UriKind]::Absolute, [ref]$endpoint) -or $endpoint.Scheme -ne 'https' -or -not $endpoint.Host) {
        throw 'CAU_AZURE_SIGNING_ENDPOINT must be an https:// URL (e.g. https://eus.codesigning.azure.net)'
    }
    if ($endpoint.Host -notmatch '^[a-z0-9-]+\.codesigning\.azure\.net$' -or $endpoint.UserInfo -or -not $endpoint.IsDefaultPort) {
        throw "CAU_AZURE_SIGNING_ENDPOINT must be https://<region>.codesigning.azure.net on default port 443 with no credentials (got '$($endpoint.AbsoluteUri)')"
    }
    if ($env:CAU_AZURE_SIGNING_ACCOUNT -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{1,62}$') {
        throw 'CAU_AZURE_SIGNING_ACCOUNT contains invalid characters'
    }
    if ($env:CAU_AZURE_SIGNING_PROFILE -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{1,62}$') {
        throw 'CAU_AZURE_SIGNING_PROFILE contains invalid characters'
    }
    if ($env:CAU_AZURE_SIGNING_CORRELATION_ID -and $env:CAU_AZURE_SIGNING_CORRELATION_ID -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        throw 'CAU_AZURE_SIGNING_CORRELATION_ID contains invalid characters'
    }
    $dlibPath = (Resolve-Path -LiteralPath $env:CAU_AZURE_SIGNING_DLIB -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $dlibPath -PathType Leaf) -or [IO.Path]::GetFileName($dlibPath) -ine 'Azure.CodeSigning.Dlib.dll') {
        throw "CAU_AZURE_SIGNING_DLIB must point to an existing Azure.CodeSigning.Dlib.dll file: $dlibPath"
    }
    $dlibSig = Get-AuthenticodeSignature -LiteralPath $dlibPath
    if ($dlibSig.Status -ne 'Valid' -or -not $dlibSig.SignerCertificate -or $dlibSig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "Refusing unsigned or unexpected-publisher Azure.CodeSigning.Dlib.dll (status=$($dlibSig.Status), subject='$($dlibSig.SignerCertificate.Subject)')"
    }
    if (-not $env:CAU_WINDOWS_TIMESTAMP_URL) {
        $env:CAU_WINDOWS_TIMESTAMP_URL = 'https://timestamp.acs.microsoft.com'
    }
}

$timestamp = $null
if (-not [Uri]::TryCreate($env:CAU_WINDOWS_TIMESTAMP_URL, [UriKind]::Absolute, [ref]$timestamp) -or $timestamp.Scheme -ne 'https' -or -not $timestamp.Host -or $timestamp.UserInfo) {
    throw 'Windows timestamp URL must be an HTTPS URI without credentials'
}

$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$signtool = Get-ChildItem -Path "$kit/*/x64/signtool.exe" -File |
    Sort-Object -Property { [version]$_.Directory.Parent.Name } -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'Windows SDK SignTool was not found' }
if ($mode -eq 'azure-trusted-signing') {
    $sdkVer = [version](Split-Path -Leaf (Split-Path -Parent (Split-Path -Parent $signtool)))
    if ($sdkVer -lt [version]'10.0.22621.0') {
        throw "Azure Trusted Signing requires Windows SDK SignTool >= 10.0.22621.0 (found $sdkVer)"
    }
}

# Create the temp staging directory with a protected DACL before writing signing material.
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$work = Join-Path $tempRoot ([Guid]::NewGuid().ToString('N'))
$null = New-Item -Path $work -ItemType Directory
$cert = $null
$metadataPath = $null
try {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & "$env:SystemRoot\System32\icacls.exe" $work /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${currentUser}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to restrict ACL on signing work directory $work" }

    if ($mode -eq 'pfx') {
        $certificate = Join-Path $work 'signing.pfx'
        [IO.File]::WriteAllBytes($certificate, [Convert]::FromBase64String($env:CAU_WINDOWS_CERT_PFX_B64))
        Remove-Item Env:CAU_WINDOWS_CERT_PFX_B64
        $cert = Import-PfxCertificate -FilePath $certificate -CertStoreLocation Cert:\CurrentUser\My `
            -Password (ConvertTo-SecureString -AsPlainText -Force $env:CAU_WINDOWS_CERT_PASSWORD)
        Remove-Item Env:CAU_WINDOWS_CERT_PASSWORD
        # Delete the PFX file from disk immediately after import rather than waiting for finally.
        Remove-Item -LiteralPath $certificate -Force -ErrorAction SilentlyContinue
        if (@($cert).Count -ne 1 -or -not $cert.Thumbprint -or -not $cert.HasPrivateKey) {
            throw 'Expected one Authenticode certificate with a private key'
        }
    } else {
        # Authenticate externally via az login / Managed Identity / OIDC (Artifact Signing Certificate Profile Signer role).
        $meta = [ordered]@{
            Endpoint               = $endpoint.GetLeftPart([UriPartial]::Authority)
            CodeSigningAccountName = $env:CAU_AZURE_SIGNING_ACCOUNT
            CertificateProfileName = $env:CAU_AZURE_SIGNING_PROFILE
        }
        if ($env:CAU_AZURE_SIGNING_CORRELATION_ID) {
            $meta['CorrelationId'] = $env:CAU_AZURE_SIGNING_CORRELATION_ID
        }
        $metadataPath = Join-Path $work 'metadata.json'
        [IO.File]::WriteAllText($metadataPath, ($meta | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
    }

    $signed = Join-Path $work payload
    Copy-Item -LiteralPath $Payload -Destination $signed -Recurse
    function Sign-Artifact([string]$Path) {
        if ($mode -eq 'pfx') {
            & $signtool sign /sha1 $cert.Thumbprint /fd SHA256 /td SHA256 /tr $timestamp.AbsoluteUri $Path
        } else {
            & $signtool sign /fd SHA256 /td SHA256 /tr $timestamp.AbsoluteUri /dlib $dlibPath /dmdf $metadataPath $Path
        }
        if ($LASTEXITCODE -ne 0) { throw "SignTool ($mode) failed to sign $Path" }
        & $signtool verify /pa /tw $Path
        if ($LASTEXITCODE -ne 0) { throw "SignTool did not verify a timestamped signature for $Path" }
    }
    Sign-Artifact (Join-Path $signed 'cau.exe')
    Sign-Artifact (Join-Path $signed 'cau-mcp.exe')
    & "$PSScriptRoot/build-windows-installer.ps1" -Payload $signed -Version $Version -Output $Output -Wix $Wix -Arch $Arch
    Sign-Artifact $Output
} finally {
    if ($cert -and $cert.Thumbprint) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
