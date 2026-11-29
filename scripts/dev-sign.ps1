# Create (once) a self-signed code-signing certificate and sign a built artifact.
#
#   ./scripts/dev-sign.ps1 -File src-tauri/target/release/bundle/msi/NeatSprint\ Agent_0.1.0_x64_en-US.msi
#
# The certificate lives in Cert:\CurrentUser\My ("CN=NeatSprint Dev") and the PFX is
# exported to keys/dev-signing.pfx (git-ignored, password: neatsprint-dev). Production
# certificates are provided by the owner and are never committed.

param(
    [Parameter(Mandatory = $true)]
    [string]$File
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $File)) {
    throw "File not found: $File"
}

$subject = "CN=NeatSprint Dev"
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey } |
    Select-Object -First 1

if (-not $cert) {
    Write-Host "Creating self-signed code-signing certificate ($subject)..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -KeyUsage DigitalSignature `
        -CertStoreLocation Cert:\CurrentUser\My `
        -NotAfter (Get-Date).AddYears(2)
    New-Item -ItemType Directory -Force -Path keys | Out-Null
    $password = ConvertTo-SecureString -String "neatsprint-dev" -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath keys/dev-signing.pfx -Password $password | Out-Null
}

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*x64*" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1

if (-not $signtool) {
    throw "signtool.exe not found. Install the Windows SDK (Visual Studio Build Tools)."
}

& $signtool.FullName sign /sha1 $cert.Thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $File
if ($LASTEXITCODE -ne 0) {
    throw "signtool failed with exit code $LASTEXITCODE"
}

Write-Host "Signed $File"
Write-Host "Certificate thumbprint: $($cert.Thumbprint)"
Write-Host "Use it with: npx tauri build --config '{""bundle"":{""windows"":{""certificateThumbprint"":""$($cert.Thumbprint)""}}}'"
