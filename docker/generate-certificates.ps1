using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

<#
.SYNOPSIS
    Creates the certificates that docker-compose.yml mounts into the API container, in docker/certs (git-ignored).

.DESCRIPTION
    - tls.pfx             HTTPS for https://localhost:8443. The ASP.NET Core development certificate is exported when the
                          .NET SDK is installed (trust it once with "dotnet dev-certs https --trust"), otherwise a
                          self-signed localhost certificate is created and browsers will warn about it.
    - signing.pfx         Signs tokens (RSA 3072, digital signature).
    - encryption.pfx      Encrypts authorization codes and refresh tokens (RSA 3072, key encipherment).
    - dataprotection.pfx  Encrypts the data protection keys stored in the database (RSA 3072, key encipherment).

    For local and test use only. In production, issue these from your PKI or secret store (Azure Key Vault, AWS
    Secrets Manager, ...); see SECURITY.md for rotation. Existing files are kept unless -Force is given: replacing the
    signing or data protection certificate invalidates issued tokens, sign-in cookies and email links.

.EXAMPLE
    pwsh docker/generate-certificates.ps1 -Password 'the CERT_PASSWORD value from .env'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Password,

    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'certs'),

    [ValidateRange(1, 5)]
    [int] $ValidityYears = 2,

    [switch] $Force
)

$ErrorActionPreference = 'Stop'

if ($Password.Length -lt 8) {
    throw 'Use a password of at least 8 characters.'
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

function Test-Keep([string] $path) {
    if ((Test-Path $path) -and -not $Force) {
        Write-Host "Keeping existing $(Split-Path $path -Leaf) (use -Force to replace it)."
        return $true
    }
    return $false
}

function New-RsaCertificate([string] $fileName, [string] $subject, [X509KeyUsageFlags] $usage, [string[]] $dnsNames) {
    $path = Join-Path $OutputDirectory $fileName
    if (Test-Keep $path) { return }

    $rsa = [RSA]::Create(3072)
    try {
        $request = [CertificateRequest]::new("CN=$subject", $rsa, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
        $request.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($false, $false, 0, $true))
        $request.CertificateExtensions.Add([X509KeyUsageExtension]::new($usage, $true))

        if ($dnsNames) {
            $names = [SubjectAlternativeNameBuilder]::new()
            foreach ($name in $dnsNames) { $names.AddDnsName($name) }
            $request.CertificateExtensions.Add($names.Build())

            $serverAuth = [OidCollection]::new()
            $serverAuth.Add([Oid]::new('1.3.6.1.5.5.7.3.1', 'Server Authentication')) | Out-Null
            $request.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($serverAuth, $false))
        }

        $now = [DateTimeOffset]::UtcNow
        $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddYears($ValidityYears))
        try {
            [System.IO.File]::WriteAllBytes($path, $certificate.Export([X509ContentType]::Pfx, $Password))
        }
        finally {
            $certificate.Dispose()
        }
    }
    finally {
        $rsa.Dispose()
    }

    Write-Host "Created $fileName ($subject, valid $ValidityYears years)."
}

$tls = Join-Path $OutputDirectory 'tls.pfx'
if (-not (Test-Keep $tls)) {
    $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($dotnet) {
        & $dotnet.Source dev-certs https --export-path $tls --password $Password | Out-Null
    }

    if ($dotnet -and $LASTEXITCODE -eq 0 -and (Test-Path $tls)) {
        Write-Host 'Exported the ASP.NET Core development certificate as tls.pfx (run "dotnet dev-certs https --trust" once if browsers warn).'
    }
    else {
        New-RsaCertificate 'tls.pfx' 'localhost' ([X509KeyUsageFlags]::DigitalSignature -bor [X509KeyUsageFlags]::KeyEncipherment) @('localhost')
    }
}

New-RsaCertificate 'signing.pfx' 'ReusableAuth Signing' ([X509KeyUsageFlags]::DigitalSignature) $null
New-RsaCertificate 'encryption.pfx' 'ReusableAuth Encryption' ([X509KeyUsageFlags]::KeyEncipherment) $null
New-RsaCertificate 'dataprotection.pfx' 'ReusableAuth Data Protection' ([X509KeyUsageFlags]::KeyEncipherment) $null

if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') {
    # The container runs as a non-root user, which must be able to read the (password-protected) files.
    Get-ChildItem -Path $OutputDirectory -Filter '*.pfx' | ForEach-Object { & chmod 644 $_.FullName }
}

Write-Host "Certificates are in $OutputDirectory. Keep them out of source control."
