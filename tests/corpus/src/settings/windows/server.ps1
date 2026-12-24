#Requires -Version 7.4
<#
.SYNOPSIS
  Prepares a server. MD5 is only named in this note.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Name,
    [string]$Digest
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

# A certificate with a key on a curve.
$certificate = @{
    DnsName       = "$Name.example"
    KeyAlgorithm  = 'ECDSA_nistP384'
    HashAlgorithm = 'SHA384'
}
New-SelfSignedCertificate @certificate

# Encrypts with a key that was made before.
$aes = [System.Security.Cryptography.AesGcm]::new($key, 16)
$mac = New-Object System.Security.Cryptography.HMACSHA512 (, $key)

# What is loaded is compared with a sum, and the caller says of which kind.
Invoke-WebRequest -Uri 'https://downloads.example/tool.zip' -OutFile tool.zip
Get-FileHash tool.zip -Algorithm $Digest
Get-FileHash tool.zip

Disable-TlsCipherSuite -Name 'TLS_RSA_WITH_RC4_128_SHA'
Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -RecoveryPasswordProtector
