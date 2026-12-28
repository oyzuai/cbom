# PowerShell 7.7.1 / .NET 11.0.1 on Windows.
# Usage: pwsh -File tests/corpus/rules-pbes1.ps1 target/p8v1.der
param([Parameter(Mandatory)][string]$Output)

$ErrorActionPreference = 'Stop'
$tag = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)

function Read-Der([byte[]]$Bytes) {
    [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]::new($Bytes), 'DER')
}

function Read-Data($Content) {
    $info = $Content.ReadSequence()
    if ($info.ReadObjectIdentifier() -eq '1.2.840.113549.1.7.1') {
        ,$info.ReadSequence($tag).ReadOctetString()
    }
}

$rsa = [System.Security.Cryptography.RSA]::Create(2048)
try {
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=cbom disposable fixture',
        $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $cert = $request.CreateSelfSigned(
        [DateTimeOffset]::Parse('2025-01-01T00:00:00Z'),
        [DateTimeOffset]::Parse('2028-01-01T00:00:00Z')
    )
    try {
        $pfx = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'fixture')
    } finally {
        $cert.Dispose()
    }
} finally {
    $rsa.Dispose()
}

# Copy the encrypted PKCS #8 SafeBag value byte for byte from the runtime's PFX.
$envelope = (Read-Der $pfx).ReadSequence()
$null = $envelope.ReadInteger()
$authSafe = (Read-Der (Read-Data $envelope)).ReadSequence()
while ($authSafe.HasData) {
    $data = Read-Data $authSafe
    if ($null -eq $data) { continue }
    $contents = (Read-Der $data).ReadSequence()
    while ($contents.HasData) {
        $bag = $contents.ReadSequence()
        if ($bag.ReadObjectIdentifier() -ne '1.2.840.113549.1.12.10.1.2') { continue }
        $key = $bag.ReadSequence($tag).ReadEncodedValue().ToArray()
        $algorithm = (Read-Der $key).ReadSequence().ReadSequence().ReadObjectIdentifier()
        if ($algorithm -ne '1.2.840.113549.1.12.1.3') {
            throw "Expected the SHA-1 and 3-key Triple DES OID, got $algorithm"
        }
        [IO.File]::WriteAllBytes($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output), $key)
        return
    }
}
throw 'No encrypted PKCS #8 SafeBag was found'
