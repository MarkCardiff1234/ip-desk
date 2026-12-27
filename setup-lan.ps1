param([Parameter(Mandatory)][ipaddress]$Address)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force lan | Out-Null
$rsa = [Security.Cryptography.RSA]::Create(3072)
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Address",$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
$san.AddIpAddress([ipaddress]$Address)
$request.CertificateExtensions.Add($san.Build())
$cert = $request.CreateSelfSigned([datetimeoffset]::Now.AddMinutes(-5),[datetimeoffset]::Now.AddDays(365))
$cert.ExportCertificatePem() | Set-Content lan/server.crt
$rsa.ExportPkcs8PrivateKeyPem() | Set-Content lan/server.key
$password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(12))
$password | Set-Content lan/password.txt
$digest = [Security.Cryptography.SHA1]::HashData([Text.Encoding]::UTF8.GetBytes($password))
("desk:{SHA}" + [Convert]::ToBase64String($digest)) | Set-Content lan/users
$cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) | Set-Content lan/fingerprint.txt
