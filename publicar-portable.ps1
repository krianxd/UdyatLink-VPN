# Genera solo la version portable de Windows en .\dist\portable, con .NET incluido (no requiere instalarlo).
#   powershell -ExecutionPolicy Bypass -File .\publicar-portable.ps1
# Para todas las plataformas e instaladores: publish.ps1.

$ErrorActionPreference = 'Stop'
$salida = Join-Path $PSScriptRoot 'dist\portable'
$exe = Join-Path $salida 'UdyatLink.exe'

$dotnet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = (Get-Command dotnet).Source }

$abierto = Get-Process UdyatLink -ErrorAction Ignore | Where-Object { -not $_.Path -or $_.Path -eq $exe }
if ($abierto) { throw 'Cierre UdyatLink (icono junto al reloj) antes de publicar.' }

& $dotnet publish (Join-Path $PSScriptRoot 'src\FortiVpnClient.App\FortiVpnClient.App.csproj') `
    -c Release -r win-x64 --self-contained true -o $salida --nologo -v quiet `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=false -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none -p:DisableTransitiveFrameworkReferenceDownloads=true
if ($LASTEXITCODE -ne 0) { throw 'Error al publicar la aplicacion.' }

# wintun.dll se carga con privilegios: solo se acepta la firmada por WireGuard LLC
$firma = Get-AuthenticodeSignature (Join-Path $salida 'wintun.dll')
if ($firma.Status -ne 'Valid' -or $firma.SignerCertificate.Subject -notlike '*WireGuard LLC*') {
    throw 'wintun.dll no tiene una firma valida de WireGuard LLC.'
}
Copy-Item (Join-Path $PSScriptRoot 'LICENSE') $salida -Force
Write-Host "Listo: $exe"
