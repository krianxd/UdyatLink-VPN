# Genera la APK de prueba en .\dist\android (arm64, Android 10 o superior). Firma de desarrollo: no sirve para distribuir.
#   powershell -ExecutionPolicy Bypass -File .\publicar-android.ps1
# Requiere: SDK .NET 10 con "dotnet workload install android", JDK 21 y Android SDK con la plataforma 36.

$ErrorActionPreference = 'Stop'
$salida = Join-Path $PSScriptRoot 'dist\android'

$dotnet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = (Get-Command dotnet).Source }

$jdk = $env:JAVA_HOME
if (-not $jdk) { $jdk = Get-ChildItem (Join-Path $env:USERPROFILE '.jdks') -Directory -Filter 'jdk-21*' -ErrorAction Ignore | Sort-Object Name | Select-Object -Last 1 -ExpandProperty FullName }
if (-not $jdk) { throw 'Falta el JDK 21: definir JAVA_HOME o instalarlo en %USERPROFILE%\.jdks.' }
$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
if (-not (Test-Path (Join-Path $sdk 'platforms\android-36'))) { throw "Falta la plataforma Android 36 en $sdk." }

& $dotnet publish (Join-Path $PSScriptRoot 'src\FortiVpnClient.Mobile\FortiVpnClient.Mobile.csproj') `
    -c Release --nologo -v quiet "-p:JavaSdkDirectory=$jdk" "-p:AndroidSdkDirectory=$sdk"
if ($LASTEXITCODE -ne 0) { throw 'Error al generar la APK.' }

$apk = Get-ChildItem (Join-Path $PSScriptRoot 'artifacts\publish\FortiVpnClient.Mobile') -Recurse -Filter '*-Signed.apk' |
    Sort-Object LastWriteTime | Select-Object -Last 1
if (-not $apk) { throw 'No se encontro la APK firmada.' }
New-Item -ItemType Directory -Force $salida | Out-Null
Copy-Item $apk.FullName (Join-Path $salida 'UdyatLink-prueba.apk') -Force
Write-Host "Listo: $(Join-Path $salida 'UdyatLink-prueba.apk')"
