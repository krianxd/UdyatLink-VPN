# Genera todos los recursos gráficos de UdyatLink a partir de las formas definidas aquí.
# Para cambiar el logotipo: editar $ojo / $ojoMini / $letras / $colores y volver a ejecutar.
#
#   powershell -ExecutionPolicy Bypass -File assets\marca\generar.ps1
#
# Salida: svg\ (editables), png\ (transparentes), windows\ (ICO), linux\, macos\, ios\, android\
# y las copias que usan las aplicaciones (src\*\Assets y recursos de Android).
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase

$marca = $PSScriptRoot
$repo  = Split-Path (Split-Path $marca)
$inv   = [Globalization.CultureInfo]::InvariantCulture

$colores = @{
    obsidiana = '#0B0F14'; noche = '#101820'; grafito = '#1C2633'; dorado = '#D4AF37'; turquesa = '#00D4C8'
    blanco = '#F5F7FA'; conectado = '#22C55E'; conectando = '#F59E0B'; desconectado = '#94A3B8'; error = '#EF4444'
}

# ---------------------------------------------------------------- formas (cuadrícula 64 x 64)
# Rol: linea = párpados y ceja; dato = pupila, trazas y nodos de red. Relleno = $true: sin trazo.
function Trazo($d, $rol, $w) { @{ d = $d; rol = $rol; w = $w; relleno = $false } }
function Nodo($x, $y, $r, $rol) { @{ d = "M$($x-$r) $y A$r $r 0 1 0 $($x+$r) $y A$r $r 0 1 0 $($x-$r) $y Z"; rol = $rol; w = 0; relleno = $true } }

$ojo = @(
    (Trazo 'M8 20 C20 9 42 8 57 17' 'linea' 3.6),                 # ceja
    (Trazo 'M6 31 C17 18 41 17 58 29 C44 41 20 43 6 31 Z' 'linea' 3.6),   # párpados
    (Nodo 32 30 6 'dato'),                                        # pupila
    (Trazo 'M25 40 L25 53' 'linea' 3.6),                          # marca vertical
    (Nodo 25 55 3.2 'dato'),
    (Trazo 'M35 40 L45 50 L52 50' 'dato' 3.2),                    # traza de circuito
    (Nodo 55 50 3.2 'dato')
)
# Versión simplificada para 16 a 32 px: menos detalles y trazo más grueso
$ojoMini = @(
    (Trazo 'M5 27 C17 9 45 9 59 27 C45 43 19 43 5 27 Z' 'linea' 6),
    (Nodo 32 26 8 'dato'),
    (Trazo 'M31 42 L43 55 L54 55' 'linea' 6)
)

# Letras propias (trazos geométricos, alto 20): no dependen de ninguna fuente
$letras = @{
    U = @('M0 0 L0 12.5 A7.5 7.5 0 0 0 15 12.5 L15 0', 15); D = @('M0 0 L5 0 A10 10 0 0 1 5 20 L0 20 Z', 15)
    Y = @('M0 0 L7.5 10 L15 0 M7.5 10 L7.5 20', 15);        A = @('M0 20 L8 0 L16 20 M3.2 13 L12.8 13', 16)
    T = @('M0 0 L14 0 M7 0 L7 20', 14);                     L = @('M0 0 L0 20 L11 20', 11)
    I = @('M0 0 L0 20', 0);                                 N = @('M0 20 L0 0 L14 20 L14 0', 14)
    K = @('M0 0 L0 20 M13 0 L0 12 M5.2 7.4 L13 20', 13)
}

# ---------------------------------------------------------------- composición
# Un dibujo = ancho, alto y piezas { d, color, w, relleno, x, y, s }
function Piezas($formas, $cLinea, $cDato, $x, $y, $s) {
    foreach ($f in $formas) {
        @{ d = $f.d; color = $(if ($f.rol -eq 'linea') { $cLinea } else { $cDato }); w = $f.w; relleno = $f.relleno; x = $x; y = $y; s = $s }
    }
}
function Texto($cTexto, $cAcento, $x, $y, $s) {
    $n = 0
    foreach ($c in 'UDYATLINK'.ToCharArray()) {
        $l = $letras["$c"]
        @{ d = $l[0]; color = $(if ($n -lt 5) { $cTexto } else { $cAcento }); w = 2.8; relleno = $false; x = $x; y = $y; s = $s }
        $x += ($l[1] + 8) * $s
        $n++
    }
}
function Ancho($s) { $t = 0; foreach ($c in 'UDYATLINK'.ToCharArray()) { $t += $letras["$c"][1] + 8 }; ($t - 8) * $s }
function Fondo($lado, $radio, $color) {
    $r = $radio; $m = $lado - $r
    @{ d = "M$r 0 L$m 0 A$r $r 0 0 1 $lado $r L$lado $m A$r $r 0 0 1 $m $lado L$r $lado A$r $r 0 0 1 0 $m L0 $r A$r $r 0 0 1 $r 0 Z"
       color = $color; w = 0; relleno = $true; x = 0; y = 0; s = 1 }
}
function Dibujo($w, $h, $piezas) { @{ w = $w; h = $h; piezas = @($piezas) } }

$anchoTexto = Ancho 1.3
$c = $colores
function Horizontal($linea, $dato, $texto, $acento) {
    Dibujo (84 + $anchoTexto + 6) 64 (@(Piezas $ojo $linea $dato 2 0 1) + @(Texto $texto $acento 82 19 1.3))
}
function Vertical($linea, $dato, $texto, $acento) {
    $w = $anchoTexto + 12
    Dibujo $w 168 (@(Piezas $ojo $linea $dato (($w - 118) / 2) 0 1.85) + @(Texto $texto $acento 6 136 1.3))
}

$dibujos = [ordered]@{
    'isotipo'                 = Dibujo 64 64 (Piezas $ojo $c.dorado $c.turquesa 0 0 1)
    'isotipo-mini'            = Dibujo 64 64 (Piezas $ojoMini $c.dorado $c.turquesa 0 0 1)
    'isotipo-fondo-claro'     = Dibujo 64 64 (Piezas $ojo $c.noche '#00857D' 0 0 1)
    'isotipo-monocromo'       = Dibujo 64 64 (Piezas $ojo $c.obsidiana $c.obsidiana 0 0 1)
    'isotipo-monocromo-claro' = Dibujo 64 64 (Piezas $ojo $c.blanco $c.blanco 0 0 1)
    'horizontal-fondo-oscuro' = Horizontal $c.dorado $c.turquesa $c.blanco $c.dorado
    'horizontal-fondo-claro'  = Horizontal $c.noche '#00857D' $c.noche '#8A6A12'
    'horizontal-monocromo'    = Horizontal $c.obsidiana $c.obsidiana $c.obsidiana $c.obsidiana
    'vertical-fondo-oscuro'   = Vertical $c.dorado $c.turquesa $c.blanco $c.dorado
    'vertical-fondo-claro'    = Vertical $c.noche '#00857D' $c.noche '#8A6A12'
    'icono-app'               = Dibujo 64 64 (@(Fondo 64 14 $c.obsidiana) + @(Piezas $ojo $c.dorado $c.turquesa 7.4 8 0.77))
    'icono-app-mini'          = Dibujo 64 64 (@(Fondo 64 12 $c.obsidiana) + @(Piezas $ojoMini $c.dorado $c.turquesa 5 4 0.84))
    'icono-app-cuadrado'      = Dibujo 64 64 (@(Fondo 64 0.01 $c.obsidiana) + @(Piezas $ojo $c.dorado $c.turquesa 9 9.6 0.72))
    'icono-android-frente'    = Dibujo 108 108 (Piezas $ojo $c.dorado $c.turquesa 26 27.5 0.875)
}
# Bandeja: la pupila y el indicador llevan el color del estado
foreach ($estado in 'conectado', 'conectando', 'desconectado', 'error') {
    $p = @(Fondo 64 12 $c.obsidiana) + @(Piezas $ojoMini $c.dorado $c[$estado] 5 4 0.84)
    $p += Piezas @((Nodo 50 50 15 'linea'), (Nodo 50 50 11 'dato')) $c.obsidiana $c[$estado] 0 0 1
    $dibujos["bandeja-$estado"] = Dibujo 64 64 $p
}

# ---------------------------------------------------------------- salida SVG
function N($v) { ([double]$v).ToString('0.###', $inv) }
function Guardar-Svg($nombre, $d) {
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("<svg xmlns=`"http://www.w3.org/2000/svg`" viewBox=`"0 0 $(N $d.w) $(N $d.h)`" role=`"img`" aria-label=`"UdyatLink`">")
    foreach ($p in $d.piezas) {
        $t = "transform=`"translate($(N $p.x) $(N $p.y)) scale($(N $p.s))`""
        $e = if ($p.relleno) { "fill=`"$($p.color)`"" }
             else { "fill=`"none`" stroke=`"$($p.color)`" stroke-width=`"$(N $p.w)`" stroke-linecap=`"round`" stroke-linejoin=`"round`"" }
        [void]$sb.AppendLine("  <path $t d=`"$($p.d)`" $e/>")
    }
    [void]$sb.Append('</svg>')
    [IO.File]::WriteAllText((Join-Path $marca "svg\$nombre.svg"), $sb.ToString(), (New-Object Text.UTF8Encoding $false))
}

# ---------------------------------------------------------------- salida PNG / ICO
$pinceles = New-Object Windows.Media.BrushConverter
function Obtener-Png($d, [int]$ancho) {
    $k = $ancho / $d.w
    $alto = [int][Math]::Round($d.h * $k)
    $v = New-Object Windows.Media.DrawingVisual
    $dc = $v.RenderOpen()
    foreach ($p in $d.piezas) {
        $g = [Windows.Media.Geometry]::Parse($p.d).Clone()
        $m = New-Object Windows.Media.Matrix
        $m.Scale($p.s * $k, $p.s * $k)
        $m.Translate($p.x * $k, $p.y * $k)
        $dc.PushTransform((New-Object Windows.Media.MatrixTransform $m))
        $b = $pinceles.ConvertFromString($p.color)
        if ($p.relleno) { $dc.DrawGeometry($b, $null, $g) }
        else {
            $pen = New-Object Windows.Media.Pen $b, $p.w
            $pen.StartLineCap = 'Round'; $pen.EndLineCap = 'Round'; $pen.LineJoin = 'Round'
            $dc.DrawGeometry($null, $pen, $g)
        }
        $dc.Pop()
    }
    $dc.Close()
    $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap $ancho, $alto, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($v)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $ms = New-Object IO.MemoryStream
    $enc.Save($ms)
    , $ms.ToArray()
}
function Guardar-Png($d, $ancho, $ruta) {
    [void][IO.Directory]::CreateDirectory((Split-Path $ruta))
    [IO.File]::WriteAllBytes($ruta, (Obtener-Png $d $ancho))
}
# ICO con imágenes PNG. Hasta 32 px usa el dibujo simplificado.
function Guardar-Ico($mini, $normal, $tamanos, $ruta) {
    $imgs = foreach ($t in $tamanos) { , (Obtener-Png $(if ($t -le 32) { $mini } else { $normal }) $t) }
    [void][IO.Directory]::CreateDirectory((Split-Path $ruta))
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter $ms
    $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$tamanos.Count)
    $pos = 6 + 16 * $tamanos.Count
    for ($i = 0; $i -lt $tamanos.Count; $i++) {
        $b = [byte]($tamanos[$i] % 256)   # 256 se escribe como 0
        $w.Write($b); $w.Write($b); $w.Write([byte]0); $w.Write([byte]0)
        $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$imgs[$i].Length); $w.Write([uint32]$pos)
        $pos += $imgs[$i].Length
    }
    foreach ($b in $imgs) { $w.Write([byte[]]$b) }
    $w.Flush()
    [IO.File]::WriteAllBytes($ruta, $ms.ToArray())
}
# ICNS de macOS: contenedor de PNG (ic07 = 128, ic08 = 256, ic09 = 512, ic10 = 1024)
function Guardar-Icns($d, $ruta) {
    [void][IO.Directory]::CreateDirectory((Split-Path $ruta))
    $cuerpo = New-Object IO.MemoryStream
    function BE([int]$v) { $x = [BitConverter]::GetBytes($v); [Array]::Reverse($x); , $x }
    foreach ($e in @(@('ic07', 128), @('ic08', 256), @('ic09', 512), @('ic10', 1024))) {
        $png = Obtener-Png $d $e[1]
        $cuerpo.Write([Text.Encoding]::ASCII.GetBytes($e[0]), 0, 4)
        $cuerpo.Write((BE ($png.Length + 8)), 0, 4)
        $cuerpo.Write($png, 0, $png.Length)
    }
    $todo = New-Object IO.MemoryStream
    $todo.Write([Text.Encoding]::ASCII.GetBytes('icns'), 0, 4)
    $todo.Write((BE ([int]$cuerpo.Length + 8)), 0, 4)
    $cuerpo.WriteTo($todo)
    [IO.File]::WriteAllBytes($ruta, $todo.ToArray())
}

[void][IO.Directory]::CreateDirectory((Join-Path $marca 'svg'))
foreach ($n in $dibujos.Keys) { Guardar-Svg $n $dibujos[$n] }

$app = $dibujos['icono-app']; $appMini = $dibujos['icono-app-mini']
$tamanos = 16, 24, 32, 48, 64, 128, 256, 512, 1024
foreach ($t in $tamanos) {
    Guardar-Png $(if ($t -le 32) { $appMini } else { $app }) $t "$marca\png\icono-app-$t.png"
    Guardar-Png $(if ($t -le 32) { $dibujos['isotipo-mini'] } else { $dibujos['isotipo'] }) $t "$marca\png\isotipo-$t.png"
}
foreach ($n in $dibujos.Keys | Where-Object { $_ -match '^(horizontal|vertical|isotipo-(fondo|mono))' }) {
    Guardar-Png $dibujos[$n] $(if ($n -like 'horizontal*') { 1200 } else { 512 }) "$marca\png\$n.png"
}

# Windows
$ico = 16, 24, 32, 48, 64, 128, 256
Guardar-Ico $appMini $app $ico "$marca\windows\UdyatLink.ico"
foreach ($e in 'conectado', 'conectando', 'desconectado', 'error') {
    $b = $dibujos["bandeja-$e"]
    Guardar-Ico $b $b @(16, 20, 24, 32, 48) "$marca\windows\bandeja-$e.ico"
    Guardar-Png $b 64 "$marca\png\bandeja-$e.png"
}
# Linux (hicolor), macOS e iOS
foreach ($t in 16, 24, 32, 48, 64, 128, 256, 512) {
    Guardar-Png $(if ($t -le 32) { $appMini } else { $app }) $t "$marca\linux\hicolor\${t}x$t\apps\udyatlink.png"
}
Guardar-Icns $app "$marca\macos\UdyatLink.icns"
foreach ($t in 120, 152, 167, 180, 1024) { Guardar-Png $dibujos['icono-app-cuadrado'] $t "$marca\ios\AppIcon-$t.png" }
# Android: icono clásico y capa frontal del adaptable
foreach ($d in @(@('mdpi', 1), @('hdpi', 1.5), @('xhdpi', 2), @('xxhdpi', 3), @('xxxhdpi', 4))) {
    Guardar-Png $app ([int](48 * $d[1])) "$marca\android\mipmap-$($d[0])\ic_launcher.png"
    Guardar-Png $dibujos['icono-android-frente'] ([int](108 * $d[1])) "$marca\android\mipmap-$($d[0])\ic_launcher_foreground.png"
}
Write-Host "Recursos generados en $marca"
