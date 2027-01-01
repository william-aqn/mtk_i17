# Render the i17's fixed-size text screens with the same WPF toolchain as the menu.
param([switch]$Check)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName WindowsBase, PresentationCore

function Get-ScreenInk([string]$Color) {
    return [Windows.Media.BrushConverter]::new().ConvertFromString($Color)
}

function Write-ScreenText($Canvas, [string]$Word, [string]$Face, [int]$Size,
                           [int]$Width, [double]$CenterY, [string]$Color) {
    $typeface = [Windows.Media.Typeface]::new($Face)
    $text = [Windows.Media.FormattedText]::new($Word,
        [Globalization.CultureInfo]::GetCultureInfo('ru-RU'), [Windows.FlowDirection]::LeftToRight,
        $typeface, $Size, [Windows.Media.Brushes]::White, 1.0)
    $shape = $text.BuildGeometry([Windows.Point]::new(0,0))
    $box = $shape.Bounds
    $k = [Math]::Min(1.0, $Width / $box.Width)
    $x = [Math]::Round(80 - $k*($box.X + $box.Width/2), 1)
    $y = [Math]::Round($CenterY - $k*($box.Y + $box.Height/2), 1)
    $Canvas.PushTransform([Windows.Media.MatrixTransform]::new($k,0,0,$k,$x,$y))
    $Canvas.DrawGeometry((Get-ScreenInk $Color), $null, $shape)
    if ($Word.EndsWith('!')) {
        $clip = $text.BuildHighlightGeometry([Windows.Point]::new(0,0),$Word.Length-1,1)
        $Canvas.PushClip($clip)
        $Canvas.DrawGeometry((Get-ScreenInk '#FF9A42'), $null, $shape)
        $Canvas.Pop()
    }
    $Canvas.Pop()
}

function New-ScreenGif([string]$Word,[string]$Footer,[string]$Name) {
    $drawing = [Windows.Media.DrawingVisual]::new()
    $canvas = $drawing.RenderOpen()
    $canvas.DrawRectangle((Get-ScreenInk '#081425'), $null, [Windows.Rect]::new(0,0,160,128))
    $center = if ($Footer) {54.0} else {64.0}
    Write-ScreenText $canvas $Word 'Segoe UI Black' 48 144 $center '#FFFFFF'
    if ($Footer) {
        Write-ScreenText $canvas $Footer 'Segoe UI Semibold' 20 80 108 '#FF9A42'
        foreach ($x in 15,122) {
            $canvas.DrawRoundedRectangle((Get-ScreenInk '#FF9A42'),$null,[Windows.Rect]::new($x,108,23,2),1,1)
        }
    }
    $canvas.Close()
    $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new(160,128,96,96,[Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($drawing)
    $pixels = [byte[]]::new(160*128*4)
    $bitmap.CopyPixels($pixels,640,0)
    $indices = [byte[]]::new(160*128)

    # Keep both text colors sharp on the small panel. Interpolate only
    # antialias shades, with no error-diffusion speckles around glyphs.
    $colors = [Collections.Generic.List[Windows.Media.Color]]::new()
    foreach ($shade in '#FFFFFF','#FF9A42') {
        $target = [Windows.Media.ColorConverter]::ConvertFromString($shade)
        for ($v=0;$v -lt 32;$v++) {
            $r = 8 + ($target.R-8)*$v/31
            $g = 20 + ($target.G-20)*$v/31
            $b = 37 + ($target.B-37)*$v/31
            $colors.Add([Windows.Media.Color]::FromRgb([byte]$r,[byte]$g,[byte]$b))
        }
    }
    for ($i=0;$i -lt $indices.Length;$i++) {
        $r = $pixels[4*$i+2]
        $g = $pixels[4*$i+1]
        if ($r -le 8) { continue }
        $key = [int](($r-8)*31/247)
        if (($g-20)*2 -lt ($r-8)*1.5) { $key += 32 }
        $indices[$i] = $key
    }
    while ($colors.Count -lt 256) { $colors.Add($colors[0]) }
    $palette = [Windows.Media.Imaging.BitmapPalette]::new($colors)
    $frame = [Windows.Media.Imaging.BitmapSource]::Create(160,128,96,96,
        [Windows.Media.PixelFormats]::Indexed8,$palette,$indices,160)
    $encoder = [Windows.Media.Imaging.GifBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($frame))
    $stream = [IO.MemoryStream]::new()
    try {
        $encoder.Save($stream)
        $data = $stream.ToArray()
    } finally { $stream.Dispose() }
    # WIC may store the palette on the frame. Use a single global palette
    # and the V315 time value of 10 hundredths of a second for either screen.
    $p=13
    if ($data[10] -band 128) { $p+=3*(2 -shl ($data[10] -band 7)) }
    while($data[$p] -eq 0x21) {
        $p+=2
        while($data[$p]) { $p+=$data[$p]+1 }
        $p++
    }
    if ($data[$p] -ne 0x2c -or ($data[$p+9] -band 0x40)) { throw 'Unexpected GIF header' }
    $p+=10
    if ($data[$p-1] -band 128) { $p+=3*(2 -shl ($data[$p-1] -band 7)) }
    if ($data[$p] -ne 8 -or $data[-1] -ne 0x3b) { throw 'Unexpected GIF encoding' }
    $out = [Collections.Generic.List[byte]]::new()
    $out.AddRange([Text.Encoding]::ASCII.GetBytes('GIF89a'))
    $out.AddRange([byte[]](160,0,128,0,0x87,0,0))
    foreach ($entry in $colors) { $out.AddRange([byte[]]($entry.R,$entry.G,$entry.B)) }
    $out.AddRange([byte[]](0x21,0xf9,4,4,10,0,255,0,0x2c,0,0,0,0,160,0,128,0,0))
    $out.AddRange([byte[]]$data[$p..($data.Length-1)])
    $bytes = $out.ToArray()
    if ($bytes.Length -gt 2853) { throw "Screen is too large ($($bytes.Length))" }
    $path = Join-Path $PSScriptRoot $Name
    if ($Check) {
        if (![Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($path),$bytes)) {
            throw "Generated screen differs from $Name"
        }
    } else {
        [IO.File]::WriteAllBytes($path,$bytes)
    }
    Write-Output "$Name $($bytes.Length) bytes"
}

New-ScreenGif 'Привет!' 'x-crm.in' 'power_on.gif'
New-ScreenGif 'Пока' '' 'power_off.gif'
