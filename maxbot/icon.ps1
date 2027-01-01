# Create an original 80x80 robot for the MAX BOT menu.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase
$drawing = [Windows.Media.DrawingVisual]::new()
$ctx = $drawing.RenderOpen()
function Write-BotShape([string]$color, [string]$path) {
    $paint = [Windows.Media.BrushConverter]::new().ConvertFromString($color)
    $ctx.DrawGeometry($paint, $null, [Windows.Media.Geometry]::Parse($path))
}
$tile = 'M22,3 H58 Q77,3 77,22 V58 Q77,77 58,77 H22 Q3,77 3,58 V22 Q3,3 22,3Z'
Write-BotShape '#213584' $tile
Write-BotShape '#235AE1' 'M22,3 H58 Q77,3 77,22 V54 Q77,73 58,73 H22 Q3,73 3,54 V22 Q3,3 22,3Z'
Write-BotShape '#2B80F5' 'M22,3 H58 Q77,3 77,22 V23 Q35,24 3,54 V22 Q3,3 22,3Z'
Write-BotShape '#8CF6E5' 'M38,18 H42 V28 H38 Z M35,16 A5,5 0 1 1 45,16 A5,5 0 1 1 35,16 Z'
Write-BotShape '#213584' 'M29,27 H51 Q65,27 65,41 V46 Q65,60 51,60 H36 L23,68 24,59 Q15,56 15,46 V41 Q15,27 29,27 Z'
Write-BotShape '#FFFFFF' 'M29,24 H51 Q65,24 65,38 V43 Q65,57 51,57 H35 L23,65 24,56 Q15,53 15,43 V38 Q15,24 29,24 Z'
Write-BotShape '#152956' 'M31,32 H49 Q58,32 58,41 Q58,50 49,50 H31 Q22,50 22,41 Q22,32 31,32 Z'
Write-BotShape '#59F1E3' 'M29,39 A3,3 0 0 1 35,39 V43 A3,3 0 0 1 29,43 Z M45,39 A3,3 0 0 1 51,39 V43 A3,3 0 0 1 45,43 Z'
$ctx.Close()
$bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new(80, 80, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
$bitmap.Render($drawing)
$colors = [Collections.Generic.List[Windows.Media.Color]]::new()
foreach ($shade in '#00000000', '#213584', '#235AE1', '#2B80F5', '#FFFFFF', '#8CF6E5',
                   '#152956', '#59F1E3', '#C2D6FF', '#1F519F', '#CDD7E9', '#6394DF',
                   '#75B0FF', '#467AB0', '#4DB4B9', '#D6FFF8') {
    $colors.Add([Windows.Media.ColorConverter]::ConvertFromString($shade))
}
$palette = [Windows.Media.Imaging.BitmapPalette]::new($colors)
$pixels = [byte[]]::new(80 * 80 * 4)
$indices = [byte[]]::new(80 * 80)
$bitmap.CopyPixels($pixels, 320, 0)
$lookup = @{}
for ($p = 0; $p -lt $indices.Length; $p++) {
    $offset = $p * 4
    $alpha = $pixels[$offset+3]
    if ($alpha -lt 128) { continue }
    $key = [BitConverter]::ToInt32($pixels, $offset)
    if (!$lookup.ContainsKey($key)) {
        $best = 200000
        for ($c = 1; $c -lt $colors.Count; $c++) {
            $b = $pixels[$offset] * 255 / $alpha - $colors[$c].B
            $g = $pixels[$offset+1] * 255 / $alpha - $colors[$c].G
            $r = $pixels[$offset+2] * 255 / $alpha - $colors[$c].R
            $errorSquared = $r*$r + $g*$g + $b*$b
            if ($errorSquared -lt $best) { $lookup[$key] = $c; $best = $errorSquared }
        }
    }
    $indices[$p] = $lookup[$key]
}
$indexed = [Windows.Media.Imaging.BitmapSource]::Create(80, 80, 96, 96, [Windows.Media.PixelFormats]::Indexed8, $palette, $indices, 80)
$encoder = [Windows.Media.Imaging.GifBitmapEncoder]::new()
$encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($indexed))
$stream = [IO.MemoryStream]::new()
try {
    $encoder.Save($stream)
    [IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'maxbot.gif'), $stream.ToArray())
} finally {
    $stream.Dispose()
}
