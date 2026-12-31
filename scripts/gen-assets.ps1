<#
.SYNOPSIS
  Generates Windows .ico, MSIX tiles, and monochrome tray icon from Logo\Dclutr.png
  without modifying the master artwork.
#>
[CmdletBinding()]
param(
  [string]$SourcePng = "",
  [string]$OutDir    = ""
)

$ErrorActionPreference = "Stop"
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = Join-Path (Get-Location).Path "scripts" }
if (-not $SourcePng) { $SourcePng = Join-Path $scriptDir "..\Logo\Dclutr.png" }
if (-not $OutDir)    { $OutDir    = Join-Path $scriptDir "..\assets" }
Add-Type -AssemblyName System.Drawing

if (-not (Test-Path $SourcePng)) {
  throw "Master logo not found at $SourcePng"
}

$msixDir = Join-Path $OutDir "msix"
New-Item -ItemType Directory -Force -Path $OutDir, $msixDir | Out-Null

function New-ResizedBitmap {
  param(
    [System.Drawing.Image]$Image,
    [int]$Width,
    [int]$Height,
    [double]$PaddingRatio = 0.0
  )
  $bmp = New-Object System.Drawing.Bitmap($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear([System.Drawing.Color]::Transparent)
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $g.InterpolationMode  = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
  $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality

  $availW = [double]$Width  * (1.0 - 2.0 * $PaddingRatio)
  $availH = [double]$Height * (1.0 - 2.0 * $PaddingRatio)
  $scale  = [Math]::Min($availW / $Image.Width, $availH / $Image.Height)
  $drawW  = [int][Math]::Round($Image.Width  * $scale)
  $drawH  = [int][Math]::Round($Image.Height * $scale)
  $drawX  = [int][Math]::Floor(($Width  - $drawW) / 2.0)
  $drawY  = [int][Math]::Floor(($Height - $drawH) / 2.0)

  $g.DrawImage($Image, $drawX, $drawY, $drawW, $drawH)
  $g.Dispose()
  return $bmp
}

function Save-PngBytes {
  param([System.Drawing.Bitmap]$Bitmap)
  $ms = New-Object System.IO.MemoryStream
  $Bitmap.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $bytes = $ms.ToArray()
  $ms.Dispose()
  return ,$bytes
}

$src = [System.Drawing.Image]::FromFile((Resolve-Path $SourcePng).Path)
try {
  # 1. Multi-frame PNG-in-ICO (16, 24, 32, 48, 64, 256)
  $icoSizes = @(16, 24, 32, 48, 64, 256)
  $frames = @()
  foreach ($s in $icoSizes) {
    $bmp = New-ResizedBitmap -Image $src -Width $s -Height $s
    $png = Save-PngBytes -Bitmap $bmp
    $bmp.Dispose()
    $frames += [PSCustomObject]@{ Size = $s; Bytes = $png }
  }

  $icoPath = Join-Path $OutDir "app.ico"
  $fs = [System.IO.File]::Create($icoPath)
  $bw = New-Object System.IO.BinaryWriter($fs)
  try {
    # ICONDIR header
    $bw.Write([UInt16]0)                    # Reserved
    $bw.Write([UInt16]1)                    # Type: 1 = ICO
    $bw.Write([UInt16]$frames.Count)        # Image count

    $offset = 6 + (16 * $frames.Count)
    foreach ($f in $frames) {
      $dim = if ($f.Size -ge 256) { [byte]0 } else { [byte]$f.Size }
      $bw.Write($dim)                       # Width
      $bw.Write($dim)                       # Height
      $bw.Write([byte]0)                    # ColorCount
      $bw.Write([byte]0)                    # Reserved
      $bw.Write([UInt16]1)                  # Planes
      $bw.Write([UInt16]32)                 # BitCount
      $bw.Write([UInt32]$f.Bytes.Length)    # BytesInRes
      $bw.Write([UInt32]$offset)            # ImageOffset
      $offset += $f.Bytes.Length
    }
    foreach ($f in $frames) {
      $bw.Write($f.Bytes)
    }
  } finally {
    $bw.Dispose()
    $fs.Dispose()
  }

  # 2. MSIX Store tiles
  $tiles = @(
    @{ Name = "Square44x44Logo.png";  W = 44;  H = 44;  Pad = 0.04 },
    @{ Name = "Square150x150Logo.png"; W = 150; H = 150; Pad = 0.14 },
    @{ Name = "Wide310x150Logo.png";  W = 310; H = 150; Pad = 0.14 },
    @{ Name = "SplashScreen.png";     W = 620; H = 300; Pad = 0.18 },
    @{ Name = "StoreLogo.png";        W = 50;  H = 50;  Pad = 0.06 }
  )
  foreach ($t in $tiles) {
    $bmp = New-ResizedBitmap -Image $src -Width $t.W -Height $t.H -PaddingRatio $t.Pad
    $bmp.Save((Join-Path $msixDir $t.Name), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
  }

  # 3. Monochrome 32x32 silhouette tray icon
  $tray = New-ResizedBitmap -Image $src -Width 32 -Height 32 -PaddingRatio 0.04
  for ($y = 0; $y -lt $tray.Height; $y++) {
    for ($x = 0; $x -lt $tray.Width; $x++) {
      $p = $tray.GetPixel($x, $y)
      if ($p.A -gt 20) {
        $lum = [int](0.299 * $p.R + 0.587 * $p.G + 0.114 * $p.B)
        # Preserve crisp white highlights slightly brighter than darker disk regions
        $alpha = if ($lum -gt 235) { [Math]::Min(255, [int]($p.A * 0.65)) } else { $p.A }
        $tray.SetPixel($x, $y, [System.Drawing.Color]::FromArgb($alpha, 255, 255, 255))
      }
    }
  }
  $tray.Save((Join-Path $OutDir "tray-mono.png"), [System.Drawing.Imaging.ImageFormat]::Png)
  $tray.Dispose()

  Write-Output "Generated assets in $OutDir (app.ico, tray-mono.png, and 5 MSIX tiles)."
} finally {
  $src.Dispose()
}
