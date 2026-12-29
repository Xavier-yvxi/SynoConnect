param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$icon = [Drawing.Image]::FromFile((Join-Path $Stage 'app\Assets\AppIcon.png'))
try {
    foreach ($isBanner in $true,$false) {
        $height = if ($isBanner) { 116 } else { 624 }
        $bitmap = [Drawing.Bitmap]::new(986,$height,[Drawing.Imaging.PixelFormat]::Format24bppRgb)
        $g = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $g.Clear([Drawing.Color]::White)
            $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            if ($isBanner) {
                $g.DrawImage($icon,866,12,92,92)
                $file = 'WixBanner.bmp'
            } else {
                $rect = [Drawing.Rectangle]::new(0,0,328,624)
                $brush = [Drawing.Drawing2D.LinearGradientBrush]::new($rect,[Drawing.Color]::FromArgb(25,74,171),[Drawing.Color]::FromArgb(9,31,80),90.0)
                $font = [Drawing.Font]::new('Segoe UI',34,[Drawing.FontStyle]::Bold,[Drawing.GraphicsUnit]::Pixel)
                $format = [Drawing.StringFormat]::new()
                try {
                    $format.Alignment = [Drawing.StringAlignment]::Center
                    $g.FillRectangle($brush,$rect)
                    $g.DrawImage($icon,88,146,152,152)
                    $g.DrawString('SynoConnect',$font,[Drawing.Brushes]::White,[Drawing.PointF]::new(164,325),$format)
                } finally { $format.Dispose(); $font.Dispose(); $brush.Dispose() }
                $file = 'WixDialog.bmp'
            }
            $bitmap.Save((Join-Path $Stage $file),[Drawing.Imaging.ImageFormat]::Bmp)
        } finally { $g.Dispose(); $bitmap.Dispose() }
    }
} finally { $icon.Dispose() }
