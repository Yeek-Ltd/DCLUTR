using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

namespace Dclutr.Desktop.Interop;

/// <summary>
/// Extracts native 32x32 ARGB Windows application icons from <c>DisplayIcon</c> registry
/// strings (<c>.exe,0</c> or <c>.ico</c>) or an app's <c>InstallLocation</c> using Win32
/// <c>ExtractIconExW</c> + <c>GetDIBits</c>, returning a WinUI 3 <see cref="WriteableBitmap"/>.
/// </summary>
internal static class AppIconExtractor
{
    private const uint DibRgbColors = 0;
    private const uint BiRgb = 0;

    public static ImageSource? TryExtractIcon(string? displayIcon, string? installLocation)
    {
        return CreateBitmapFromPixels(TryExtractIconPixels(displayIcon, installLocation));
    }

    /// <summary>
    /// Extracts raw 32x32 top-down BGRA pixel bytes safely on any thread (including background workers).
    /// </summary>
    public static byte[]? TryExtractIconPixels(string? displayIcon, string? installLocation)
    {
        (string path, int index) = ResolveIconSource(displayIcon, installLocation);
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            return null;
        }

        nint[] large = new nint[1];
        uint extracted = ExtractIconExW(path, index, large, null, 1);
        if (extracted == 0 || large[0] == 0)
        {
            return null;
        }

        nint hIcon = large[0];
        try
        {
            return IconHandleToPixels(hIcon);
        }
        finally
        {
            _ = DestroyIcon(hIcon);
        }
    }

    /// <summary>
    /// Creates a WinUI 3 <see cref="WriteableBitmap"/> from raw 32x32 BGRA pixels on the UI thread.
    /// </summary>
    public static ImageSource? CreateBitmapFromPixels(byte[]? pixels)
    {
        if (pixels is null || pixels.Length != 32 * 32 * 4)
        {
            return null;
        }
        var wb = new WriteableBitmap(32, 32);
        using var stream = wb.PixelBuffer.AsStream();
        stream.Write(pixels, 0, pixels.Length);
        wb.Invalidate();
        return wb;
    }

    private static (string path, int index) ResolveIconSource(string? displayIcon, string? installLocation)
    {
        if (!string.IsNullOrWhiteSpace(displayIcon))
        {
            string raw = displayIcon.Trim();
            int index = 0;
            int comma = raw.LastIndexOf(',');
            if (comma > 0 && int.TryParse(raw[(comma + 1)..].Trim(), out int parsedIdx))
            {
                index = parsedIdx;
                raw = raw[..comma];
            }
            raw = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
            if (File.Exists(raw))
            {
                return (raw, index);
            }
        }

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            string dir = Environment.ExpandEnvironmentVariables(installLocation.Trim().Trim('"'));
            if (Directory.Exists(dir))
            {
                try
                {
                    foreach (var exe in Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly))
                    {
                        string lower = Path.GetFileName(exe).ToLowerInvariant();
                        if (!lower.Contains("unins") && !lower.Contains("setup") && !lower.Contains("crash"))
                        {
                            return (exe, 0);
                        }
                    }
                }
                catch { }
            }
        }

        return (string.Empty, 0);
    }

    private static byte[]? IconHandleToPixels(nint hIcon)
    {
        if (!GetIconInfo(hIcon, out var iconInfo))
        {
            return null;
        }

        try
        {
            if (iconInfo.hbmColor == 0)
            {
                return null;
            }

            const int width = 32;
            const int height = 32;
            var bmi = new BitmapInfo
            {
                bmiHeader = new BitmapInfoHeader
                {
                    biSize = (uint)Marshal.SizeOf<BitmapInfoHeader>(),
                    biWidth = width,
                    biHeight = -height, // top-down BGRA
                    biPlanes = 1,
                    biBitCount = 32,
                    biCompression = BiRgb
                }
            };

            byte[] pixels = new byte[width * height * 4];
            nint hdc = GetDC(0);
            if (hdc == 0) return null;
            try
            {
                int lines = GetDIBits(hdc, iconInfo.hbmColor, 0, (uint)height, pixels, ref bmi, DibRgbColors);
                if (lines == 0) return null;
            }
            finally
            {
                _ = ReleaseDC(0, hdc);
            }

            // Ensure non-transparent icons without explicit alpha channel stay visible.
            bool anyAlpha = false;
            for (int i = 3; i < pixels.Length; i += 4)
            {
                if (pixels[i] != 0)
                {
                    anyAlpha = true;
                    break;
                }
            }
            if (!anyAlpha)
            {
                for (int i = 0; i < pixels.Length; i += 4)
                {
                    if (pixels[i] != 0 || pixels[i + 1] != 0 || pixels[i + 2] != 0)
                    {
                        pixels[i + 3] = 255;
                    }
                }
            }

            return pixels;
        }
        finally
        {
            if (iconInfo.hbmColor != 0) _ = DeleteObject(iconInfo.hbmColor);
            if (iconInfo.hbmMask != 0) _ = DeleteObject(iconInfo.hbmMask);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        public int fIcon;
        public int xHotspot;
        public int yHotspot;
        public nint hbmMask;
        public nint hbmColor;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfo
    {
        public BitmapInfoHeader bmiHeader;
        public uint bmiColors;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, nint[]? phiconLarge, nint[]? phiconSmall, uint nIcons);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetIconInfo(nint hIcon, out IconInfo piconinfo);

    [DllImport("user32.dll")]
    private static extern nint GetDC(nint hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(nint hWnd, nint hDC);

    [DllImport("gdi32.dll")]
    private static extern int GetDIBits(nint hdc, nint hbm, uint start, uint cLines, [Out] byte[] lpvBits, ref BitmapInfo lpbmi, uint usage);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(nint hObject);
}
