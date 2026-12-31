using System.Runtime.InteropServices;

namespace Dclutr.Desktop.Interop;

/// <summary>
/// Lightweight, NativeAOT-safe Win32 System Tray icon (<c>Shell_NotifyIconW</c>) with a
/// native right-click context menu ("Open DCLUTR" / "Quit DCLUTR Completely") and left-click restore.
/// </summary>
internal sealed class SystemTrayIcon : IDisposable
{
    private const uint WmQueryEndSession = 0x0011;
    private const uint WmEndSession = 0x0016;
    private const uint WmUser = 0x0400;
    private const uint WmTrayCallback = WmUser + 0x101;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;

    private const uint NimAdd = 0x00000000;
    private const uint NimDelete = 0x00000002;
    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;

    private const uint MfString = 0x00000000;
    private const uint MfSeparator = 0x00000800;
    private const uint TpmRightButton = 0x0002;
    private const uint TpmReturnCmd = 0x0100;

    private const uint CmdOpen = 1001;
    private const uint CmdQuit = 1002;
    private const nuint SubclassId = 4201;

    private readonly nint _hwnd;
    private readonly Action _onOpen;
    private readonly Action _onQuit;
    private readonly SubclassProc _subclassProc;
    private nint _hIcon;
    private bool _iconAdded;
    private bool _subclassed;
    private bool _disposed;

    public SystemTrayIcon(nint hwnd, Action onOpen, Action onQuit)
    {
        _hwnd = hwnd;
        _onOpen = onOpen;
        _onQuit = onQuit;
        _subclassProc = WindowProc;

        _subclassed = SetWindowSubclass(_hwnd, _subclassProc, SubclassId, 0);
        _hIcon = LoadAppIcon();
    }

    public void Show(string tooltip = "DCLUTR — Running locally (0 KB network)")
    {
        if (_disposed || _iconAdded) return;
        var nid = CreateData(tooltip);
        if (Shell_NotifyIconW(NimAdd, ref nid))
        {
            _iconAdded = true;
        }
    }

    public void Hide()
    {
        if (!_iconAdded) return;
        var nid = CreateData(string.Empty);
        _ = Shell_NotifyIconW(NimDelete, ref nid);
        _iconAdded = false;
    }

    public static void BringToFront(nint hwnd)
    {
        _ = SetForegroundWindow(hwnd);
    }

    private NotifyIconDataW CreateData(string tooltip)
    {
        var nid = new NotifyIconDataW
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconDataW>(),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip,
            uCallbackMessage = WmTrayCallback,
            hIcon = _hIcon,
            szTip = tooltip.Length > 127 ? tooltip[..127] : tooltip
        };
        return nid;
    }

    private nint WindowProc(nint hWnd, uint uMsg, nuint wParam, nint lParam, nuint uIdSubclass, nuint dwRefData)
    {
        if (uMsg == WmQueryEndSession)
        {
            return 1;
        }
        if (uMsg == WmEndSession && wParam != 0)
        {
            _onQuit();
            return 0;
        }
        if (uMsg == WmTrayCallback)
        {
            uint evt = (uint)(lParam.ToInt64() & 0xFFFF);
            if (evt == WmLButtonUp || evt == WmLButtonDblClk)
            {
                _onOpen();
                return 0;
            }
            if (evt == WmRButtonUp || evt == WmContextMenu)
            {
                ShowContextMenu();
                return 0;
            }
        }
        return DefSubclassProc(hWnd, uMsg, wParam, lParam);
    }

    private void ShowContextMenu()
    {
        nint menu = CreatePopupMenu();
        if (menu == 0) return;
        try
        {
            _ = AppendMenuW(menu, MfString, CmdOpen, "Open DCLUTR");
            _ = AppendMenuW(menu, MfSeparator, 0, null);
            _ = AppendMenuW(menu, MfString, CmdQuit, "Quit DCLUTR Completely");

            _ = GetCursorPos(out var pt);
            _ = SetForegroundWindow(_hwnd);
            uint cmd = TrackPopupMenu(menu, TpmReturnCmd | TpmRightButton, pt.X, pt.Y, 0, _hwnd, 0);
            if (cmd == CmdOpen)
            {
                _onOpen();
            }
            else if (cmd == CmdQuit)
            {
                _onQuit();
            }
        }
        finally
        {
            _ = DestroyMenu(menu);
        }
    }

    private static nint LoadAppIcon()
    {
        string? exe = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(exe))
        {
            nint[] smallIcons = new nint[1];
            uint count = ExtractIconExW(exe, 0, null, smallIcons, 1);
            if (count > 0 && smallIcons[0] != 0)
            {
                return smallIcons[0];
            }
        }
        return LoadIconW(0, (nint)32512); // IDI_APPLICATION fallback
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Hide();
        if (_subclassed)
        {
            _ = RemoveWindowSubclass(_hwnd, _subclassProc, SubclassId);
            _subclassed = false;
        }
        if (_hIcon != 0)
        {
            _ = DestroyIcon(_hIcon);
            _hIcon = 0;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint SubclassProc(nint hWnd, uint uMsg, nuint wParam, nint lParam, nuint uIdSubclass, nuint dwRefData);

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconDataW
    {
        public uint cbSize;
        public nint hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public nint hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NotifyIconDataW lpData);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, nint[]? phiconLarge, nint[]? phiconSmall, uint nIcons);

    [DllImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowSubclass(nint hWnd, SubclassProc pfnSubclass, nuint uIdSubclass, nuint dwRefData);

    [DllImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveWindowSubclass(nint hWnd, SubclassProc pfnSubclass, nuint uIdSubclass);

    [DllImport("comctl32.dll")]
    private static extern nint DefSubclassProc(nint hWnd, uint uMsg, nuint wParam, nint lParam);

    [DllImport("user32.dll")]
    private static extern nint CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AppendMenuW(nint hMenu, uint uFlags, nuint uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern uint TrackPopupMenu(nint hMenu, uint uFlags, int x, int y, int nReserved, nint hWnd, nint prcRect);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyMenu(nint hMenu);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out Point lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint LoadIconW(nint hInstance, nint lpIconName);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);
}
