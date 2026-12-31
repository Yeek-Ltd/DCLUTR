using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Dclutr.Desktop.Interop;

/// <summary>
/// Closes locking applications gracefully across all of their top-level windows before falling
/// back to terminating remaining headless worker processes (e.g. Edge Startup Boost / extensions).
/// This prevents killing only a single child utility process returned by Windows Restart Manager,
/// which previously crashed browser extensions while leaving the browser window open.
/// </summary>
internal static class ProcessCloser
{
    private const uint WmClose = 0x0010;

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer",
        "svchost",
        "csrss",
        "lsass",
        "wininit",
        "dwm",
        "sihost",
        "taskhostw",
        "runtimebroker",
        "searchhost",
        "shellexperiencehost",
        "startmenuexperiencehost",
        "msedgewebview2",
        "dclutr",
        "system",
        "idle"
    };

    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    public static void CloseAppsGracefully(IReadOnlyList<LockingAppModel> closableApps)
    {
        if (closableApps.Count == 0) return;

        int selfPid = Environment.ProcessId;
        var targetNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fallbackPids = new HashSet<int>();

        foreach (var app in closableApps)
        {
            if (app.Pid <= 0 || app.Pid == selfPid) continue;
            try
            {
                using var proc = Process.GetProcessById(app.Pid);
                string name = proc.ProcessName;
                if (string.IsNullOrWhiteSpace(name) || ProtectedProcessNames.Contains(name))
                {
                    continue;
                }
                targetNames.Add(name);
            }
            catch
            {
                fallbackPids.Add(app.Pid);
            }
        }

        // Phase 1: Collect all PIDs belonging to each target app and send WM_CLOSE to every visible window.
        var targetPids = new HashSet<uint>();
        foreach (string name in targetNames)
        {
            foreach (var p in GetProcessesSafely(name))
            {
                using (p)
                {
                    try
                    {
                        if (p.Id != selfPid && !p.HasExited)
                        {
                            targetPids.Add((uint)p.Id);
                        }
                    }
                    catch { }
                }
            }
        }
        foreach (int pid in fallbackPids)
        {
            if (pid != selfPid) targetPids.Add((uint)pid);
        }

        if (targetPids.Count > 0)
        {
            EnumWindows((hWnd, lParam) =>
            {
                if (!IsWindowVisible(hWnd)) return true;
                _ = GetWindowThreadProcessId(hWnd, out uint winPid);
                if (targetPids.Contains(winPid))
                {
                    _ = PostMessageW(hWnd, WmClose, 0, 0);
                }
                return true;
            }, 0);
        }

        // Phase 2: Wait up to 3.5 seconds for graceful multi-window shutdown.
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 3500)
        {
            if (!AnyTargetAlive(targetNames, selfPid))
            {
                break;
            }
            Thread.Sleep(150);
        }

        // Phase 3: Terminate any remaining headless background / Startup Boost instances.
        foreach (string name in targetNames)
        {
            foreach (var p in GetProcessesSafely(name))
            {
                using (p)
                {
                    try
                    {
                        if (p.Id != selfPid && !p.HasExited)
                        {
                            p.Kill();
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                }
            }
        }

        // Let Windows finish releasing file handles before retrying deletion.
        Thread.Sleep(400);
    }

    private static bool AnyTargetAlive(HashSet<string> targetNames, int selfPid)
    {
        foreach (string name in targetNames)
        {
            foreach (var p in GetProcessesSafely(name))
            {
                using (p)
                {
                    try
                    {
                        if (p.Id != selfPid && !p.HasExited)
                        {
                            return true;
                        }
                    }
                    catch { }
                }
            }
        }
        return false;
    }

    private static Process[] GetProcessesSafely(string processName)
    {
        try
        {
            return Process.GetProcessesByName(processName);
        }
        catch
        {
            return Array.Empty<Process>();
        }
    }
}
