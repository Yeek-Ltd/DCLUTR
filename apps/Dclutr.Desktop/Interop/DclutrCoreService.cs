using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace Dclutr.Desktop.Interop;

public sealed record DriveHealthModel(
    string RootPath,
    string Label,
    string Format,
    ulong UsedBytes,
    ulong FreeBytes,
    double UsedPercent,
    string ThemeKey = "dark")
{
    public ulong TotalBytes => UsedBytes + FreeBytes;
    public string HeaderText => $"{RootPath.TrimEnd('\\')} ({Format})";
    public string DisplayName => string.IsNullOrWhiteSpace(Label) ? "Local Disk" : Label;
    public string TabLabel => $"{RootPath.TrimEnd('\\')} {DisplayName} • {DclutrCoreService.FormatBytes(UsedBytes)} / {DclutrCoreService.FormatBytes(TotalBytes)}";
    public string UsageText => $"{DclutrCoreService.FormatBytes(UsedBytes)} used • {DclutrCoreService.FormatBytes(FreeBytes)} free";
    public string StatusText => UsedPercent >= 90.0
        ? "Low Space"
        : UsedPercent >= 80.0
            ? "Getting Full"
            : "Healthy";
    public SolidColorBrush StatusBackground => UsedPercent >= 90.0
        ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "caution_soft")
        : UsedPercent >= 80.0
            ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "review_soft")
            : DclutrCoreService.ResolveSemanticBrush(ThemeKey, "safe_soft");
    public SolidColorBrush StatusForeground => UsedPercent >= 90.0
        ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "caution")
        : UsedPercent >= 80.0
            ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "review")
            : DclutrCoreService.ResolveSemanticBrush(ThemeKey, "safe");
    public SolidColorBrush BarForeground => UsedPercent >= 90.0
        ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "caution")
        : UsedPercent >= 80.0
            ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "review")
            : DclutrCoreService.ResolveSemanticBrush(ThemeKey, "accent");
    public string StatusTooltip =>
        $"Real free-space status ({UsedPercent:0.0}% used). Hardware SMART telemetry is not queried.";
}

public sealed record ChildItemModel(
    uint NodeId,
    string Name,
    ulong AllocatedBytes,
    ulong LogicalBytes,
    uint DescendantFiles,
    bool IsDir,
    bool IsProtected,
    bool IsCloudPlaceholder,
    double SharePercent)
{
    public string SizeDisplay => DclutrCoreService.FormatBytes(AllocatedBytes);
    public string ShareDisplay => $"{SharePercent:0.0}%";
    public string KindGlyph => IsDir ? "\uE8B7" : "\uE8A5";
    public string MetaSummary => IsProtected
        ? "Protected OS • Deletion disabled"
        : IsDir
            ? $"{DescendantFiles:N0} items"
            : "File";
}

public sealed record AppItemModel(
    string Name,
    string Publisher,
    ulong SizeBytes,
    bool Protected,
    string InstallLocation,
    string UninstallCommand = "",
    string DisplayIcon = "",
    ImageSource? AppIcon = null,
    string LeftoverPath = "",
    ulong LeftoverBytes = 0,
    int LastUsedDays = -1,
    bool IsPortable = false)
{
    private static readonly Color[] AvatarPalette =
    {
        Color.FromArgb(255, 0, 114, 206),   // Azure
        Color.FromArgb(255, 0, 152, 217),   // Cyan
        Color.FromArgb(255, 14, 159, 110),  // Teal
        Color.FromArgb(255, 217, 119, 6),   // Amber
        Color.FromArgb(255, 225, 29, 72),   // Coral
        Color.FromArgb(255, 79, 70, 229),   // Indigo
        Color.FromArgb(255, 124, 58, 237),  // Violet
        Color.FromArgb(255, 10, 61, 143)    // Navy
    };

    public SolidColorBrush AvatarBrush
    {
        get
        {
            uint hash = 2166136261;
            foreach (char c in Name)
            {
                hash ^= c;
                hash *= 16777619;
            }
            return new SolidColorBrush(AvatarPalette[hash % (uint)AvatarPalette.Length]);
        }
    }

    public Visibility IconVisibility => AppIcon is not null ? Visibility.Visible : Visibility.Collapsed;
    public Visibility InitialsVisibility => AppIcon is null ? Visibility.Visible : Visibility.Collapsed;
    public string SizeDisplay => SizeBytes > 0 ? DclutrCoreService.FormatBytes(SizeBytes) : "Size N/A";
    public bool HasLeftovers => !string.IsNullOrEmpty(LeftoverPath) && LeftoverBytes > 0;
    public Visibility LeftoverBadgeVisibility => HasLeftovers ? Visibility.Visible : Visibility.Collapsed;
    public string LeftoverBadgeText => $"+{DclutrCoreService.FormatBytes(LeftoverBytes)} AppData";
    public string LastUsedDisplay => LastUsedDays switch
    {
        < 0 => "Unknown",
        0 => "Today",
        < 30 => $"{LastUsedDays}d ago",
        < 365 => $"{LastUsedDays / 30}mo ago",
        _ => $"{LastUsedDays / 365}y ago"
    };
    public string SubtitleText => $"{Publisher} • Last used {LastUsedDisplay}";
    public string Initials
    {
        get
        {
            var words = Name.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (words.Length >= 2)
            {
                return $"{char.ToUpperInvariant(words[0][0])}{char.ToUpperInvariant(words[1][0])}";
            }
            return Name.Length >= 2 ? Name[..2].ToUpperInvariant() : Name.ToUpperInvariant();
        }
    }
    public string BadgeText => Protected ? "Protected OS" : IsPortable ? "Portable" : "Win32";
}

public sealed record CleanupItemModel(
    string RiskTier,
    string Confidence,
    ulong Bytes,
    string Path,
    string Summary,
    string ThemeKey = "dark")
{
    public string FriendlyTitle
    {
        get
        {
            var leaf = System.IO.Path.GetFileName(Path.TrimEnd('\\', '/'));
            return string.IsNullOrEmpty(leaf) ? Path : leaf;
        }
    }
    public string SizeDisplay => DclutrCoreService.FormatBytes(Bytes);
    public string BadgeText => RiskTier == "Safe" ? "100% Safe" : "Review First";
    public SolidColorBrush BadgeBackground => RiskTier == "Safe"
        ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "safe_soft")
        : DclutrCoreService.ResolveSemanticBrush(ThemeKey, "review_soft");
    public SolidColorBrush BadgeForeground => RiskTier == "Safe"
        ? DclutrCoreService.ResolveSemanticBrush(ThemeKey, "safe")
        : DclutrCoreService.ResolveSemanticBrush(ThemeKey, "review");
    public string ShortReason => Summary;
    public string ProvenanceLine => $"Why found: {Summary} • {Confidence} confidence";

    public string CategoryKey
    {
        get
        {
            string combined = $"{Path} {Summary}".ToLowerInvariant();
            if (combined.Contains("recycle bin")
                || combined.Contains("\\temp")
                || combined.Contains("crashdump")
                || combined.Contains("windows\\logs")
                || combined.Contains("prefetch")
                || combined.Contains("wer"))
            {
                return "temp";
            }
            if (combined.Contains("chrome")
                || combined.Contains("edge")
                || combined.Contains("firefox")
                || combined.Contains("brave")
                || combined.Contains("opera")
                || combined.Contains("discord")
                || combined.Contains("spotify")
                || combined.Contains("slack")
                || combined.Contains("teams")
                || combined.Contains("code cache")
                || combined.Contains("gpucache")
                || combined.Contains("cache"))
            {
                return "browser";
            }
            if (combined.Contains("\\downloads"))
            {
                return "downloads";
            }
            return "dev";
        }
    }

    public static (string Title, string Description, int SortOrder) GetCategoryMeta(string categoryKey) =>
        categoryKey switch
        {
            "temp" => ("Windows & System Temp", "Recycle Bin, system & user temporary files, crash dumps, and stale logs.", 0),
            "browser" => ("Browser & App Caches", "Cached web assets and media that apps rebuild automatically when needed.", 1),
            "downloads" => ("Downloads Triage", "Large installers, archives, and older files sitting in your Downloads folder.", 2),
            _ => ("Stale Dev & Drive Caches", "Inactive build artifacts, package caches, and temp folders across drives.", 3)
        };
}

public sealed record RawAppEntry(
    string Name,
    string Publisher,
    ulong SizeBytes,
    bool Protected,
    string InstallLocation,
    string UninstallCommand,
    string DisplayIcon,
    byte[]? IconPixels,
    string LeftoverPath = "",
    ulong LeftoverBytes = 0,
    int LastUsedDays = -1,
    bool IsPortable = false);

public sealed record DuplicateGroupModel(
    ulong FileSizeBytes,
    ulong ReclaimableBytes,
    int CopyCount,
    string DigestPrefix,
    string KeepPath,
    string DuplicatePath,
    string KeepDateText = "",
    string DupDateText = "",
    bool KeptByNewest = false,
    bool IsSelected = false)
{
    public string HeaderText => $"SHA-256 Match • {DclutrCoreService.FormatBytes(FileSizeBytes)} × {CopyCount} copies";
    public string HashTag => DigestPrefix;
    public string ReclaimText => $"Reclaim {DclutrCoreService.FormatBytes(ReclaimableBytes)}";
    public string KeepBadgeText => KeptByNewest ? "✓ Keeping (Newest)" : "✓ Keeping";
    public string KeepLabel => KeepPath;
    public string DuplicateLabel => DuplicatePath;
}

public sealed record LockingAppModel(int Pid, string AppName, bool Closable);

public sealed record QuarantineItemModel(
    string Id,
    ulong Bytes,
    bool HasRegBackup,
    string OriginalPath,
    string Reason,
    bool IsSelected = false)
{
    public string SizeDisplay => DclutrCoreService.FormatBytes(Bytes);
    public string Subtitle => HasRegBackup
        ? $"{Reason} • includes .reg snapshot"
        : Reason;
}

/// <summary>
/// Managed facade over <see cref="NativeMethods"/> managing the opaque Rust <c>DclutrSession</c>
/// lifecycle safely and exposing compact viewport slices to WinUI 3 views.
/// </summary>
internal sealed class DclutrCoreService : IDisposable
{
    private readonly object _sync = new();
    private nint _session;

    public DclutrCoreService()
    {
        _session = NativeMethods.SessionNew();
    }

    public uint AbiVersion => NativeMethods.AbiVersion();

    public bool IsWindowsStartupEnabled => NativeMethods.GetWindowsStartup();

    public bool SetWindowsStartup(bool enable) =>
        NativeMethods.SetWindowsStartup(enable, Environment.ProcessPath) == 0;

    public bool Scan(string path, uint mode, out FfiRootSummary summary)
    {
        lock (_sync)
        {
            summary = default;
            if (_session == 0) return false;
            int rc = NativeMethods.ScanPath(_session, path, mode);
            if (rc != 0) return false;
            return NativeMethods.RootSummary(_session, out summary) == 0;
        }
    }

    public unsafe List<ChildItemModel> GetChildren(uint parentNodeId, ulong parentAllocatedBytes, int maxItems = 120)
    {
        var list = new List<ChildItemModel>();
        if (_session == 0) return list;

        uint total = NativeMethods.ChildrenCount(_session, parentNodeId);
        uint count = (uint)Math.Min(total, (uint)maxItems);
        byte* nameBuf = stackalloc byte[512];

        for (uint i = 0; i < count; i++)
        {
            if (NativeMethods.GetChildAt(_session, parentNodeId, i, out var row, nameBuf, 512) != 0)
            {
                continue;
            }
            string name = Encoding.UTF8.GetString(nameBuf, row.NameLen);
            string fullPath = GetFullPath(row.NodeId);
            bool isDir = (row.Flags & 1) != 0;
            bool isCloud = (row.Flags & (1 << 4)) != 0;
            bool isProt = NativeMethods.IsProtectedPath(fullPath);
            double pct = parentAllocatedBytes > 0
                ? (double)row.AllocatedBytes / parentAllocatedBytes * 100.0
                : 0.0;

            list.Add(new ChildItemModel(
                row.NodeId,
                name,
                row.AllocatedBytes,
                row.LogicalBytes,
                row.DescendantFiles,
                isDir,
                isProt,
                isCloud,
                pct));
        }
        return list;
    }

    public unsafe List<ChildItemModel> SearchFuzzy(string query, ulong rootAllocatedBytes, int maxResults = 100)
    {
        lock (_sync)
        {
            var list = new List<ChildItemModel>();
            if (_session == 0 || string.IsNullOrWhiteSpace(query)) return list;

            uint cap = (uint)Math.Clamp(maxResults, 1, 250);
            uint* ids = stackalloc uint[(int)cap];
            uint found = NativeMethods.SearchFuzzy(_session, query, ids, cap);
            byte* nameBuf = stackalloc byte[512];

            for (uint i = 0; i < found; i++)
            {
                if (NativeMethods.GetNodeRow(_session, ids[i], out var row, nameBuf, 512) != 0)
                {
                    continue;
                }
                string name = Encoding.UTF8.GetString(nameBuf, row.NameLen);
                string fullPath = GetFullPath(row.NodeId);
                bool isDir = (row.Flags & 1) != 0;
                bool isCloud = (row.Flags & (1 << 4)) != 0;
                bool isProt = NativeMethods.IsProtectedPath(fullPath);
                double pct = rootAllocatedBytes > 0
                    ? Math.Clamp((double)row.AllocatedBytes / rootAllocatedBytes * 100.0, 0, 100)
                    : 0.0;

                list.Add(new ChildItemModel(
                    row.NodeId,
                    name,
                    row.AllocatedBytes,
                    row.LogicalBytes,
                    row.DescendantFiles,
                    isDir,
                    isProt,
                    isCloud,
                    pct));
            }
            return list;
        }
    }

    public unsafe string GetFullPath(uint nodeId)
    {
        if (_session == 0) return string.Empty;
        byte* buf = stackalloc byte[2048];
        int len = NativeMethods.GetFullPath(_session, nodeId, buf, 2048);
        return len > 0 ? Encoding.UTF8.GetString(buf, len) : string.Empty;
    }

    public unsafe string InspectLabel(string path, bool isCloud)
    {
        byte* buf = stackalloc byte[256];
        int len = NativeMethods.InspectLabel(path, isCloud, buf, 256);
        return len > 0 ? Encoding.UTF8.GetString(buf, len) : "Directory / Unknown";
    }

    public bool RecyclePath(string path) => NativeMethods.RecyclePath(path) == 0;

    public bool PermanentDeletePath(string path) => NativeMethods.PermanentDeletePath(path) == 0;

    public unsafe List<LockingAppModel> FindLockingApps(string path)
    {
        var list = new List<LockingAppModel>();
        byte* buf = stackalloc byte[8192];
        int len = NativeMethods.FindLockingApps(path, buf, 8192);
        if (len <= 0) return list;
        string raw = Encoding.UTF8.GetString(buf, len);
        foreach (var line in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = line.Split('\t');
            if (parts.Length < 3) continue;
            if (int.TryParse(parts[0], out int pid))
            {
                list.Add(new LockingAppModel(pid, parts[1], parts[2] == "1"));
            }
        }
        return list;
    }

    public bool EmptyRecycleBin() => NativeMethods.EmptyRecycleBin() == 0;

    public uint ScanPcClutter(bool includeOtherDrives = false)
    {
        lock (_sync)
        {
            return _session == 0 ? 0 : NativeMethods.ScanPcClutter(_session, includeOtherDrives);
        }
    }

    public bool QuarantinePath(string path, string ruleId, string reason, ushort days, ulong freeBytes) =>
        NativeMethods.QuarantinePath(path, ruleId, reason, days, freeBytes) == 0;

    private static readonly HashSet<string> GenericAppTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "common", "update", "google", "adobe",
        "intel", "nvidia", "amd", "realtek", "app", "the"
    };

    public List<AppItemModel> LoadInstalledApps(int maxItems = 250)
    {
        return LoadInstalledAppsRaw(maxItems)
            .Select(raw => new AppItemModel(
                raw.Name,
                raw.Publisher,
                raw.SizeBytes,
                raw.Protected,
                raw.InstallLocation,
                raw.UninstallCommand,
                raw.DisplayIcon,
                AppIconExtractor.CreateBitmapFromPixels(raw.IconPixels),
                raw.LeftoverPath,
                raw.LeftoverBytes,
                raw.LastUsedDays,
                raw.IsPortable))
            .ToList();
    }

    public unsafe List<RawAppEntry> LoadInstalledAppsRaw(int maxItems = 250)
    {
        lock (_sync)
        {
            var list = new List<RawAppEntry>();
            if (_session == 0) return list;
            uint count = Math.Min(NativeMethods.RefreshApps(_session), (uint)maxItems);
            byte* buf = stackalloc byte[2048];
            for (uint i = 0; i < count; i++)
            {
                int len = NativeMethods.GetAppTsv(_session, i, buf, 2048);
                if (len <= 0) continue;
                var parts = Encoding.UTF8.GetString(buf, len).Split('\t');
                if (parts.Length < 5) continue;
                string name = parts[0];
                string publisher = parts[1];
                _ = ulong.TryParse(parts[2], out ulong bytes);
                bool isProtected = parts[3] == "1";
                string installLoc = parts[4];
                string uninst = parts.Length >= 6 ? parts[5] : string.Empty;
                string dispIcon = parts.Length >= 7 ? parts[6] : string.Empty;
                byte[]? iconPixels = AppIconExtractor.TryExtractIconPixels(dispIcon, installLoc);
                string leftoverPath = isProtected ? string.Empty : FindMatchingAppDataFolder(name);
                ulong leftoverBytes = string.IsNullOrEmpty(leftoverPath) ? 0UL : EstimateFolderBytesCapped(leftoverPath, maxDepth: 2, maxFiles: 250);
                int lastUsedDays = EstimateLastUsedDays(installLoc, dispIcon);
                bool isPortable = string.IsNullOrWhiteSpace(uninst);
                list.Add(new RawAppEntry(name, publisher, bytes, isProtected, installLoc, uninst, dispIcon, iconPixels, leftoverPath, leftoverBytes, lastUsedDays, isPortable));
            }
            return list;
        }
    }

    private static string FindMatchingAppDataFolder(string appName)
    {
        string clean = appName.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (clean.Length < 3 || GenericAppTokens.Contains(clean)) return string.Empty;
        foreach (var root in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        })
        {
            if (string.IsNullOrEmpty(root)) continue;
            string candidate = System.IO.Path.Combine(root, clean);
            if (Directory.Exists(candidate)) return candidate;
        }
        return string.Empty;
    }

    private static ulong EstimateFolderBytesCapped(string dirPath, int maxDepth = 2, int maxFiles = 250)
    {
        if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath)) return 0;
        ulong total = 0;
        int seenFiles = 0;
        var stack = new Stack<(string Path, int Depth)>();
        stack.Push((dirPath, 0));

        while (stack.Count > 0 && seenFiles < maxFiles)
        {
            var (current, depth) = stack.Pop();
            try
            {
                foreach (var file in Directory.EnumerateFiles(current))
                {
                    if (seenFiles >= maxFiles) break;
                    seenFiles++;
                    try
                    {
                        var info = new FileInfo(file);
                        if (info.Length > 0) total += (ulong)info.Length;
                    }
                    catch { }
                }
            }
            catch { }

            if (depth >= maxDepth || seenFiles >= maxFiles) continue;
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(current))
                {
                    stack.Push((sub, depth + 1));
                }
            }
            catch { }
        }
        return total;
    }

    private static int EstimateLastUsedDays(string installLocation, string displayIcon)
    {
        try
        {
            DateTime? dt = null;
            if (!string.IsNullOrWhiteSpace(installLocation))
            {
                string dir = installLocation.Trim(' ', '"');
                if (Directory.Exists(dir))
                {
                    dt = Directory.GetLastWriteTimeUtc(dir);
                }
            }

            if (dt is null && !string.IsNullOrWhiteSpace(displayIcon))
            {
                string iconPath = displayIcon.Trim();
                int commaIdx = iconPath.LastIndexOf(',');
                if (commaIdx > 0) iconPath = iconPath[..commaIdx];
                iconPath = Environment.ExpandEnvironmentVariables(iconPath.Trim(' ', '"'));
                if (File.Exists(iconPath))
                {
                    dt = File.GetLastWriteTimeUtc(iconPath);
                }
            }

            if (dt.HasValue && dt.Value.Year > 1980)
            {
                return (int)Math.Max(0, (DateTime.UtcNow - dt.Value).TotalDays);
            }
        }
        catch { }
        return -1;
    }

    public unsafe List<CleanupItemModel> LoadCleanupCandidates(string themeKey = "dark", int maxItems = 100)
    {
        lock (_sync)
        {
            var list = new List<CleanupItemModel>();
            if (_session == 0) return list;
            uint count = Math.Min(NativeMethods.CleanupCount(_session), (uint)maxItems);
            byte* buf = stackalloc byte[2048];
            for (uint i = 0; i < count; i++)
            {
                int len = NativeMethods.GetCleanupTsv(_session, i, buf, 2048);
                if (len <= 0) continue;
                var parts = Encoding.UTF8.GetString(buf, len).Split('\t');
                if (parts.Length < 5) continue;
                _ = ulong.TryParse(parts[2], out ulong bytes);
                list.Add(new CleanupItemModel(parts[0], parts[1], bytes, parts[3], parts[4], themeKey));
            }
            return list;
        }
    }

    public unsafe List<DuplicateGroupModel> ScanDuplicates(ulong minFileBytes = 64 * 1024, int maxGroups = 100)
    {
        lock (_sync)
        {
            var list = new List<DuplicateGroupModel>();
            if (_session == 0) return list;
            uint count = Math.Min(NativeMethods.RefreshDuplicates(_session, minFileBytes), (uint)maxGroups);
            byte* buf = stackalloc byte[4096];
            for (uint i = 0; i < count; i++)
            {
                int len = NativeMethods.GetDuplicateTsv(_session, i, buf, 4096);
                if (len <= 0) continue;
                var parts = Encoding.UTF8.GetString(buf, len).Split('\t');
                if (parts.Length < 6) continue;
                _ = ulong.TryParse(parts[0], out ulong fsz);
                _ = ulong.TryParse(parts[1], out ulong reclaim);
                _ = int.TryParse(parts[2], out int copies);
                string keepPath = parts[4];
                string dupPath = parts[5];
                string keepDate = FormatFileDate(keepPath);
                string dupDate = FormatFileDate(dupPath);
                list.Add(new DuplicateGroupModel(fsz, reclaim, copies, parts[3], keepPath, dupPath, keepDate, dupDate));
            }
            return list;
        }
    }

    private static string FormatFileDate(string path)
    {
        try
        {
            var dt = File.GetLastWriteTime(path);
            return dt.Year > 1980 ? $"Modified {dt:MMM dd, yyyy HH:mm}" : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    public unsafe List<QuarantineItemModel> LoadQuarantineEntries()
    {
        var list = new List<QuarantineItemModel>();
        if (_session == 0) return list;
        uint count = NativeMethods.RefreshQuarantine(_session);
        byte* buf = stackalloc byte[2048];
        for (uint i = 0; i < count; i++)
        {
            int len = NativeMethods.GetQuarantineTsv(_session, i, buf, 2048);
            if (len <= 0) continue;
            var parts = Encoding.UTF8.GetString(buf, len).Split('\t');
            if (parts.Length < 5) continue;
            _ = ulong.TryParse(parts[1], out ulong bytes);
            list.Add(new QuarantineItemModel(parts[0], bytes, parts[2] == "1", parts[3], parts[4]));
        }
        return list;
    }

    public bool RestoreQuarantine(string id) => NativeMethods.RestoreQuarantine(id) == 0;

    public bool PurgeQuarantine(string id) => NativeMethods.PurgeQuarantine(id) == 0;

    public uint EmptyQuarantine() => NativeMethods.EmptyQuarantine();

    public uint SweepExpiredQuarantine() => NativeMethods.SweepExpiredQuarantine();

    public static ulong GetVaultDriveFreeBytes()
    {
        try
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string? root = System.IO.Path.GetPathRoot(localApp);
            if (!string.IsNullOrEmpty(root))
            {
                var di = new DriveInfo(root);
                if (di.IsReady && di.AvailableFreeSpace > 0)
                {
                    return (ulong)di.AvailableFreeSpace;
                }
            }
        }
        catch { }
        return 10UL * 1024 * 1024 * 1024;
    }

    public static SolidColorBrush ResolveSemanticBrush(string themeKey, string token)
    {
        if (themeKey == "hc")
        {
            return token switch
            {
                "safe" or "review" or "caution" or "accent" => new SolidColorBrush(Color.FromArgb(255, 255, 255, 0)),
                _ => new SolidColorBrush(Color.FromArgb(255, 0, 0, 0))
            };
        }
        if (themeKey == "light")
        {
            return token switch
            {
                "safe_soft" => new SolidColorBrush(Color.FromArgb(255, 236, 249, 241)),
                "safe" => new SolidColorBrush(Color.FromArgb(255, 14, 122, 62)),
                "review_soft" => new SolidColorBrush(Color.FromArgb(255, 255, 244, 229)),
                "review" => new SolidColorBrush(Color.FromArgb(255, 200, 109, 0)),
                "caution_soft" => new SolidColorBrush(Color.FromArgb(255, 254, 242, 242)),
                "caution" => new SolidColorBrush(Color.FromArgb(255, 200, 30, 30)),
                "accent" => new SolidColorBrush(Color.FromArgb(255, 0, 114, 206)),
                _ => new SolidColorBrush(Color.FromArgb(255, 20, 25, 32))
            };
        }
        return token switch
        {
            "safe_soft" => new SolidColorBrush(Color.FromArgb(255, 22, 50, 38)),
            "safe" => new SolidColorBrush(Color.FromArgb(255, 76, 208, 128)),
            "review_soft" => new SolidColorBrush(Color.FromArgb(255, 56, 40, 20)),
            "review" => new SolidColorBrush(Color.FromArgb(255, 245, 166, 35)),
            "caution_soft" => new SolidColorBrush(Color.FromArgb(255, 59, 27, 34)),
            "caution" => new SolidColorBrush(Color.FromArgb(255, 255, 107, 107)),
            "accent" => new SolidColorBrush(Color.FromArgb(255, 56, 161, 248)),
            _ => new SolidColorBrush(Color.FromArgb(255, 242, 246, 252))
        };
    }

    public bool ExportReport(bool isJson, string outPath, bool redactUsernames) =>
        _session != 0 && NativeMethods.ExportReport(_session, isJson ? 1u : 0u, outPath, redactUsernames) == 0;

    public static string FormatBytes(ulong bytes)
    {
        const double kb = 1024.0;
        const double mb = kb * 1024.0;
        const double gb = mb * 1024.0;
        const double tb = gb * 1024.0;
        double b = bytes;
        if (b >= tb) return $"{b / tb:0.00} TB";
        if (b >= gb) return $"{b / gb:0.00} GB";
        if (b >= mb) return $"{b / mb:0.1} MB";
        if (b >= kb) return $"{b / kb:0.1} KB";
        return $"{bytes} B";
    }

    public void Dispose()
    {
        if (_session != 0)
        {
            NativeMethods.SessionFree(_session);
            _session = 0;
        }
    }
}
