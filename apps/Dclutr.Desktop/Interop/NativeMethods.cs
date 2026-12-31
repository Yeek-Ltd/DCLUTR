using System.Runtime.InteropServices;

[assembly: DefaultDllImportSearchPaths(
    DllImportSearchPath.ApplicationDirectory | DllImportSearchPath.System32)]

namespace Dclutr.Desktop.Interop;

[StructLayout(LayoutKind.Sequential)]
internal struct FfiRootSummary
{
    public ulong NodeCount;
    public ulong FileCount;
    public ulong DirCount;
    public ulong AllocatedBytes;
    public ulong LogicalBytes;
    public double ElapsedMs;
    public uint EngineMode;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FfiChildRow
{
    public uint NodeId;
    public ulong AllocatedBytes;
    public ulong LogicalBytes;
    public uint DescendantFiles;
    public ushort Flags;
    public ushort NameLen;
}

/// <summary>
/// Zero-overhead in-process C-ABI bindings into <c>dclutr_core.dll</c> (built by crates/dclutr-ffi).
/// Assembly search paths are restricted strictly to ApplicationDirectory and System32 to prevent DLL hijacking.
/// </summary>
internal static partial class NativeMethods
{
    private const string CoreLib = "dclutr_core";

    [LibraryImport(CoreLib, EntryPoint = "dclutr_abi_version")]
    internal static partial uint AbiVersion();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_quarantine_cap_bytes")]
    internal static partial ulong QuarantineCapBytes(ulong driveFreeBytes);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_windows_startup")]
    [return: MarshalAs(UnmanagedType.I1)]
    internal static partial bool GetWindowsStartup();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_set_windows_startup", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int SetWindowsStartup([MarshalAs(UnmanagedType.I1)] bool enable, string? exePathUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_is_protected_path", StringMarshalling = StringMarshalling.Utf8)]
    [return: MarshalAs(UnmanagedType.I1)]
    internal static partial bool IsProtectedPath(string pathUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_session_new")]
    internal static partial nint SessionNew();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_session_free")]
    internal static partial void SessionFree(nint session);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_scan_path", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int ScanPath(nint session, string pathUtf8, uint mode);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_root_summary")]
    internal static partial int RootSummary(nint session, out FfiRootSummary summary);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_children_count")]
    internal static partial uint ChildrenCount(nint session, uint parentNodeId);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_child_at")]
    internal static unsafe partial int GetChildAt(
        nint session,
        uint parentNodeId,
        uint index,
        out FfiChildRow row,
        byte* nameBuf,
        uint nameBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_node_row")]
    internal static unsafe partial int GetNodeRow(
        nint session,
        uint nodeId,
        out FfiChildRow row,
        byte* nameBuf,
        uint nameBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_full_path")]
    internal static unsafe partial int GetFullPath(nint session, uint nodeId, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_search_fuzzy", StringMarshalling = StringMarshalling.Utf8)]
    internal static unsafe partial uint SearchFuzzy(nint session, string queryUtf8, uint* outIds, uint maxResults);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_inspect_label", StringMarshalling = StringMarshalling.Utf8)]
    internal static unsafe partial int InspectLabel(
        string pathUtf8,
        [MarshalAs(UnmanagedType.I1)] bool isCloudPlaceholder,
        byte* outBuf,
        uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_recycle_path", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int RecyclePath(string pathUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_permanent_delete_path", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int PermanentDeletePath(string pathUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_find_locking_apps", StringMarshalling = StringMarshalling.Utf8)]
    internal static unsafe partial int FindLockingApps(string pathUtf8, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_empty_recycle_bin")]
    internal static partial int EmptyRecycleBin();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_scan_pc_clutter")]
    internal static partial uint ScanPcClutter(nint session, [MarshalAs(UnmanagedType.I1)] bool includeOtherDrives);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_quarantine_path", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int QuarantinePath(
        string pathUtf8,
        string ruleIdUtf8,
        string reasonUtf8,
        ushort retentionDays,
        ulong driveFreeBytes);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_refresh_apps")]
    internal static partial uint RefreshApps(nint session);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_app_tsv")]
    internal static unsafe partial int GetAppTsv(nint session, uint index, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_cleanup_count")]
    internal static partial uint CleanupCount(nint session);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_cleanup_tsv")]
    internal static unsafe partial int GetCleanupTsv(nint session, uint index, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_refresh_duplicates")]
    internal static partial uint RefreshDuplicates(nint session, ulong minFileBytes);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_duplicate_tsv")]
    internal static unsafe partial int GetDuplicateTsv(nint session, uint index, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_refresh_quarantine")]
    internal static partial uint RefreshQuarantine(nint session);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_get_quarantine_tsv")]
    internal static unsafe partial int GetQuarantineTsv(nint session, uint index, byte* outBuf, uint outBufLen);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_restore_quarantine", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int RestoreQuarantine(string idUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_purge_quarantine", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int PurgeQuarantine(string idUtf8);

    [LibraryImport(CoreLib, EntryPoint = "dclutr_empty_quarantine")]
    internal static partial uint EmptyQuarantine();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_sweep_expired_quarantine")]
    internal static partial uint SweepExpiredQuarantine();

    [LibraryImport(CoreLib, EntryPoint = "dclutr_export_report", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int ExportReport(
        nint session,
        uint formatCode,
        string outPathUtf8,
        [MarshalAs(UnmanagedType.I1)] bool redactUsernames);
}
