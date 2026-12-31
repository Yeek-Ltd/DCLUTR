using System.Runtime.InteropServices;

namespace Dclutr.Desktop.Interop;

/// <summary>
/// Admin-safe native Windows File Explorer folder/drive picker via Win32 COM <c>IFileOpenDialog</c>
/// (<c>FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM</c>). Unlike WinRT <c>FolderPicker</c>, this works
/// reliably when <c>Dclutr.exe</c> runs elevated as Administrator.
/// </summary>
internal static class NativeFolderPicker
{
    private const uint FosPickFolders = 0x0000_0020;
    private const uint FosForceFileSystem = 0x0000_0040;
    private const uint FosPathMustExist = 0x0000_0800;
    private const uint SigdnFileSysPath = 0x8005_8000;
    private const uint ClsctxInprocServer = 1;

    private static readonly Guid ClsidFileOpenDialog = new("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7");
    private static readonly Guid IidIFileOpenDialog = new("D57C7288-D4AD-4768-BE02-9D969532D960");

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(
        ref Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        ref Guid riid,
        out nint ppv);

    [DllImport("ole32.dll")]
    private static extern void CoTaskMemFree(nint pv);

    public static unsafe string? PickFolder(nint ownerHwnd, string title = "Select Drive or Folder to Scan")
    {
        Guid clsid = ClsidFileOpenDialog;
        Guid iid = IidIFileOpenDialog;
        int hr = CoCreateInstance(ref clsid, 0, ClsctxInprocServer, ref iid, out nint dialogPtr);
        if (hr < 0 || dialogPtr == 0)
        {
            return null;
        }

        try
        {
            nint* vtbl = *(nint**)dialogPtr;

            // IModalWindow::Show (vtable index 3)
            var show = (delegate* unmanaged[Stdcall]<nint, nint, int>)vtbl[3];
            // IFileDialog::SetOptions (index 9), GetOptions (index 10)
            var setOptions = (delegate* unmanaged[Stdcall]<nint, uint, int>)vtbl[9];
            var getOptions = (delegate* unmanaged[Stdcall]<nint, uint*, int>)vtbl[10];
            // IFileDialog::SetTitle (index 17)
            var setTitle = (delegate* unmanaged[Stdcall]<nint, char*, int>)vtbl[17];
            // IFileDialog::GetResult (index 20)
            var getResult = (delegate* unmanaged[Stdcall]<nint, nint*, int>)vtbl[20];

            uint opts = 0;
            if (getOptions(dialogPtr, &opts) >= 0)
            {
                setOptions(dialogPtr, opts | FosPickFolders | FosForceFileSystem | FosPathMustExist);
            }

            fixed (char* titlePtr = title)
            {
                setTitle(dialogPtr, titlePtr);
            }

            if (show(dialogPtr, ownerHwnd) != 0)
            {
                return null; // User cancelled
            }

            nint itemPtr = 0;
            if (getResult(dialogPtr, &itemPtr) < 0 || itemPtr == 0)
            {
                return null;
            }

            try
            {
                nint* itemVtbl = *(nint**)itemPtr;
                // IShellItem::GetDisplayName (vtable index 5)
                var getDisplayName = (delegate* unmanaged[Stdcall]<nint, uint, nint*, int>)itemVtbl[5];
                nint pszName = 0;
                if (getDisplayName(itemPtr, SigdnFileSysPath, &pszName) >= 0 && pszName != 0)
                {
                    try
                    {
                        return Marshal.PtrToStringUni(pszName);
                    }
                    finally
                    {
                        CoTaskMemFree(pszName);
                    }
                }
                return null;
            }
            finally
            {
                nint* itemVtbl = *(nint**)itemPtr;
                var releaseItem = (delegate* unmanaged[Stdcall]<nint, uint>)itemVtbl[2];
                releaseItem(itemPtr);
            }
        }
        finally
        {
            nint* vtbl = *(nint**)dialogPtr;
            var release = (delegate* unmanaged[Stdcall]<nint, uint>)vtbl[2];
            release(dialogPtr);
        }
    }
}
