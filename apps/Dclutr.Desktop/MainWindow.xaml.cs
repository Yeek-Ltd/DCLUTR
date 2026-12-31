using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using Dclutr.Desktop.Interop;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using Windows.UI;
using WinRT.Interop;

namespace Dclutr.Desktop;

public sealed partial class MainWindow : Window
{
    private readonly DclutrCoreService? _core;
    private readonly Stack<uint> _navHistory = new();
    private uint _currentNodeId;
    private uint _visualRootNodeId;
    private uint? _selectedBreakdownNodeId;
    private ulong _currentFolderAllocatedBytes;
    private ulong _rootAllocatedBytes;
    private string _activeScanTarget = string.Empty;
    private bool _hasCompletedScan;
    private readonly HashSet<uint> _deletedNodeIds = new();
    private ChildItemModel? _selectedChild;
    private AppItemModel? _selectedApp;
    private string _selectedAppDataLeftover = string.Empty;
    private string _appFilterMode = "all";
    private List<AppItemModel> _allApps = new();
    private List<DuplicateGroupModel> _currentDuplicateGroups = new();
    private bool _largeTextEnabled;
    private bool _closeToTray;
    private bool _suppressStartupToggleEvent;
    private bool _suppressTrayToggleEvent;
    private bool _suppressUpdatesToggleEvent;
    private bool _declutterAllDrives;
    private bool _forceExit;
    private bool _closeDialogOpen;
    private bool _autoUpdateEnabled;
    private string _closePreference = "ask"; // "ask" | "tray" | "exit"
    private SystemTrayIcon? _trayIcon;
    private string _activeThemeKey = "dark";
    private const string CurrentAppVersion = "v0.1.4";
    private const string GitHubReleasesApiUrl = "https://api.github.com/repos/yeekcay/DCLUTR/releases/latest";
    private const string AllowedReleaseDownloadPrefix = "https://github.com/yeekcay/DCLUTR/releases/download/";
    private string _pendingUpdateVersion = string.Empty;
    private string _pendingUpdateUrl = "https://github.com/yeekcay/DCLUTR/releases/latest";
    private string _pendingInstallerName = string.Empty;
    private string _pendingInstallerUrl = string.Empty;
    private string _pendingChecksumsUrl = string.Empty;
    private bool _downloadingUpdate;

    private static readonly Color[] StrataColors =
    {
        Color.FromArgb(255, 0, 114, 206),  // Brand Azure
        Color.FromArgb(255, 0, 180, 240),  // Brand Cyan
        Color.FromArgb(255, 0, 96, 200),   // Brand Cobalt
        Color.FromArgb(255, 76, 208, 128), // Safe Teal
        Color.FromArgb(255, 245, 183, 78), // Review Amber
        Color.FromArgb(255, 255, 122, 112) // Caution Coral
    };

    public MainWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        OsBadgeText.Text = Environment.OSVersion.Version.Build >= 22000
            ? $"{CurrentAppVersion} • Windows 11"
            : $"{CurrentAppVersion} • Windows 10";

        RefreshDriveHealthCard();

        try
        {
            _core = new DclutrCoreService();
            RailCoreStatusText.Text = $"Offline • Rust ABI v{_core.AbiVersion}";
            string userHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            _activeScanTarget = "C:\\";
            CurrentPathText.Text = _activeScanTarget;
            DupTargetBox.Text = userHome;

            _suppressStartupToggleEvent = true;
            StartOnStartupToggle.IsOn = _core.IsWindowsStartupEnabled;
            _suppressStartupToggleEvent = false;
            UpdateActiveBgBanner();

            LoadInstalledApps();
            LoadQuarantineVault();
            _ = RunPcClutterScanAsync();
        }
        catch (Exception ex)
        {
            RailCoreStatusText.Text = "Rust DLL missing";
            ShowToast("Rust Core Unavailable", $"Ensure dclutr_core.dll is next to Dclutr.exe ({ex.Message})", InfoBarSeverity.Warning);
        }

        LoadPreferences();
        SetupSystemTrayAndCloseHandler();

        Closed += (_, _) =>
        {
            _trayIcon?.Dispose();
            _core?.Dispose();
            Environment.Exit(0);
        };
        ApplyThemeSelection("dark");
        SelectWorkspace("analyzer");

        if (_autoUpdateEnabled)
        {
            _ = CheckGitHubUpdatesAsync(showPopupIfFound: true);
        }
    }

    private static string PrefsFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DCLUTR",
        "prefs.txt");

    private void LoadPreferences()
    {
        try
        {
            if (File.Exists(PrefsFilePath))
            {
                foreach (var line in File.ReadAllLines(PrefsFilePath))
                {
                    string trimmed = line.Trim();
                    if (trimmed is "ask" or "tray" or "exit")
                    {
                        _closePreference = trimmed;
                    }
                    else if (trimmed.StartsWith("close=", StringComparison.OrdinalIgnoreCase))
                    {
                        string v = trimmed[6..].ToLowerInvariant();
                        if (v is "ask" or "tray" or "exit") _closePreference = v;
                    }
                    else if (trimmed.StartsWith("autoupdate=", StringComparison.OrdinalIgnoreCase))
                    {
                        _autoUpdateEnabled = trimmed[11..].Equals("1", StringComparison.OrdinalIgnoreCase)
                                          || trimmed[11..].Equals("true", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
        }
        catch { }

        _closeToTray = _closePreference == "tray";
        _suppressTrayToggleEvent = true;
        CloseToTrayToggle.IsOn = _closeToTray;
        _suppressTrayToggleEvent = false;

        _suppressUpdatesToggleEvent = true;
        GitHubUpdatesToggle.IsOn = _autoUpdateEnabled;
        _suppressUpdatesToggleEvent = false;

        UpdateActiveBgBanner();
    }

    private void SavePreferences()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(PrefsFilePath)!);
            File.WriteAllLines(PrefsFilePath, new[]
            {
                $"close={_closePreference}",
                $"autoupdate={(_autoUpdateEnabled ? "1" : "0")}"
            });
        }
        catch { }
    }

    private void SaveClosePreference(string value)
    {
        _closePreference = value;
        _closeToTray = value == "tray";
        _suppressTrayToggleEvent = true;
        CloseToTrayToggle.IsOn = _closeToTray;
        _suppressTrayToggleEvent = false;
        UpdateActiveBgBanner();
        SavePreferences();
    }

    private void SetupSystemTrayAndCloseHandler()
    {
        nint hwnd = WindowNative.GetWindowHandle(this);
        _trayIcon = new SystemTrayIcon(
            hwnd,
            onOpen: () => DispatcherQueue.TryEnqueue(RestoreFromTray),
            onQuit: () => DispatcherQueue.TryEnqueue(QuitCompletely));

        AppWindow.Closing += OnAppWindowClosing;
    }

    private void MinimizeToSystemTray()
    {
        _trayIcon?.Show("DCLUTR — Running locally (0 KB network)");
        AppWindow.Hide();
    }

    private void RestoreFromTray()
    {
        _trayIcon?.Hide();
        AppWindow.Show();
        SystemTrayIcon.BringToFront(WindowNative.GetWindowHandle(this));
    }

    private void QuitCompletely()
    {
        _forceExit = true;
        _trayIcon?.Hide();
        Close();
    }

    private async void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_forceExit) return;

        if (_closePreference == "tray")
        {
            args.Cancel = true;
            MinimizeToSystemTray();
            return;
        }
        if (_closePreference == "exit")
        {
            return;
        }

        // Default ("ask"): prompt the user cleanly with a Remember checkbox.
        args.Cancel = true;
        if (_closeDialogOpen) return;
        _closeDialogOpen = true;
        try
        {
            var rememberCheck = new CheckBox
            {
                Content = "Remember my choice (you can change this anytime in Settings)",
                IsChecked = false,
                Margin = new Thickness(0, 8, 0, 0)
            };
            var body = new StackPanel { Spacing = 8 };
            body.Children.Add(new TextBlock
            {
                Text = "Would you like to minimize DCLUTR to the Windows System Tray or close it completely?\n\nIn the tray, DCLUTR stays 100% offline (0 KB network) and you can right-click the tray icon anytime to Quit Completely.",
                TextWrapping = TextWrapping.Wrap
            });
            body.Children.Add(rememberCheck);

            var dialog = new ContentDialog
            {
                Title = "Close DCLUTR?",
                Content = body,
                PrimaryButtonText = "Minimize to Tray",
                SecondaryButtonText = "Close Completely",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Secondary,
                XamlRoot = RootGrid.XamlRoot
            };

            var result = await dialog.ShowAsync();
            bool remember = rememberCheck.IsChecked == true;
            if (result == ContentDialogResult.Primary)
            {
                if (remember) SaveClosePreference("tray");
                MinimizeToSystemTray();
            }
            else if (result == ContentDialogResult.Secondary)
            {
                if (remember) SaveClosePreference("exit");
                QuitCompletely();
            }
        }
        finally
        {
            _closeDialogOpen = false;
        }
    }

    private void RefreshDriveHealthCard()
    {
        try
        {
            var drives = DriveInfo.GetDrives()
                .Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable) && d.TotalSize > 0)
                .Select(d =>
                {
                    ulong total = (ulong)d.TotalSize;
                    ulong free = (ulong)d.AvailableFreeSpace;
                    ulong used = total - free;
                    double pct = Math.Clamp((double)used / total * 100.0, 0, 100);
                    return new DriveHealthModel(d.Name, d.VolumeLabel, d.DriveFormat, used, free, pct);
                })
                .ToList();

            DriveHealthListView.ItemsSource = drives;

            DrivePillsPanel.Children.Clear();
            DupDrivePillsPanel.Children.Clear();
            var accentBrush = (Brush)Application.Current.Resources["DclutrAccent"];
            var accentSoftBrush = (Brush)Application.Current.Resources["DclutrAccentSoft"];
            var subtleBorder = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
            var primaryBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];

            foreach (var d in drives)
            {
                bool isActive = string.Equals(_activeScanTarget, d.RootPath, StringComparison.OrdinalIgnoreCase);
                var pillContent = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                pillContent.Children.Add(new FontIcon { Glyph = "\uEDA2", FontSize = 13 });
                pillContent.Children.Add(new TextBlock { Text = d.TabLabel, FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });

                var btn = new Button
                {
                    Content = pillContent,
                    Padding = new Thickness(12, 6, 12, 6),
                    CornerRadius = new CornerRadius(10),
                    BorderThickness = new Thickness(1),
                    BorderBrush = isActive ? accentBrush : subtleBorder,
                    Background = isActive ? accentSoftBrush : primaryBg,
                    Tag = d.RootPath
                };
                ToolTipService.SetToolTip(btn, $"{d.HeaderText} — {d.UsageText}");
                btn.Click += async (_, _) =>
                {
                    _activeScanTarget = d.RootPath;
                    HighlightActiveDrivePill();
                    SelectWorkspace("analyzer");
                    await RunScanAsync(d.RootPath);
                };
                DrivePillsPanel.Children.Add(btn);

                var dupBtn = new Button
                {
                    Content = d.RootPath.TrimEnd('\\'),
                    Padding = new Thickness(10, 5, 10, 5),
                    CornerRadius = new CornerRadius(8),
                    Tag = d.RootPath
                };
                ToolTipService.SetToolTip(dupBtn, $"Scan {d.RootPath} for duplicates ({d.UsageText})");
                dupBtn.Click += async (_, _) =>
                {
                    DupTargetBox.Text = d.RootPath;
                    await RunDuplicateScanAsync(d.RootPath);
                };
                DupDrivePillsPanel.Children.Add(dupBtn);
            }
        }
        catch
        {
            DriveHealthListView.ItemsSource = null;
        }
    }

    private void HighlightActiveDrivePill()
    {
        var accentBrush = (Brush)Application.Current.Resources["DclutrAccent"];
        var accentSoftBrush = (Brush)Application.Current.Resources["DclutrAccentSoft"];
        var subtleBorder = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
        var primaryBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];

        foreach (var child in DrivePillsPanel.Children)
        {
            if (child is Button b && b.Tag is string root)
            {
                bool active = string.Equals(_activeScanTarget, root, StringComparison.OrdinalIgnoreCase);
                b.BorderBrush = active ? accentBrush : subtleBorder;
                b.Background = active ? accentSoftBrush : primaryBg;
            }
        }
    }

    private async void OnDriveHealthCardClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is DriveHealthModel drive)
        {
            _activeScanTarget = drive.RootPath;
            HighlightActiveDrivePill();
            SelectWorkspace("analyzer");
            await RunScanAsync(drive.RootPath);
        }
    }

    private async void OnBrowseFolderClicked(object sender, RoutedEventArgs e)
    {
        string? picked = NativeFolderPicker.PickFolder(
            WindowNative.GetWindowHandle(this),
            "Choose a Drive or Folder to Analyze");
        if (!string.IsNullOrEmpty(picked))
        {
            _activeScanTarget = picked;
            HighlightActiveDrivePill();
            await RunScanAsync(picked);
        }
    }

    private void SelectWorkspace(string key)
    {
        WorkspaceAnalyzer.Visibility = key == "analyzer" ? Visibility.Visible : Visibility.Collapsed;
        WorkspaceDeclutter.Visibility = key == "declutter" ? Visibility.Visible : Visibility.Collapsed;
        WorkspaceUninstaller.Visibility = key == "uninstaller" ? Visibility.Visible : Visibility.Collapsed;
        WorkspaceDuplicates.Visibility = key == "duplicates" ? Visibility.Visible : Visibility.Collapsed;
        WorkspaceQuarantine.Visibility = key == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        WorkspaceSettings.Visibility = key == "settings" ? Visibility.Visible : Visibility.Collapsed;

        var selectedBg = (Brush)Application.Current.Resources["DclutrSurfaceSelected"];
        var accent = (Brush)Application.Current.Resources["DclutrAccent"];
        var transparent = new SolidColorBrush(Colors.Transparent);

        void StyleNav(Button btn, bool active)
        {
            btn.Background = active ? selectedBg : transparent;
            btn.BorderBrush = active ? accent : transparent;
            btn.BorderThickness = new Thickness(active ? 1 : 0);
        }

        StyleNav(NavAnalyzerBtn, key == "analyzer");
        StyleNav(NavDeclutterBtn, key == "declutter");
        StyleNav(NavUninstallerBtn, key == "uninstaller");
        StyleNav(NavDuplicatesBtn, key == "duplicates");
        StyleNav(NavQuarantineBtn, key == "quarantine");
        StyleNav(NavSettingsBtn, key == "settings");
    }

    private static void SetTabSpinner(ProgressRing ring, bool active)
    {
        ring.IsActive = active;
        ring.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnNavAnalyzer(object sender, RoutedEventArgs e) => SelectWorkspace("analyzer");
    private void OnNavDeclutter(object sender, RoutedEventArgs e) => SelectWorkspace("declutter");
    private void OnNavUninstaller(object sender, RoutedEventArgs e) => SelectWorkspace("uninstaller");
    private void OnNavDuplicates(object sender, RoutedEventArgs e) => SelectWorkspace("duplicates");
    private void OnNavQuarantine(object sender, RoutedEventArgs e)
    {
        LoadQuarantineVault();
        SelectWorkspace("quarantine");
    }
    private void OnNavSettings(object sender, RoutedEventArgs e) => SelectWorkspace("settings");

    private void OnToggleFontScale(object sender, RoutedEventArgs e)
    {
        _largeTextEnabled = !_largeTextEnabled;
        FontToggleBtn.Content = _largeTextEnabled ? "A-" : "A+";
        ApplyFontScaleDelta(RootGrid, _largeTextEnabled ? 2.0 : -2.0);
        ShowToast(
            "Text Comfort",
            _largeTextEnabled ? "Comfortable larger text mode enabled." : "Standard text size restored.",
            InfoBarSeverity.Informational);
    }

    private static void ApplyFontScaleDelta(DependencyObject root, double delta)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is TextBlock tb)
            {
                tb.FontSize = Math.Max(10, tb.FontSize + delta);
            }
            else if (child is Control ctrl && child is not FontIcon)
            {
                ctrl.FontSize = Math.Max(10, ctrl.FontSize + delta);
            }
            ApplyFontScaleDelta(child, delta);
        }
    }

    private void OnSelectLightTheme(object sender, RoutedEventArgs e) => ApplyThemeSelection("light");
    private void OnSelectDarkTheme(object sender, RoutedEventArgs e) => ApplyThemeSelection("dark");
    private void OnSelectHighContrastTheme(object sender, RoutedEventArgs e) => ApplyThemeSelection("hc");

    private void ApplyThemeSelection(string key)
    {
        _activeThemeKey = key;
        RootGrid.RequestedTheme = key == "light" ? ElementTheme.Light : ElementTheme.Dark;

        var activeBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var transparent = new SolidColorBrush(Colors.Transparent);

        ThemeLightBtn.Background = key == "light" ? activeBg : transparent;
        ThemeDarkBtn.Background = key == "dark" ? activeBg : transparent;
        ThemeHcBtn.Background = key == "hc" ? activeBg : transparent;

        if (key == "hc")
        {
            RootGrid.BorderThickness = new Thickness(2);
            RootGrid.BorderBrush = new SolidColorBrush(Colors.Yellow);
            ShowToast(
                "High-Contrast Mode",
                "High-contrast outline enabled. DCLUTR also adapts automatically to Windows Contrast Themes.",
                InfoBarSeverity.Informational);
        }
        else
        {
            RootGrid.BorderThickness = new Thickness(0);
        }
    }

    private async void OnGitHubUpdatesToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressUpdatesToggleEvent) return;
        _autoUpdateEnabled = GitHubUpdatesToggle.IsOn;
        SavePreferences();

        if (!_autoUpdateEnabled)
        {
            UpdateAvailableBtn.Visibility = Visibility.Collapsed;
            ShowToast(
                "Automatic Updates Disabled",
                "Strict 0 KB offline mode active — DCLUTR will not check GitHub for updates.",
                InfoBarSeverity.Informational);
            return;
        }

        ShowToast(
            "Checking for Updates...",
            "Checking GitHub Releases (yeekcay/DCLTR) for a newer version...",
            InfoBarSeverity.Informational);
        await CheckGitHubUpdatesAsync(showPopupIfFound: true, notifyUpToDate: true);
    }

    private async Task CheckGitHubUpdatesAsync(bool showPopupIfFound, bool notifyUpToDate = false)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("DCLUTR/0.1.0");
            using var resp = await http.GetAsync(GitHubReleasesApiUrl);
            if (!resp.IsSuccessStatusCode)
            {
                if (notifyUpToDate)
                {
                    ShowToast("Up to Date", $"Running {CurrentAppVersion} (no newer GitHub release published yet).", InfoBarSeverity.Informational);
                }
                return;
            }

            string json = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(json);
            string tag = doc.RootElement.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? "") : "";
            string url = doc.RootElement.TryGetProperty("html_url", out var urlEl) ? (urlEl.GetString() ?? _pendingUpdateUrl) : _pendingUpdateUrl;

            string installerName = string.Empty;
            string installerUrl = string.Empty;
            string checksumsUrl = string.Empty;
            if (doc.RootElement.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsEl.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out var nEl) ? (nEl.GetString() ?? "") : "";
                    string dl = asset.TryGetProperty("browser_download_url", out var dEl) ? (dEl.GetString() ?? "") : "";
                    if (!dl.StartsWith(AllowedReleaseDownloadPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (name.StartsWith("Dclutr-Setup-", StringComparison.OrdinalIgnoreCase)
                        && name.EndsWith("-win-x64.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        installerName = name;
                        installerUrl = dl;
                    }
                    else if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = dl;
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(tag) && IsNewerVersion(tag, CurrentAppVersion))
            {
                _pendingUpdateVersion = tag;
                _pendingUpdateUrl = url;
                _pendingInstallerName = installerName;
                _pendingInstallerUrl = installerUrl;
                _pendingChecksumsUrl = checksumsUrl;
                UpdateAvailableLabel.Text = $"Update {tag}";
                UpdateAvailableBtn.Visibility = Visibility.Visible;

                if (showPopupIfFound)
                {
                    await ShowUpdateAvailableDialogAsync();
                }
            }
            else if (notifyUpToDate)
            {
                UpdateAvailableBtn.Visibility = Visibility.Collapsed;
                ShowToast("You're Up to Date", $"DCLUTR {CurrentAppVersion} is the latest release.", InfoBarSeverity.Success);
            }
        }
        catch
        {
            if (notifyUpToDate)
            {
                ShowToast("Update Check Skipped", "Could not reach GitHub Releases (offline or rate-limited).", InfoBarSeverity.Informational);
            }
        }
    }

    private static bool IsNewerVersion(string candidateTag, string currentTag)
    {
        bool okA = Version.TryParse(candidateTag.TrimStart('v', 'V'), out var a);
        bool okB = Version.TryParse(currentTag.TrimStart('v', 'V'), out var b);
        if (okA && okB) return a > b;
        return !string.Equals(candidateTag, currentTag, StringComparison.OrdinalIgnoreCase);
    }

    private async void OnUpdateAvailableClicked(object sender, RoutedEventArgs e)
    {
        await ShowUpdateAvailableDialogAsync();
    }

    private async Task ShowUpdateAvailableDialogAsync()
    {
        if (RootGrid.XamlRoot is null) return;
        string targetVer = string.IsNullOrEmpty(_pendingUpdateVersion) ? "Latest" : _pendingUpdateVersion;
        bool canDirectInstall = !string.IsNullOrEmpty(_pendingInstallerUrl)
                             && !string.IsNullOrEmpty(_pendingChecksumsUrl)
                             && !_downloadingUpdate;

        var dialog = new ContentDialog
        {
            Title = $"DCLUTR {targetVer} Available",
            Content = canDirectInstall
                ? $"A newer release ({targetVer}) is available on GitHub Releases.\n\nCurrent version: {CurrentAppVersion}\nInstaller: {_pendingInstallerName}\n\nClicking 'Download & Run Installer' downloads the installer from yeekcay/DCLTR, verifies its SHA-256 checksum against SHA256SUMS.txt, and launches the upgrade wizard."
                : $"A newer release ({targetVer}) is available on GitHub Releases.\n\nCurrent version: {CurrentAppVersion}\n\nDCLUTR never silently downloads or executes updates in the background. You can review the changelog and SHA-256 checksums on GitHub.",
            PrimaryButtonText = canDirectInstall ? "Download & Run Installer" : "Open GitHub Releases",
            SecondaryButtonText = canDirectInstall ? "Open GitHub Releases" : string.Empty,
            CloseButtonText = "Remind Me Later",
            XamlRoot = RootGrid.XamlRoot
        };

        var result = await dialog.ShowAsync();
        if (canDirectInstall && result == ContentDialogResult.Primary)
        {
            await DownloadVerifyAndRunInstallerAsync();
        }
        else if ((canDirectInstall && result == ContentDialogResult.Secondary)
              || (!canDirectInstall && result == ContentDialogResult.Primary))
        {
            await Launcher.LaunchUriAsync(new Uri(_pendingUpdateUrl));
        }
    }

    private async Task DownloadVerifyAndRunInstallerAsync()
    {
        if (_downloadingUpdate
            || !_pendingInstallerUrl.StartsWith(AllowedReleaseDownloadPrefix, StringComparison.OrdinalIgnoreCase)
            || !_pendingChecksumsUrl.StartsWith(AllowedReleaseDownloadPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _downloadingUpdate = true;
        string tempDir = Path.Combine(Path.GetTempPath(), "DCLUTR-Update");
        string destPath = Path.Combine(tempDir, Path.GetFileName(_pendingInstallerName));

        try
        {
            ShowToast(
                "Downloading Update...",
                $"Downloading {_pendingInstallerName} and verifying SHA-256 checksum...",
                InfoBarSeverity.Informational);

            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"DCLUTR/{CurrentAppVersion.TrimStart('v')}");

            // 1. Download SHA256SUMS.txt and find the exact expected hash for the installer.
            string sumsText = await http.GetStringAsync(_pendingChecksumsUrl);
            string expectedHash = string.Empty;
            foreach (var rawLine in sumsText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = rawLine.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && string.Equals(parts[1].TrimStart('*'), _pendingInstallerName, StringComparison.OrdinalIgnoreCase))
                {
                    expectedHash = parts[0].Trim().ToLowerInvariant();
                    break;
                }
            }

            if (expectedHash.Length != 64)
            {
                ShowToast("Verification Aborted", "Could not find a valid SHA-256 entry in SHA256SUMS.txt. Opening GitHub Releases instead.", InfoBarSeverity.Warning);
                await Launcher.LaunchUriAsync(new Uri(_pendingUpdateUrl));
                return;
            }

            // 2. Stream installer to temp folder while computing SHA-256.
            Directory.CreateDirectory(tempDir);
            using var resp = await http.GetAsync(_pendingInstallerUrl, HttpCompletionOption.ResponseHeadersRead);
            resp.EnsureSuccessStatusCode();

            string actualHash;
            await using (var netStream = await resp.Content.ReadAsStreamAsync())
            await using (var fileStream = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 131072, useAsync: true))
            using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                byte[] buffer = new byte[131072];
                int read;
                while ((read = await netStream.ReadAsync(buffer)) > 0)
                {
                    sha.AppendData(buffer, 0, read);
                    await fileStream.WriteAsync(buffer.AsMemory(0, read));
                }
                actualHash = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            }

            // 3. Enforce exact SHA-256 match before launching.
            if (!string.Equals(actualHash, expectedHash, StringComparison.Ordinal))
            {
                try { File.Delete(destPath); } catch { }
                ShowToast("SHA-256 Verification Failed", "Downloaded installer checksum did not match SHA256SUMS.txt and was deleted.", InfoBarSeverity.Error);
                return;
            }

            ShowToast("Checksum Verified", $"Launching {_pendingInstallerName} to complete the upgrade...", InfoBarSeverity.Success);
            Process.Start(new ProcessStartInfo(destPath) { UseShellExecute = true });
            QuitCompletely();
        }
        catch (Exception ex)
        {
            try { if (File.Exists(destPath)) File.Delete(destPath); } catch { }
            ShowToast("Update Download Failed", $"Could not download update ({ex.Message}).", InfoBarSeverity.Error);
        }
        finally
        {
            _downloadingUpdate = false;
        }
    }

    private async void OnScanClicked(object sender, RoutedEventArgs e)
    {
        string target = string.IsNullOrWhiteSpace(_activeScanTarget) ? "C:\\" : _activeScanTarget;
        await RunScanAsync(target);
    }

    private void OnAnalyzerSearchChanged(object sender, TextChangedEventArgs e)
    {
        if (_core is null || !_hasCompletedScan) return;
        string q = AnalyzerSearchBox.Text.Trim();
        if (string.IsNullOrEmpty(q))
        {
            RenderCurrentFolder();
            return;
        }

        var hits = _core.SearchFuzzy(q, _rootAllocatedBytes, 120);
        FolderListView.ItemsSource = hits;
        FolderListHeaderText.Text = $"FUZZY SEARCH RESULTS ({hits.Count} matches for \"{q}\")";
    }

    private async Task RunScanAsync(string target)
    {
        if (_core is null || string.IsNullOrEmpty(target)) return;

        _activeScanTarget = target;
        HighlightActiveDrivePill();
        CurrentPathText.Text = target;
        ScanProgressBar.Visibility = Visibility.Visible;
        SetTabSpinner(NavAnalyzerSpinner, true);
        ScanStatsText.Text = $"Scanning {target} via Rust engine...";

        var result = await Task.Run(() =>
        {
            bool ok = _core.Scan(target, 0, out var summary);
            return (ok, summary);
        });

        ScanProgressBar.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavAnalyzerSpinner, false);
        if (!result.ok)
        {
            ScanStatsText.Text = "Scan failed";
            ShowToast("Scan Failed", $"Could not scan '{target}'.", InfoBarSeverity.Error);
            return;
        }

        _hasCompletedScan = true;
        RescanLabel.Text = "Re-scan";
        _navHistory.Clear();
        _deletedNodeIds.Clear();
        _currentNodeId = 0;
        _visualRootNodeId = 0;
        _selectedBreakdownNodeId = null;
        _rootAllocatedBytes = result.summary.AllocatedBytes;
        _currentFolderAllocatedBytes = result.summary.AllocatedBytes;
        BackFolderBtn.IsEnabled = false;
        AnalyzerSearchBox.Text = string.Empty;
        string engineLabel = result.summary.EngineMode == 1 ? "Direct NTFS $MFT" : "Win32 Parallel";
        ScanStatsText.Text = $"{result.summary.NodeCount:N0} nodes in {result.summary.ElapsedMs:0.1} ms • {engineLabel}";

        RenderCurrentFolder(updateVisuals: true);
        ShowToast(
            $"Scan Complete ({engineLabel})",
            $"Scanned {result.summary.FileCount:N0} files ({DclutrCoreService.FormatBytes(result.summary.AllocatedBytes)}) in {result.summary.ElapsedMs:0.1} ms.",
            InfoBarSeverity.Success);
    }

    private void RenderCurrentFolder(bool updateVisuals = true)
    {
        if (_core is null) return;
        string path = _core.GetFullPath(_currentNodeId);
        CurrentPathText.Text = string.IsNullOrEmpty(path) ? _activeScanTarget : path;
        FolderListHeaderText.Text = "FOLDERS & ITEMS (Sorted Largest First)";
        var children = _core.GetChildren(_currentNodeId, _currentFolderAllocatedBytes, 150)
            .Where(c => !_deletedNodeIds.Contains(c.NodeId))
            .ToList();
        FolderListView.ItemsSource = children;

        if (updateVisuals)
        {
            _visualRootNodeId = _currentNodeId;
            _selectedBreakdownNodeId = null;
            StrataSummaryText.Text = $"{DclutrCoreService.FormatBytes(_currentFolderAllocatedBytes)} • {children.Count} visible items";
            RenderStrataRibbon(children);
            RenderVisualBreakdownCards(children);
        }
    }

    private void RenderStrataRibbon(List<ChildItemModel> items)
    {
        StrataRibbonGrid.Children.Clear();
        StrataRibbonGrid.ColumnDefinitions.Clear();
        var top = items.Where(i => i.SharePercent >= 1.2).Take(10).ToList();
        if (top.Count == 0) return;

        for (int i = 0; i < top.Count; i++)
        {
            var item = top[i];
            StrataRibbonGrid.ColumnDefinitions.Add(new ColumnDefinition
            {
                Width = new GridLength(Math.Max(1.0, item.SharePercent), GridUnitType.Star)
            });
            var seg = new Border
            {
                CornerRadius = new CornerRadius(6),
                Margin = new Thickness(1, 0, 1, 0),
                Background = new SolidColorBrush(StrataColors[i % StrataColors.Length])
            };
            ToolTipService.SetToolTip(seg, $"{item.Name} — {item.SizeDisplay} ({item.ShareDisplay})");
            seg.Tapped += (_, _) =>
            {
                if (item.IsDir)
                {
                    DrillIntoItem(item);
                }
                else
                {
                    FolderListView.SelectedItem = item;
                }
            };
            Grid.SetColumn(seg, i);
            StrataRibbonGrid.Children.Add(seg);
        }
    }

    private void RenderVisualBreakdownCards(List<ChildItemModel> items)
    {
        VisualBreakdownGrid.Children.Clear();
        VisualBreakdownGrid.ColumnDefinitions.Clear();
        VisualBreakdownGrid.RowDefinitions.Clear();

        var top = items.Take(4).ToList();
        if (top.Count == 0) return;

        var surfaceBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var borderBrush = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
        var mutedBrush = (Brush)Application.Current.Resources["DclutrTextMuted"];

        for (int i = 0; i < top.Count; i++)
        {
            VisualBreakdownGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var item = top[i];
            var accentColor = StrataColors[i % StrataColors.Length];

            var stack = new StackPanel { Spacing = 6 };
            stack.Children.Add(new Border
            {
                Height = 4,
                CornerRadius = new CornerRadius(2),
                Background = new SolidColorBrush(accentColor)
            });
            stack.Children.Add(new TextBlock
            {
                Text = item.Name,
                FontSize = 13,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            });

            var statsRow = new Grid();
            statsRow.Children.Add(new TextBlock
            {
                Text = item.SizeDisplay,
                FontSize = 12,
                FontWeight = Microsoft.UI.Text.FontWeights.Bold
            });
            statsRow.Children.Add(new TextBlock
            {
                Text = item.ShareDisplay,
                FontSize = 11,
                Foreground = mutedBrush,
                HorizontalAlignment = HorizontalAlignment.Right
            });
            stack.Children.Add(statsRow);

            stack.Children.Add(new ProgressBar
            {
                Minimum = 0,
                Maximum = 100,
                Value = item.SharePercent,
                Height = 4,
                Foreground = new SolidColorBrush(accentColor)
            });

            var card = new Border
            {
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(12, 10, 12, 10),
                Background = surfaceBg,
                BorderThickness = new Thickness(_selectedBreakdownNodeId == item.NodeId ? 2 : 1),
                BorderBrush = _selectedBreakdownNodeId == item.NodeId
                    ? new SolidColorBrush(accentColor)
                    : borderBrush,
                Tag = item.NodeId,
                Child = stack
            };
            ToolTipService.SetToolTip(card, item.IsDir ? $"Click to browse inside {item.Name}" : $"{item.Name} ({item.SizeDisplay})");
            card.Tapped += (_, _) =>
            {
                if (item.IsDir)
                {
                    BrowseFromBreakdownCard(item, accentColor);
                }
                else
                {
                    FolderListView.SelectedItem = item;
                }
            };
            Grid.SetColumn(card, i);
            VisualBreakdownGrid.Children.Add(card);
        }
    }

    private void BrowseFromBreakdownCard(ChildItemModel item, Color accentColor)
    {
        if (!item.IsDir) return;
        // Keep Visual Breakdown anchored on `_visualRootNodeId`, and show `item`'s contents
        // in Folders & Items below. Highlight the selected breakdown card.
        if (_currentNodeId == _visualRootNodeId)
        {
            _navHistory.Push(_visualRootNodeId);
        }
        _selectedBreakdownNodeId = item.NodeId;
        _currentNodeId = item.NodeId;
        _currentFolderAllocatedBytes = item.AllocatedBytes;
        BackFolderBtn.IsEnabled = _navHistory.Count > 0;
        AnalyzerSearchBox.Text = string.Empty;

        var defaultBorder = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
        foreach (var child in VisualBreakdownGrid.Children)
        {
            if (child is Border b && b.Tag is uint nid)
            {
                bool active = nid == item.NodeId;
                b.BorderThickness = new Thickness(active ? 2 : 1);
                b.BorderBrush = active ? new SolidColorBrush(accentColor) : defaultBorder;
            }
        }

        RenderCurrentFolder(updateVisuals: false);
    }

    private void DrillIntoItem(ChildItemModel item)
    {
        if (!item.IsDir) return;
        _navHistory.Push(_currentNodeId);
        _currentNodeId = item.NodeId;
        _currentFolderAllocatedBytes = item.AllocatedBytes;
        BackFolderBtn.IsEnabled = true;
        AnalyzerSearchBox.Text = string.Empty;
        RenderCurrentFolder(updateVisuals: true);
    }

    private void OnFolderItemSelected(object sender, SelectionChangedEventArgs e)
    {
        if (_core is null) return;
        _selectedChild = FolderListView.SelectedItem as ChildItemModel;
        if (_selectedChild is null) return;

        string fullPath = _core.GetFullPath(_selectedChild.NodeId);
        InspectorNameText.Text = _selectedChild.Name;
        InspectorSizeText.Text = $"{_selectedChild.SizeDisplay} ({_selectedChild.ShareDisplay})";
        InspectorPathText.Text = fullPath;
        InspectorTypeText.Text = _selectedChild.IsDir
            ? $"Folder ({_selectedChild.DescendantFiles:N0} files)"
            : _core.InspectLabel(fullPath, _selectedChild.IsCloudPlaceholder);

        InspectorExplorerBtn.IsEnabled = !string.IsNullOrEmpty(fullPath);
        InspectorRecycleBtn.IsEnabled = !_selectedChild.IsProtected;
        InspectorQuarantineBtn.IsEnabled = !_selectedChild.IsProtected;
        InspectorPermDeleteBtn.IsEnabled = !_selectedChild.IsProtected;
        InspectorSafetyNote.Text = _selectedChild.IsProtected
            ? "Protected OS location — recycling and permanent deletion are unconditionally blocked by dclutr-safety."
            : "Recycle Bin & Quarantine are reversible; Permanently Delete frees space immediately.";
    }

    private void OnFolderItemDoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (_selectedChild is null || !_selectedChild.IsDir) return;
        DrillIntoItem(_selectedChild);
    }

    private void OnNavigateUp(object sender, RoutedEventArgs e)
    {
        if (_navHistory.Count == 0 || _core is null) return;
        _currentNodeId = _navHistory.Pop();
        BackFolderBtn.IsEnabled = _navHistory.Count > 0;
        RenderCurrentFolder(updateVisuals: true);
    }

    private void OnOpenInExplorer(object sender, RoutedEventArgs e)
    {
        if (_core is null || _selectedChild is null) return;
        string path = _core.GetFullPath(_selectedChild.NodeId);
        if (!string.IsNullOrEmpty(path))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
    }

    private async void OnRecycleSelected(object sender, RoutedEventArgs e)
    {
        if (_core is null || _selectedChild is null || _selectedChild.IsProtected) return;
        var targetItem = _selectedChild;
        string path = _core.GetFullPath(targetItem.NodeId);
        var dialog = new ContentDialog
        {
            Title = "Send to Recycle Bin?",
            Content = $"Move \"{targetItem.Name}\" ({targetItem.SizeDisplay}) to Windows Recycle Bin?\n\nLocation: {path}\n\n100% reversible.",
            PrimaryButtonText = "Send to Recycle Bin",
            CloseButtonText = "Cancel",
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        ScanProgressBar.Visibility = Visibility.Visible;
        bool ok = await Task.Run(() => _core.RecyclePath(path));
        ScanProgressBar.Visibility = Visibility.Collapsed;

        if (ok)
        {
            MarkSpaceAnalyzerNodeRemoved(targetItem);
            ShowToast("Recycled", $"Moved {targetItem.Name} to Windows Recycle Bin.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Recycle Blocked", $"Could not recycle \"{targetItem.Name}\" (protected, missing, or locked in use).", InfoBarSeverity.Warning);
        }
    }

    private async void OnQuarantineSelected(object sender, RoutedEventArgs e)
    {
        if (_core is null || _selectedChild is null || _selectedChild.IsProtected) return;
        var targetItem = _selectedChild;
        string path = _core.GetFullPath(targetItem.NodeId);
        var dialog = new ContentDialog
        {
            Title = "Move to 14-Day Quarantine Vault?",
            Content = $"Move \"{targetItem.Name}\" ({targetItem.SizeDisplay}) into DCLUTR's local Quarantine Vault?\n\nLocation: {path}\n\nYou can restore it in one click from the Quarantine tab.",
            PrimaryButtonText = "Quarantine",
            CloseButtonText = "Cancel",
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        ScanProgressBar.Visibility = Visibility.Visible;
        bool ok = await Task.Run(() => _core.QuarantinePath(path, "user.manual", "Staged from Space Analyzer", 14, 100UL * 1024 * 1024 * 1024));
        ScanProgressBar.Visibility = Visibility.Collapsed;

        if (ok)
        {
            MarkSpaceAnalyzerNodeRemoved(targetItem);
            LoadQuarantineVault();
            ShowToast("Quarantined", $"Moved {targetItem.Name} to 14-Day Quarantine Vault.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Quarantine Failed", $"Could not quarantine \"{targetItem.Name}\" (protected, symlink, locked, or cross-drive quota).", InfoBarSeverity.Warning);
        }
    }

    private async void OnPermanentDeleteSelected(object sender, RoutedEventArgs e)
    {
        if (_core is null || _selectedChild is null || _selectedChild.IsProtected) return;
        var targetItem = _selectedChild;
        string path = _core.GetFullPath(targetItem.NodeId);
        var dialog = new ContentDialog
        {
            Title = "⚠ Permanently delete this item?",
            Content =
                $"Are you sure you want to permanently delete \"{targetItem.Name}\" ({targetItem.SizeDisplay})?\n\n" +
                $"Location: {path}\n\n" +
                "This item will NOT go to the Windows Recycle Bin and CANNOT be undone. Disk space will be freed immediately.",
            PrimaryButtonText = "Permanently Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        ScanProgressBar.Visibility = Visibility.Visible;
        bool ok = await Task.Run(() => _core.PermanentDeletePath(path));
        ScanProgressBar.Visibility = Visibility.Collapsed;

        if (ok)
        {
            MarkSpaceAnalyzerNodeRemoved(targetItem);
            ShowToast("Permanently Deleted", $"Freed {targetItem.SizeDisplay} by permanently deleting {targetItem.Name}.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Delete Blocked", $"Could not permanently delete \"{targetItem.Name}\" (protected OS path, symlink, or file in use).", InfoBarSeverity.Warning);
        }
    }

    private void MarkSpaceAnalyzerNodeRemoved(ChildItemModel removed)
    {
        _deletedNodeIds.Add(removed.NodeId);
        _selectedChild = null;
        InspectorNameText.Text = "Select an item";
        InspectorTypeText.Text = "Item removed";
        InspectorSizeText.Text = "—";
        InspectorPathText.Text = string.Empty;
        InspectorExplorerBtn.IsEnabled = false;
        InspectorRecycleBtn.IsEnabled = false;
        InspectorQuarantineBtn.IsEnabled = false;
        InspectorPermDeleteBtn.IsEnabled = false;
        RenderCurrentFolder(updateVisuals: _currentNodeId == _visualRootNodeId);
        RefreshDriveHealthCard();
    }

    private async void OnDeclutterScopeSystemDrive(object sender, RoutedEventArgs e)
    {
        _declutterAllDrives = false;
        UpdateDeclutterScopeUi();
        await RunPcClutterScanAsync();
    }

    private async void OnDeclutterScopeAllDrives(object sender, RoutedEventArgs e)
    {
        _declutterAllDrives = true;
        UpdateDeclutterScopeUi();
        await RunPcClutterScanAsync();
    }

    private void UpdateDeclutterScopeUi()
    {
        var activeBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var transparent = new SolidColorBrush(Colors.Transparent);
        DeclutterScopeCBtn.Background = !_declutterAllDrives ? activeBg : transparent;
        DeclutterScopeAllBtn.Background = _declutterAllDrives ? activeBg : transparent;
        DeclutterScopeDesc.Text = _declutterAllDrives
            ? "Scanning Recycle Bin (all drives), C:\\Windows\\Temp, User Temp, Browser Caches, Downloads, plus stale dev caches & temp folders on D:, E:, ..."
            : "Checks Windows Recycle Bin (all drives), C:\\Windows\\Temp, User Temp, Browser Caches, Crash Dumps, and Large Downloads.";
    }

    private async void OnScanPcClutterClicked(object sender, RoutedEventArgs e)
    {
        await RunPcClutterScanAsync();
    }

    private async Task RunPcClutterScanAsync()
    {
        if (_core is null) return;
        bool includeOtherDrives = _declutterAllDrives;
        DeclutterProgressBar.Visibility = Visibility.Visible;
        SetTabSpinner(NavDeclutterSpinner, true);
        DeclutterHeroText.Text = includeOtherDrives
            ? "Scanning all drives for safe clutter..."
            : "Scanning system drive (C:) for safe clutter...";
        await Task.Run(() => _core.ScanPcClutter(includeOtherDrives));
        DeclutterProgressBar.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavDeclutterSpinner, false);
        LoadCleanupCandidates();
    }

    private void OnSelectSafeDeclutter(object sender, RoutedEventArgs e)
    {
        DeclutterListView.SelectedItems.Clear();
        if (DeclutterListView.ItemsSource is IEnumerable<CleanupItemModel> items)
        {
            foreach (var item in items)
            {
                if (item.RiskTier == "Safe")
                {
                    DeclutterListView.SelectedItems.Add(item);
                }
            }
        }
        UpdateDeclutterSelectionSummary();
    }

    private void OnDeselectAllDeclutter(object sender, RoutedEventArgs e)
    {
        DeclutterListView.SelectedItems.Clear();
        UpdateDeclutterSelectionSummary();
    }

    private void OnDeclutterSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        UpdateDeclutterSelectionSummary();

    private void UpdateDeclutterSelectionSummary()
    {
        int count = DeclutterListView.SelectedItems.Count;
        ulong total = 0;
        foreach (var obj in DeclutterListView.SelectedItems)
        {
            if (obj is CleanupItemModel m) total += m.Bytes;
        }
        DeclutterSelectedText.Text = $"Selected: {count} item{(count == 1 ? "" : "s")} ({DclutrCoreService.FormatBytes(total)})";
        DeclutterRecycleBtn.IsEnabled = count > 0;
        DeclutterQuarantineBtn.IsEnabled = count > 0;
        DeclutterPermDeleteBtn.IsEnabled = count > 0;
    }

    private async void OnCleanSelectedRecycle(object sender, RoutedEventArgs e) =>
        await CleanSelectedDeclutterAsync("recycle");

    private async void OnCleanSelectedQuarantine(object sender, RoutedEventArgs e) =>
        await CleanSelectedDeclutterAsync("quarantine");

    private async void OnCleanSelectedPermanentDelete(object sender, RoutedEventArgs e) =>
        await CleanSelectedDeclutterAsync("delete");

    private async Task CleanSelectedDeclutterAsync(string mode)
    {
        if (_core is null || DeclutterListView.SelectedItems.Count == 0) return;
        var selected = DeclutterListView.SelectedItems.OfType<CleanupItemModel>().ToList();
        ulong totalBytes = 0;
        foreach (var s in selected) totalBytes += s.Bytes;

        const string recycleBinVirtualPath = "Windows Recycle Bin (All Drives)";
        bool includesRecycleBin = selected.Any(s => s.Path == recycleBinVirtualPath);

        string dest = mode switch
        {
            "delete" => "Permanent Delete",
            "quarantine" => "14-Day Quarantine Vault",
            _ => "Windows Recycle Bin"
        };
        string title = mode == "delete"
            ? $"⚠ Permanently delete {selected.Count} clutter item(s) ({DclutrCoreService.FormatBytes(totalBytes)})?"
            : $"Reclaim {DclutrCoreService.FormatBytes(totalBytes)}?";
        string content = mode == "delete"
            ? $"Permanently delete {selected.Count} selected clutter item(s)?\n\nThese items will NOT go to the Recycle Bin and CANNOT be undone. Disk space will be freed immediately (protected OS paths remain blocked)."
            : $"Clean {selected.Count} selected clutter item(s) ({dest})?" + (includesRecycleBin
                ? "\n\nNote: Emptying Windows Recycle Bin across all drives frees space immediately."
                : "\n\n100% reversible and logged locally.");
        string primaryBtn = mode == "delete" ? "Permanently Delete" : "Clean Selected";

        var dialog = new ContentDialog
        {
            Title = title,
            Content = content,
            PrimaryButtonText = primaryBtn,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        DeclutterProgressBar.Visibility = Visibility.Visible;
        SetTabSpinner(NavDeclutterSpinner, true);
        DeclutterRecycleBtn.IsEnabled = false;
        DeclutterQuarantineBtn.IsEnabled = false;
        DeclutterPermDeleteBtn.IsEnabled = false;
        DeclutterHeroText.Text = $"Cleaning {selected.Count} selected item(s)...";

        int succeeded = await RunDeclutterBatchAsync(selected, mode, recycleBinVirtualPath);

        // Check Windows Restart Manager for any running apps still locking files in cleaned folders.
        var lockingApps = await Task.Run(() =>
        {
            var map = new Dictionary<int, LockingAppModel>();
            foreach (var item in selected)
            {
                if (item.Path == recycleBinVirtualPath || !Directory.Exists(item.Path)) continue;
                foreach (var app in _core.FindLockingApps(item.Path))
                {
                    map.TryAdd(app.Pid, app);
                }
            }
            return map.Values.ToList();
        });

        var closableApps = lockingApps.Where(a => a.Closable).ToList();
        var systemLocks = lockingApps.Where(a => !a.Closable).Select(a => a.AppName).Distinct().ToList();

        if (closableApps.Count > 0)
        {
            var uniqueNames = closableApps.Select(a => a.AppName).Distinct().OrderBy(n => n).ToList();
            string appListText = string.Join("\n", uniqueNames.Select(n => $"• {n}"));
            string sysNote = systemLocks.Count > 0
                ? $"\n\n(Windows system services also holding files: {string.Join(", ", systemLocks.Take(3))} — these will stay untouched.)"
                : string.Empty;

            var lockDialog = new ContentDialog
            {
                Title = "Some files are in use by running apps",
                Content =
                    $"The following app(s) are currently holding files open in the selected folders:\n\n{appListText}\n\n" +
                    $"Close these app(s) and retry cleaning?{sysNote}",
                PrimaryButtonText = "Close Apps & Retry",
                CloseButtonText = "Skip Locked Files",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = RootGrid.XamlRoot
            };

            if (await lockDialog.ShowAsync() == ContentDialogResult.Primary)
            {
                DeclutterHeroText.Text = "Closing locking apps and retrying cleanup...";
                await Task.Run(() =>
                {
                    foreach (var app in closableApps)
                    {
                        try
                        {
                            using var p = Process.GetProcessById(app.Pid);
                            if (!p.HasExited)
                            {
                                _ = p.CloseMainWindow();
                                if (!p.WaitForExit(1500))
                                {
                                    p.Kill(entireProcessTree: true);
                                    p.WaitForExit(1500);
                                }
                            }
                        }
                        catch { }
                    }
                    Thread.Sleep(400);
                });
                succeeded = await RunDeclutterBatchAsync(selected, mode, recycleBinVirtualPath);
            }
        }

        await RunPcClutterScanAsync();
        LoadQuarantineVault();
        RefreshDriveHealthCard();

        string toastDetail = systemLocks.Count > 0
            ? $"Cleaned {succeeded}/{selected.Count} item(s) via {dest}. Remaining files are locked by Windows services ({string.Join(", ", systemLocks.Take(3))})."
            : $"Cleaned {succeeded}/{selected.Count} item(s) via {dest}.";
        ShowToast("Smart Declutter Complete", toastDetail, InfoBarSeverity.Success);
    }

    private Task<int> RunDeclutterBatchAsync(List<CleanupItemModel> selected, string mode, string recycleBinVirtualPath)
    {
        return Task.Run(() =>
        {
            if (_core is null) return 0;
            int okCount = 0;
            foreach (var item in selected)
            {
                bool ok = item.Path == recycleBinVirtualPath
                    ? _core.EmptyRecycleBin()
                    : mode switch
                    {
                        "delete" => _core.PermanentDeletePath(item.Path),
                        "quarantine" => _core.QuarantinePath(item.Path, "smart.declutter", item.Summary, 14, 100UL * 1024 * 1024 * 1024),
                        _ => _core.RecyclePath(item.Path)
                    };
                if (ok) okCount++;
            }
            return okCount;
        });
    }

    private void LoadCleanupCandidates()
    {
        if (_core is null) return;
        var items = _core.LoadCleanupCandidates();
        DeclutterListView.ItemsSource = items;
        ulong total = 0;
        foreach (var item in items) total += item.Bytes;
        NavDeclutterBadge.Text = DclutrCoreService.FormatBytes(total);
        DeclutterHeroText.Text = items.Count > 0
            ? $"{DclutrCoreService.FormatBytes(total)} ready to reclaim safely ({items.Count} items)"
            : "Your PC looks clean — no major clutter found";
        UpdateDeclutterSelectionSummary();
    }

    private void LoadInstalledApps()
    {
        if (_core is null) return;
        _allApps = _core.LoadInstalledApps();
        NavAppsBadge.Text = _allApps.Count.ToString();
        UpdateAppFilterPills();
        ApplyAppFilter();
    }

    private void OnRefreshApps(object sender, RoutedEventArgs e) => LoadInstalledApps();
    private void OnAppSearchChanged(object sender, TextChangedEventArgs e) => ApplyAppFilter();
    private void OnAppSortChanged(object sender, SelectionChangedEventArgs e) => ApplyAppFilter();

    private void OnAppFilterAll(object sender, RoutedEventArgs e) { _appFilterMode = "all"; UpdateAppFilterPills(); ApplyAppFilter(); }
    private void OnAppFilterLarge(object sender, RoutedEventArgs e) { _appFilterMode = "large"; UpdateAppFilterPills(); ApplyAppFilter(); }
    private void OnAppFilterProtected(object sender, RoutedEventArgs e) { _appFilterMode = "protected"; UpdateAppFilterPills(); ApplyAppFilter(); }

    private void UpdateAppFilterPills()
    {
        if (AppFilterAllBtn is null) return;
        var accentSoft = (Brush)Application.Current.Resources["DclutrAccentSoft"];
        var accent = (Brush)Application.Current.Resources["DclutrAccent"];
        var surface = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var subtle = (Brush)Application.Current.Resources["DclutrBorderSubtle"];

        void StylePill(Button b, bool active)
        {
            b.Background = active ? accentSoft : surface;
            b.BorderBrush = active ? accent : subtle;
        }

        StylePill(AppFilterAllBtn, _appFilterMode == "all");
        StylePill(AppFilterLargeBtn, _appFilterMode == "large");
        StylePill(AppFilterProtectedBtn, _appFilterMode == "protected");
    }

    private void ApplyAppFilter()
    {
        if (AppsListView is null) return;
        string q = AppSearchBox?.Text.Trim() ?? string.Empty;
        IEnumerable<AppItemModel> filtered = _allApps;

        if (!string.IsNullOrEmpty(q))
        {
            filtered = filtered.Where(a => a.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                                        || a.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        if (_appFilterMode == "large")
        {
            filtered = filtered.Where(a => a.SizeBytes >= 100UL * 1024 * 1024);
        }
        else if (_appFilterMode == "protected")
        {
            filtered = filtered.Where(a => a.Protected);
        }

        bool sortByName = AppSortCombo?.SelectedIndex == 1;
        filtered = sortByName
            ? filtered.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            : filtered.OrderByDescending(a => a.SizeBytes).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase);

        AppsListView.ItemsSource = filtered.ToList();
    }

    private void OnAppSelected(object sender, SelectionChangedEventArgs e)
    {
        _selectedApp = AppsListView.SelectedItem as AppItemModel;
        if (_selectedApp is null)
        {
            CleanUninstallBtn.IsEnabled = false;
            return;
        }

        AppDetailAvatarBorder.Background = _selectedApp.AvatarBrush;
        AppDetailInitials.Text = _selectedApp.Initials;
        if (_selectedApp.AppIcon is not null)
        {
            AppDetailIconImage.Source = _selectedApp.AppIcon;
            AppDetailIconBorder.Visibility = Visibility.Visible;
            AppDetailAvatarBorder.Visibility = Visibility.Collapsed;
        }
        else
        {
            AppDetailIconBorder.Visibility = Visibility.Collapsed;
            AppDetailAvatarBorder.Visibility = Visibility.Visible;
        }
        AppDetailName.Text = _selectedApp.Name;
        AppDetailPublisher.Text = $"{_selectedApp.Publisher} • {_selectedApp.BadgeText}";
        AppDetailTotalSize.Text = _selectedApp.SizeDisplay;
        AppDetailLocation.Text = string.IsNullOrEmpty(_selectedApp.InstallLocation)
            ? "Install location not reported in registry"
            : _selectedApp.InstallLocation;

        _selectedAppDataLeftover = FindMatchingAppDataFolder(_selectedApp.Name);
        AppDetailAppData.Text = string.IsNullOrEmpty(_selectedAppDataLeftover)
            ? "No matching user AppData folder detected"
            : _selectedAppDataLeftover;
        FootprintAppDataCheck.IsEnabled = !string.IsNullOrEmpty(_selectedAppDataLeftover);
        FootprintAppDataCheck.IsChecked = !string.IsNullOrEmpty(_selectedAppDataLeftover);

        AppDetailReason.Text = _selectedApp.Protected
            ? "Protected Windows system component — uninstalling is disabled to keep your OS safe."
            : !string.IsNullOrEmpty(_selectedApp.UninstallCommand)
                ? "Verified Windows Registry uninstall entry. Native uninstaller will run first, followed by safe leftover quarantine."
                : "Registered Windows application. Clicking Clean Uninstall opens Windows Installed Apps for safe removal.";

        CleanUninstallBtn.IsEnabled = !_selectedApp.Protected;
        CleanUninstallBtn.Content = _selectedApp.Protected
            ? "Protected OS Component"
            : $"Clean Uninstall ({_selectedApp.SizeDisplay})";
    }

    private static string FindMatchingAppDataFolder(string appName)
    {
        string clean = appName.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (clean.Length < 3) return string.Empty;
        foreach (var root in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        })
        {
            string candidate = Path.Combine(root, clean);
            if (Directory.Exists(candidate)) return candidate;
        }
        return string.Empty;
    }

    private async void OnCleanUninstallClicked(object sender, RoutedEventArgs e)
    {
        if (_core is null || _selectedApp is null || _selectedApp.Protected) return;

        bool sweepAppData = FootprintAppDataCheck.IsChecked == true && !string.IsNullOrEmpty(_selectedAppDataLeftover);
        string extra = sweepAppData
            ? $"\n\nSelected AppData leftover will be moved to 14-Day Quarantine:\n{_selectedAppDataLeftover}"
            : string.Empty;

        var dialog = new ContentDialog
        {
            Title = $"Clean Uninstall {_selectedApp.Name}?",
            Content = $"DCLUTR will launch the native Windows uninstaller for \"{_selectedApp.Name}\".{extra}",
            PrimaryButtonText = "Clean Uninstall",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        try
        {
            if (!string.IsNullOrWhiteSpace(_selectedApp.UninstallCommand))
            {
                Process.Start(new ProcessStartInfo("cmd.exe", $"/c {_selectedApp.UninstallCommand}") { UseShellExecute = true });
            }
            else
            {
                await Launcher.LaunchUriAsync(new Uri("ms-settings:appsfeatures"));
            }

            if (sweepAppData)
            {
                _core.QuarantinePath(_selectedAppDataLeftover, "uninstaller.leftover", $"AppData leftover for {_selectedApp.Name}", 14, 100UL * 1024 * 1024 * 1024);
                LoadQuarantineVault();
            }

            ShowToast("Clean Uninstall Started", $"Launched native uninstaller for {_selectedApp.Name}.", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowToast("Uninstall Launch Failed", ex.Message, InfoBarSeverity.Warning);
        }
    }

    private async void OnBrowseDupFolderClicked(object sender, RoutedEventArgs e)
    {
        string? picked = NativeFolderPicker.PickFolder(
            WindowNative.GetWindowHandle(this),
            "Choose a Drive or Folder to Scan for Duplicates");
        if (!string.IsNullOrEmpty(picked))
        {
            DupTargetBox.Text = picked;
            await RunDuplicateScanAsync(picked);
        }
    }

    private async void OnScanDuplicates(object sender, RoutedEventArgs e)
    {
        await RunDuplicateScanAsync(DupTargetBox.Text.Trim());
    }

    private async Task RunDuplicateScanAsync(string target)
    {
        if (_core is null || string.IsNullOrEmpty(target)) return;
        DupProgressBar.Visibility = Visibility.Visible;
        SetTabSpinner(NavDuplicatesSpinner, true);
        bool isDriveRoot = target.Length <= 3 && target.EndsWith(":\\", StringComparison.Ordinal);
        ulong minFileBytes = isDriveRoot ? 1024UL * 1024UL : 64UL * 1024UL;
        string floorLabel = isDriveRoot ? "≥ 1 MB (system dirs skipped)" : "≥ 64 KB";
        DuplicatesResultText.Text = $"Scanning '{target}' ({floorLabel}) via multi-threaded SHA-256...";

        bool reuseActiveTree = _hasCompletedScan
            && string.Equals(_activeScanTarget.TrimEnd('\\'), target.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

        var groups = await Task.Run(() =>
        {
            if (!reuseActiveTree && !_core.Scan(target, 0, out _))
            {
                return (ok: false, list: new List<DuplicateGroupModel>());
            }
            var list = _core.ScanDuplicates(minFileBytes, 150);
            return (ok: true, list);
        });

        DupProgressBar.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavDuplicatesSpinner, false);
        if (!groups.ok)
        {
            DuplicatesResultText.Text = $"Could not scan '{target}'.";
            ShowToast("Duplicate Scan Failed", $"Unable to scan '{target}'.", InfoBarSeverity.Error);
            return;
        }

        _currentDuplicateGroups = groups.list;
        BindDuplicateGroups(target, floorLabel);
    }

    private void BindDuplicateGroups(string target, string floorLabel)
    {
        DuplicatesListView.ItemsSource = _currentDuplicateGroups;
        ulong totalReclaim = 0;
        foreach (var g in _currentDuplicateGroups) totalReclaim += g.ReclaimableBytes;
        NavDuplicatesBadge.Text = totalReclaim > 0 ? DclutrCoreService.FormatBytes(totalReclaim) : "0 B";
        bool hasGroups = _currentDuplicateGroups.Count > 0;
        DupResultsHeader.Visibility = hasGroups ? Visibility.Visible : Visibility.Collapsed;
        DupBulkActionBar.Visibility = hasGroups ? Visibility.Visible : Visibility.Collapsed;
        DupResultsHeaderLabel.Text = $"VERIFIED DUPLICATE GROUPS ({_currentDuplicateGroups.Count} groups • {DclutrCoreService.FormatBytes(totalReclaim)} reclaimable)";
        DuplicatesResultText.Text = hasGroups
            ? $"Found {_currentDuplicateGroups.Count} verified duplicate group(s) ({floorLabel}) — {DclutrCoreService.FormatBytes(totalReclaim)} reclaimable."
            : $"No duplicate files ({floorLabel}) found in '{target}'.";
        UpdateDuplicateSelectionSummary();
    }

    private void OnDuplicateCheckClicked(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox cb || cb.Tag is not string dupPath) return;
        bool isChecked = cb.IsChecked == true;
        for (int i = 0; i < _currentDuplicateGroups.Count; i++)
        {
            if (string.Equals(_currentDuplicateGroups[i].DuplicatePath, dupPath, StringComparison.OrdinalIgnoreCase))
            {
                _currentDuplicateGroups[i] = _currentDuplicateGroups[i] with { IsSelected = isChecked };
                break;
            }
        }
        UpdateDuplicateSelectionSummary();
    }

    private void OnSelectAllDuplicates(object sender, RoutedEventArgs e)
    {
        _currentDuplicateGroups = _currentDuplicateGroups.Select(g => g with { IsSelected = true }).ToList();
        DuplicatesListView.ItemsSource = _currentDuplicateGroups;
        UpdateDuplicateSelectionSummary();
    }

    private void OnClearAllDuplicates(object sender, RoutedEventArgs e)
    {
        _currentDuplicateGroups = _currentDuplicateGroups.Select(g => g with { IsSelected = false }).ToList();
        DuplicatesListView.ItemsSource = _currentDuplicateGroups;
        UpdateDuplicateSelectionSummary();
    }

    private void UpdateDuplicateSelectionSummary()
    {
        int count = 0;
        ulong total = 0;
        foreach (var g in _currentDuplicateGroups)
        {
            if (g.IsSelected)
            {
                count++;
                total += g.ReclaimableBytes;
            }
        }
        DupSelectedText.Text = $"Selected: {count} duplicate{(count == 1 ? "" : "s")} ({DclutrCoreService.FormatBytes(total)})";
        DupBulkRecycleBtn.IsEnabled = count > 0;
        DupBulkQuarantineBtn.IsEnabled = count > 0;
        DupBulkDeleteBtn.IsEnabled = count > 0;
    }

    private async void OnBulkRecycleDuplicates(object sender, RoutedEventArgs e) =>
        await CleanSelectedDuplicatesAsync("recycle");

    private async void OnBulkQuarantineDuplicates(object sender, RoutedEventArgs e) =>
        await CleanSelectedDuplicatesAsync("quarantine");

    private async void OnBulkPermanentDeleteDuplicates(object sender, RoutedEventArgs e) =>
        await CleanSelectedDuplicatesAsync("delete");

    private async Task CleanSelectedDuplicatesAsync(string action)
    {
        if (_core is null) return;
        var selected = _currentDuplicateGroups.Where(g => g.IsSelected).ToList();
        if (selected.Count == 0) return;
        ulong totalBytes = 0;
        foreach (var g in selected) totalBytes += g.ReclaimableBytes;

        string title = action switch
        {
            "delete" => $"⚠ Permanently delete {selected.Count} duplicate(s)?",
            "quarantine" => $"Quarantine {selected.Count} duplicate(s)?",
            _ => $"Recycle {selected.Count} duplicate(s)?"
        };
        string content = action switch
        {
            "delete" =>
                $"Permanently delete {selected.Count} duplicate copy/copies ({DclutrCoreService.FormatBytes(totalBytes)})?\n\n" +
                "These files will NOT go to the Recycle Bin and CANNOT be undone. All green 'Keeping' copies stay untouched.",
            "quarantine" =>
                $"Move {selected.Count} duplicate copy/copies ({DclutrCoreService.FormatBytes(totalBytes)}) into your 14-Day Quarantine Vault?\n\nAll green 'Keeping' copies stay untouched.",
            _ =>
                $"Send {selected.Count} duplicate copy/copies ({DclutrCoreService.FormatBytes(totalBytes)}) to Windows Recycle Bin?\n\n100% reversible. All green 'Keeping' copies stay untouched."
        };
        string primaryBtn = action switch
        {
            "delete" => "Permanently Delete",
            "quarantine" => "Quarantine Selected",
            _ => "Recycle Selected"
        };

        var dialog = new ContentDialog
        {
            Title = title,
            Content = content,
            PrimaryButtonText = primaryBtn,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        int succeeded = 0;
        var removedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in selected)
        {
            bool ok = action switch
            {
                "delete" => _core.PermanentDeletePath(g.DuplicatePath),
                "quarantine" => _core.QuarantinePath(g.DuplicatePath, "dedup.bulk", "Verified SHA-256 duplicate copy", 14, 100UL * 1024 * 1024 * 1024),
                _ => _core.RecyclePath(g.DuplicatePath)
            };
            if (ok)
            {
                succeeded++;
                removedPaths.Add(g.DuplicatePath);
            }
        }

        _currentDuplicateGroups = _currentDuplicateGroups
            .Where(g => !removedPaths.Contains(g.DuplicatePath))
            .ToList();
        BindDuplicateGroups(DupTargetBox.Text.Trim(), "verified");
        if (action == "quarantine") LoadQuarantineVault();
        RefreshDriveHealthCard();

        ShowToast(
            "Bulk Duplicate Cleanup Complete",
            $"Processed {succeeded}/{selected.Count} duplicate(s) ({DclutrCoreService.FormatBytes(totalBytes)}).",
            InfoBarSeverity.Success);
    }

    private void OnKeepNewestCopiesClicked(object sender, RoutedEventArgs e)
    {
        if (_currentDuplicateGroups.Count == 0)
        {
            ShowToast("No Duplicates Loaded", "Run a duplicate scan first to apply Keep Newest Copies.", InfoBarSeverity.Informational);
            return;
        }

        int swapped = 0;
        var updated = new List<DuplicateGroupModel>(_currentDuplicateGroups.Count);
        foreach (var g in _currentDuplicateGroups)
        {
            DateTime keepTime = SafeLastWriteTime(g.KeepPath);
            DateTime dupTime = SafeLastWriteTime(g.DuplicatePath);
            if (dupTime > keepTime)
            {
                swapped++;
                updated.Add(g with
                {
                    KeepPath = g.DuplicatePath,
                    DuplicatePath = g.KeepPath,
                    KeepDateText = g.DupDateText,
                    DupDateText = g.KeepDateText,
                    KeptByNewest = true
                });
            }
            else
            {
                updated.Add(g with { KeptByNewest = true });
            }
        }
        _currentDuplicateGroups = updated;
        DuplicatesListView.ItemsSource = _currentDuplicateGroups;
        UpdateDuplicateSelectionSummary();
        ShowToast(
            "Keep Newest Copies Applied",
            swapped > 0
                ? $"Updated {swapped} group(s) — green '✓ Keeping (Newest)' rows are safe and untouched."
                : "All groups already keep the newest copy (highlighted in green as '✓ Keeping (Newest)').",
            InfoBarSeverity.Success);
    }

    private static DateTime SafeLastWriteTime(string path)
    {
        try { return File.GetLastWriteTime(path); }
        catch { return DateTime.MinValue; }
    }

    private async void OnRecycleDuplicateItem(object sender, RoutedEventArgs e)
    {
        if (_core is null || sender is not FrameworkElement fe || fe.Tag is not string dupPath || string.IsNullOrEmpty(dupPath))
        {
            return;
        }

        var dialog = new ContentDialog
        {
            Title = "Recycle Duplicate Copy?",
            Content = $"Send this duplicate copy to Windows Recycle Bin?\n\n{dupPath}\n\nThe kept copy will remain untouched.",
            PrimaryButtonText = "Recycle Copy",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        if (_core.RecyclePath(dupPath))
        {
            RemoveDuplicateGroupFromList(dupPath);
            RefreshDriveHealthCard();
            ShowToast("Duplicate Recycled", $"Moved duplicate copy to Recycle Bin: {Path.GetFileName(dupPath)}", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Recycle Blocked", "Could not recycle duplicate (protected OS path or file in use).", InfoBarSeverity.Warning);
        }
    }

    private async void OnQuarantineDuplicateItem(object sender, RoutedEventArgs e)
    {
        if (_core is null || sender is not FrameworkElement fe || fe.Tag is not string dupPath || string.IsNullOrEmpty(dupPath))
        {
            return;
        }

        var dialog = new ContentDialog
        {
            Title = "Move Duplicate to 14-Day Quarantine?",
            Content = $"Move this duplicate copy into DCLUTR's local Quarantine Vault?\n\n{dupPath}\n\nYou can restore it in one click from the Quarantine tab.",
            PrimaryButtonText = "Quarantine",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        if (_core.QuarantinePath(dupPath, "dedup.duplicate", "Verified SHA-256 duplicate copy", 14, 100UL * 1024 * 1024 * 1024))
        {
            RemoveDuplicateGroupFromList(dupPath);
            LoadQuarantineVault();
            RefreshDriveHealthCard();
            ShowToast("Duplicate Quarantined", $"Moved {Path.GetFileName(dupPath)} to 14-Day Quarantine Vault.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Quarantine Failed", "Could not quarantine duplicate (protected, symlink, or quota exceeded).", InfoBarSeverity.Warning);
        }
    }

    private async void OnPermanentDeleteDuplicateItem(object sender, RoutedEventArgs e)
    {
        if (_core is null || sender is not FrameworkElement fe || fe.Tag is not string dupPath || string.IsNullOrEmpty(dupPath))
        {
            return;
        }

        var dialog = new ContentDialog
        {
            Title = "⚠ Permanently delete duplicate copy?",
            Content =
                $"Are you sure you want to permanently delete this duplicate file?\n\n" +
                $"{dupPath}\n\n" +
                "This file will NOT go to the Recycle Bin and CANNOT be undone. The kept copy will remain untouched.",
            PrimaryButtonText = "Permanently Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        if (_core.PermanentDeletePath(dupPath))
        {
            RemoveDuplicateGroupFromList(dupPath);
            RefreshDriveHealthCard();
            ShowToast("Duplicate Permanently Deleted", $"Freed space immediately by deleting {Path.GetFileName(dupPath)}.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Delete Blocked", "Could not permanently delete duplicate (protected OS path, symlink, or file in use).", InfoBarSeverity.Warning);
        }
    }

    private void RemoveDuplicateGroupFromList(string dupPath)
    {
        _currentDuplicateGroups = _currentDuplicateGroups
            .Where(g => !string.Equals(g.DuplicatePath, dupPath, StringComparison.OrdinalIgnoreCase))
            .ToList();
        BindDuplicateGroups(DupTargetBox.Text.Trim(), "verified");
    }

    private void LoadQuarantineVault()
    {
        if (_core is null) return;
        var entries = _core.LoadQuarantineEntries();
        QuarantineListView.ItemsSource = entries;
        NavHistoryBadge.Text = entries.Count.ToString();
    }

    private void OnRefreshQuarantine(object sender, RoutedEventArgs e) => LoadQuarantineVault();

    private void OnRestoreSelectedQuarantine(object sender, RoutedEventArgs e)
    {
        if (_core is null || QuarantineListView.SelectedItem is not QuarantineItemModel item) return;
        if (_core.RestoreQuarantine(item.Id))
        {
            LoadQuarantineVault();
            RefreshDriveHealthCard();
            ShowToast("Restored", $"Restored {item.OriginalPath} to its original location.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Restore Failed", "Destination already exists or quarantine entry is missing.", InfoBarSeverity.Warning);
        }
    }

    private async void OnPurgeSelectedQuarantine(object sender, RoutedEventArgs e)
    {
        if (_core is null || QuarantineListView.SelectedItem is not QuarantineItemModel item)
        {
            ShowToast("Select an Item", "Select a quarantined item from the list first.", InfoBarSeverity.Informational);
            return;
        }

        var dialog = new ContentDialog
        {
            Title = "⚠ Permanently delete quarantined item?",
            Content = $"Permanently delete \"{item.OriginalPath}\" ({item.SizeDisplay}) from the Quarantine Vault?\n\nThis CANNOT be undone and will free disk space immediately.",
            PrimaryButtonText = "Permanently Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        bool ok = await Task.Run(() => _core.PurgeQuarantine(item.Id));
        if (ok)
        {
            LoadQuarantineVault();
            RefreshDriveHealthCard();
            ShowToast("Purged from Quarantine", $"Freed {item.SizeDisplay} by permanently deleting quarantined item.", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Purge Failed", "Could not delete quarantined item (entry may already be removed or locked).", InfoBarSeverity.Warning);
        }
    }

    private async void OnEmptyQuarantineVault(object sender, RoutedEventArgs e)
    {
        if (_core is null) return;
        var current = QuarantineListView.ItemsSource as List<QuarantineItemModel>;
        if (current is null || current.Count == 0)
        {
            ShowToast("Vault Already Empty", "There are no items in the Quarantine Vault.", InfoBarSeverity.Informational);
            return;
        }

        ulong totalBytes = 0;
        foreach (var item in current) totalBytes += item.Bytes;

        var dialog = new ContentDialog
        {
            Title = $"⚠ Empty Quarantine Vault ({DclutrCoreService.FormatBytes(totalBytes)})?",
            Content = $"Permanently delete all {current.Count} quarantined item(s) ({DclutrCoreService.FormatBytes(totalBytes)})?\n\nThis CANNOT be undone and will free disk space immediately.",
            PrimaryButtonText = "Empty Vault Permanently",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        uint purged = await Task.Run(() => _core.EmptyQuarantine());
        LoadQuarantineVault();
        RefreshDriveHealthCard();
        ShowToast("Quarantine Vault Emptied", $"Permanently deleted {purged} item(s) and freed {DclutrCoreService.FormatBytes(totalBytes)}.", InfoBarSeverity.Success);
    }

    private void OnExportHtmlReport(object sender, RoutedEventArgs e) => ExportReport(isJson: false);
    private void OnExportJsonReport(object sender, RoutedEventArgs e) => ExportReport(isJson: true);

    private void ExportReport(bool isJson)
    {
        if (_core is null) return;
        bool redact = RedactUsernamesCheck.IsChecked == true;
        string ext = isJson ? "json" : "html";
        string outPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            $"dclutr-report.{ext}");
        if (_core.ExportReport(isJson, outPath, redact))
        {
            ShowToast("Report Exported", $"Saved offline {ext.ToUpperInvariant()} report to Desktop (redacted={redact}).", InfoBarSeverity.Success);
        }
        else
        {
            ShowToast("Export Failed", "Run a scan first before exporting a report.", InfoBarSeverity.Warning);
        }
    }

    private void OnCloseToTrayToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressTrayToggleEvent) return;
        SaveClosePreference(CloseToTrayToggle.IsOn ? "tray" : "ask");
        ShowToast(
            "Tray Behavior Updated",
            _closeToTray
                ? "Close to Tray enabled: clicking X minimizes DCLUTR to the System Tray (right-click tray to Quit Completely)."
                : "Close prompt restored: clicking X will ask whether to minimize to tray or close completely.",
            InfoBarSeverity.Informational);
    }

    private void OnResetClosePromptClicked(object sender, RoutedEventArgs e)
    {
        SaveClosePreference("ask");
        ShowToast("Close Prompt Reset", "Clicking X will now ask whether to minimize to tray or close completely.", InfoBarSeverity.Informational);
    }

    private void OnStartOnStartupToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressStartupToggleEvent || _core is null) return;
        bool want = StartOnStartupToggle.IsOn;
        if (_core.SetWindowsStartup(want))
        {
            UpdateActiveBgBanner();
            ShowToast(
                "Windows Startup Updated",
                want
                    ? "Registered HKCU\\...\\Run\\DCLUTR (visible in Task Manager & Windows Startup Apps)."
                    : "Removed DCLUTR from Windows Startup.",
                InfoBarSeverity.Success);
        }
        else
        {
            _suppressStartupToggleEvent = true;
            StartOnStartupToggle.IsOn = !want;
            _suppressStartupToggleEvent = false;
            ShowToast("Startup Update Failed", "Could not modify HKCU\\...\\Run.", InfoBarSeverity.Error);
        }
    }

    private void OnTurnOffTrayClicked(object sender, RoutedEventArgs e)
    {
        SaveClosePreference("ask");
        ShowToast("Close to Tray Disabled", "Clicking X will now ask whether to minimize to tray or close completely.", InfoBarSeverity.Informational);
    }

    private void OnTurnOffStartupClicked(object sender, RoutedEventArgs e)
    {
        StartOnStartupToggle.IsOn = false;
    }

    private async void OnOpenWindowsStartupSettings(object sender, RoutedEventArgs e)
    {
        await Launcher.LaunchUriAsync(new Uri("ms-settings:startupapps"));
    }

    private void UpdateActiveBgBanner()
    {
        var active = new List<string>();
        if (_closeToTray) active.Add("Close to System Tray active");
        if (StartOnStartupToggle.IsOn) active.Add("Start on Windows Startup active (HKCU\\...\\Run\\DCLUTR)");
        ActiveBgBanner.Visibility = active.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ActiveBgSummaryText.Text = string.Join(" • ", active);
        if (BannerDisableTrayBtn is not null)
        {
            BannerDisableTrayBtn.Visibility = _closeToTray ? Visibility.Visible : Visibility.Collapsed;
        }
        if (BannerDisableStartupBtn is not null)
        {
            BannerDisableStartupBtn.Visibility = StartOnStartupToggle.IsOn ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private void ShowToast(string title, string message, InfoBarSeverity severity)
    {
        StatusInfoBar.Title = title;
        StatusInfoBar.Message = message;
        StatusInfoBar.Severity = severity;
        StatusInfoBar.IsOpen = true;
    }
}
