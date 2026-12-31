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
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.System;
using Windows.UI;
using WinRT.Interop;
using Path = System.IO.Path;
using XamlPath = Microsoft.UI.Xaml.Shapes.Path;

namespace Dclutr.Desktop;

public sealed partial class MainWindow : Window
{
    private readonly DclutrCoreService? _core;
    private readonly List<(uint NodeId, string Label, ulong AllocatedBytes)> _breadcrumbTrail = new();
    private List<ChildItemModel> _currentVisualChildren = new();
    private string _activeVizMode = "strata";
    private List<CleanupItemModel> _declutterItems = new();
    private readonly HashSet<string> _selectedDeclutterPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _expandedDeclutterCategories = new(StringComparer.OrdinalIgnoreCase);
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
    private List<QuarantineItemModel> _quarantineEntries = new();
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
    private string _activeWorkspaceKey = "analyzer";
    private int _scanGeneration;
    private int _dupScanGeneration;
    private const string CurrentAppVersion = "v0.1.6";
    private const string GitHubReleasesApiUrl = "https://api.github.com/repos/Yeek-Ltd/DCLUTR/releases/latest";
    private const string AllowedReleaseDownloadPrefix = "https://github.com/Yeek-Ltd/DCLUTR/releases/download/";
    private string _pendingUpdateVersion = string.Empty;
    private string _pendingUpdateUrl = "https://github.com/Yeek-Ltd/DCLUTR/releases/latest";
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
            RenderBreadcrumbs();
            DupTargetBox.Text = userHome;

            _suppressStartupToggleEvent = true;
            StartOnStartupToggle.IsOn = _core.IsWindowsStartupEnabled;
            _suppressStartupToggleEvent = false;
            UpdateActiveBgBanner();

            LoadQuarantineVault();
            _ = SweepExpiredQuarantineOnStartupAsync();
            _ = LoadInstalledAppsAsync();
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
        ApplyThemeSelection(_activeThemeKey, save: false);
        if (_largeTextEnabled)
        {
            FontToggleBtn.Content = "A-";
            ApplyFontScaleDelta(RootGrid, 2.0);
        }
        SelectWorkspace("analyzer");

        if (_autoUpdateEnabled)
        {
            _ = CheckGitHubUpdatesAsync(showPopupIfFound: true);
        }
    }

    private async Task SweepExpiredQuarantineOnStartupAsync()
    {
        if (_core is null) return;
        uint removed = await Task.Run(() => _core.SweepExpiredQuarantine());
        if (removed > 0)
        {
            LoadQuarantineVault();
            RefreshDriveHealthCard();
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
                    else if (trimmed.StartsWith("theme=", StringComparison.OrdinalIgnoreCase))
                    {
                        string t = trimmed[6..].ToLowerInvariant();
                        if (t is "dark" or "light" or "hc") _activeThemeKey = t;
                    }
                    else if (trimmed.StartsWith("largetext=", StringComparison.OrdinalIgnoreCase))
                    {
                        _largeTextEnabled = trimmed[10..].Equals("1", StringComparison.OrdinalIgnoreCase)
                                         || trimmed[10..].Equals("true", StringComparison.OrdinalIgnoreCase);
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
                $"autoupdate={(_autoUpdateEnabled ? "1" : "0")}",
                $"theme={_activeThemeKey}",
                $"largetext={(_largeTextEnabled ? "1" : "0")}"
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
                    return new DriveHealthModel(d.Name, d.VolumeLabel, d.DriveFormat, used, free, pct, _activeThemeKey);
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
        _activeWorkspaceKey = key;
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

    private void OnKeyboardAcceleratorInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        switch (sender.Key)
        {
            case VirtualKey.Number1:
                SelectWorkspace("analyzer");
                args.Handled = true;
                break;
            case VirtualKey.Number2:
                SelectWorkspace("declutter");
                args.Handled = true;
                break;
            case VirtualKey.Number3:
                SelectWorkspace("uninstaller");
                args.Handled = true;
                break;
            case VirtualKey.Number4:
                SelectWorkspace("duplicates");
                args.Handled = true;
                break;
            case VirtualKey.Number5:
                LoadQuarantineVault();
                SelectWorkspace("quarantine");
                args.Handled = true;
                break;
            case VirtualKey.Number6:
                SelectWorkspace("settings");
                args.Handled = true;
                break;
            case VirtualKey.K:
                SelectWorkspace("analyzer");
                AnalyzerSearchBox.Focus(FocusState.Programmatic);
                args.Handled = true;
                break;
        }
    }

    private void OnToggleFontScale(object sender, RoutedEventArgs e)
    {
        _largeTextEnabled = !_largeTextEnabled;
        FontToggleBtn.Content = _largeTextEnabled ? "A-" : "A+";
        ApplyFontScaleDelta(RootGrid, _largeTextEnabled ? 2.0 : -2.0);
        SavePreferences();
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

    private void ApplyThemeSelection(string key, bool save = true)
    {
        _activeThemeKey = key;
        RootGrid.RequestedTheme = key == "light" ? ElementTheme.Light : ElementTheme.Dark;
        if (save)
        {
            SavePreferences();
        }

        var activeBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var transparent = new SolidColorBrush(Colors.Transparent);

        ThemeLightBtn.Background = key == "light" ? activeBg : transparent;
        ThemeDarkBtn.Background = key == "dark" ? activeBg : transparent;
        ThemeHcBtn.Background = key == "hc" ? activeBg : transparent;

        if (key == "hc")
        {
            RootGrid.BorderThickness = new Thickness(2);
            RootGrid.BorderBrush = new SolidColorBrush(Colors.Yellow);
            if (save)
            {
                ShowToast(
                    "High-Contrast Mode",
                    "High-contrast outline enabled. DCLUTR also adapts automatically to Windows Contrast Themes.",
                    InfoBarSeverity.Informational);
            }
        }
        else
        {
            RootGrid.BorderThickness = new Thickness(0);
        }

        RefreshDriveHealthCard();
        LoadCleanupCandidates();
        RenderBreadcrumbs();
        if (_currentVisualChildren.Count > 0)
        {
            RenderStrataRibbon(_currentVisualChildren);
            RenderVisualBreakdownCards(_currentVisualChildren);
            if (_activeVizMode == "sunburst")
            {
                RenderSunburstChart(_currentVisualChildren);
            }
        }
        UpdateAppFilterPills();
        SelectWorkspace(_activeWorkspaceKey);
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
            "Checking GitHub Releases (Yeek-Ltd/DCLUTR) for a newer version...",
            InfoBarSeverity.Informational);
        await CheckGitHubUpdatesAsync(showPopupIfFound: true, notifyUpToDate: true);
    }

    private async Task CheckGitHubUpdatesAsync(bool showPopupIfFound, bool notifyUpToDate = false)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"DCLUTR/{CurrentAppVersion.TrimStart('v')}");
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
                ? $"A newer release ({targetVer}) is available on GitHub Releases.\n\nCurrent version: {CurrentAppVersion}\nInstaller: {_pendingInstallerName}\n\nClicking 'Download & Run Installer' downloads the installer from Yeek-Ltd/DCLUTR, verifies its SHA-256 checksum against SHA256SUMS.txt, and launches the upgrade wizard."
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

    private void OnCancelScanClicked(object sender, RoutedEventArgs e)
    {
        _scanGeneration++;
        ScanProgressBar.Visibility = Visibility.Collapsed;
        CancelScanBtn.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavAnalyzerSpinner, false);
        ScanStatsText.Text = "Scan cancelled";
        ShowToast("Scan Cancelled", "Discarded the in-progress Space Analyzer scan.", InfoBarSeverity.Informational);
    }

    private async Task RunScanAsync(string target)
    {
        if (_core is null || string.IsNullOrEmpty(target)) return;

        int myGen = ++_scanGeneration;
        _activeScanTarget = target;
        HighlightActiveDrivePill();
        ScanProgressBar.Visibility = Visibility.Visible;
        CancelScanBtn.Visibility = Visibility.Visible;
        SetTabSpinner(NavAnalyzerSpinner, true);
        ScanStatsText.Text = $"Scanning {target} via Rust engine...";

        var result = await Task.Run(() =>
        {
            bool ok = _core.Scan(target, 0, out var summary);
            return (ok, summary);
        });

        if (myGen != _scanGeneration)
        {
            return;
        }

        ScanProgressBar.Visibility = Visibility.Collapsed;
        CancelScanBtn.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavAnalyzerSpinner, false);
        if (!result.ok)
        {
            ScanStatsText.Text = "Scan failed";
            ShowToast("Scan Failed", $"Could not scan '{target}'.", InfoBarSeverity.Error);
            return;
        }

        _hasCompletedScan = true;
        RescanLabel.Text = "Re-scan";
        _deletedNodeIds.Clear();
        _currentNodeId = 0;
        _visualRootNodeId = 0;
        _selectedBreakdownNodeId = null;
        _rootAllocatedBytes = result.summary.AllocatedBytes;
        _currentFolderAllocatedBytes = result.summary.AllocatedBytes;
        _breadcrumbTrail.Clear();
        string rootLabel = string.IsNullOrWhiteSpace(target.TrimEnd('\\')) ? target : target.TrimEnd('\\');
        _breadcrumbTrail.Add((0, rootLabel, _rootAllocatedBytes));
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

    private void OnVizStrataClicked(object sender, RoutedEventArgs e) => SetAnalyzerVizMode("strata");
    private void OnVizSunburstClicked(object sender, RoutedEventArgs e) => SetAnalyzerVizMode("sunburst");

    private void SetAnalyzerVizMode(string mode)
    {
        _activeVizMode = mode;
        var activeBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var transparent = new SolidColorBrush(Colors.Transparent);

        VizStrataBtn.Background = mode == "strata" ? activeBg : transparent;
        VizStrataBtn.FontWeight = mode == "strata" ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal;
        VizSunburstBtn.Background = mode == "sunburst" ? activeBg : transparent;
        VizSunburstBtn.FontWeight = mode == "sunburst" ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal;

        VizStrataCard.Visibility = mode == "strata" ? Visibility.Visible : Visibility.Collapsed;
        VisualBreakdownSection.Visibility = mode == "strata" ? Visibility.Visible : Visibility.Collapsed;
        VizSunburstCard.Visibility = mode == "sunburst" ? Visibility.Visible : Visibility.Collapsed;

        if (mode == "sunburst")
        {
            RenderSunburstChart(_currentVisualChildren);
        }
    }

    private void RenderBreadcrumbs()
    {
        BreadcrumbPanel.Children.Clear();
        var mutedBrush = (Brush)Application.Current.Resources["DclutrTextMuted"];
        var secondaryBrush = (Brush)Application.Current.Resources["DclutrTextSecondary"];
        var primaryBrush = (Brush)Application.Current.Resources["DclutrTextPrimary"];
        var transparent = new SolidColorBrush(Colors.Transparent);

        if (_breadcrumbTrail.Count == 0)
        {
            BreadcrumbPanel.Children.Add(new TextBlock
            {
                Text = "Select a drive above or click Browse...",
                FontSize = 13,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                Foreground = mutedBrush,
                VerticalAlignment = VerticalAlignment.Center
            });
            return;
        }

        for (int i = 0; i < _breadcrumbTrail.Count; i++)
        {
            if (i > 0)
            {
                BreadcrumbPanel.Children.Add(new TextBlock
                {
                    Text = "/",
                    FontSize = 12,
                    Foreground = mutedBrush,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(1, 0, 1, 0)
                });
            }

            int idx = i;
            var crumb = _breadcrumbTrail[i];
            bool isLast = i == _breadcrumbTrail.Count - 1;
            var btn = new Button
            {
                Content = new TextBlock
                {
                    Text = crumb.Label,
                    FontSize = 13,
                    FontWeight = isLast ? Microsoft.UI.Text.FontWeights.Bold : Microsoft.UI.Text.FontWeights.Normal,
                    Foreground = isLast ? primaryBrush : secondaryBrush
                },
                Background = transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(6, 2, 6, 2),
                CornerRadius = new CornerRadius(6),
                VerticalAlignment = VerticalAlignment.Center
            };

            if (!isLast)
            {
                ToolTipService.SetToolTip(btn, $"Jump back to {crumb.Label}");
                btn.Click += (_, _) =>
                {
                    _breadcrumbTrail.RemoveRange(idx + 1, _breadcrumbTrail.Count - idx - 1);
                    _currentNodeId = crumb.NodeId;
                    _currentFolderAllocatedBytes = crumb.AllocatedBytes;
                    BackFolderBtn.IsEnabled = _breadcrumbTrail.Count > 1;
                    AnalyzerSearchBox.Text = string.Empty;
                    RenderCurrentFolder(updateVisuals: true);
                };
            }
            BreadcrumbPanel.Children.Add(btn);
        }
    }

    private void RenderCurrentFolder(bool updateVisuals = true)
    {
        if (_core is null) return;
        RenderBreadcrumbs();
        FolderListHeaderText.Text = "FOLDERS & ITEMS (Sorted Largest First)";
        var children = _core.GetChildren(_currentNodeId, _currentFolderAllocatedBytes, 150)
            .Where(c => !_deletedNodeIds.Contains(c.NodeId))
            .ToList();
        FolderListView.ItemsSource = children;

        if (updateVisuals)
        {
            _visualRootNodeId = _currentNodeId;
            _selectedBreakdownNodeId = null;
            _currentVisualChildren = children;
            StrataSummaryText.Text = $"{DclutrCoreService.FormatBytes(_currentFolderAllocatedBytes)} • {children.Count} visible items";
            StrataHoverText.Text = "Hover a segment to inspect";
            RenderStrataRibbon(children);
            RenderVisualBreakdownCards(children);
            if (_activeVizMode == "sunburst")
            {
                RenderSunburstChart(children);
            }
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
            seg.PointerEntered += (_, _) =>
            {
                seg.Opacity = 0.85;
                StrataHoverText.Text = $"{item.Name} • {item.SizeDisplay} ({item.ShareDisplay})";
            };
            seg.PointerExited += (_, _) =>
            {
                seg.Opacity = 1.0;
                StrataHoverText.Text = "Hover a segment to inspect";
            };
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

    private void RenderSunburstChart(List<ChildItemModel> items)
    {
        SunburstCanvas.Children.Clear();
        SunburstLegendPanel.Children.Clear();

        string defaultCenterLabel = _breadcrumbTrail.Count > 0 ? _breadcrumbTrail[^1].Label : "Drive";
        string defaultCenterSize = DclutrCoreService.FormatBytes(_currentFolderAllocatedBytes);
        SunburstCenterSizeText.Text = defaultCenterSize;
        SunburstCenterLabelText.Text = defaultCenterLabel;
        SunburstHoverText.Text = "Hover or click a ring slice • Double-click to open";

        var slices = new List<(ChildItemModel? Item, string Label, ulong Bytes, double Share, Color Color)>();
        var top = items.Where(i => i.AllocatedBytes > 0).Take(8).ToList();
        ulong accounted = 0;
        for (int i = 0; i < top.Count; i++)
        {
            accounted += top[i].AllocatedBytes;
            slices.Add((top[i], top[i].Name, top[i].AllocatedBytes, top[i].SharePercent, StrataColors[i % StrataColors.Length]));
        }

        ulong totalRef = Math.Max(_currentFolderAllocatedBytes, accounted);
        if (totalRef > accounted && top.Count > 0)
        {
            ulong otherBytes = totalRef - accounted;
            double otherShare = totalRef > 0 ? (double)otherBytes / totalRef * 100.0 : 0.0;
            if (otherShare >= 0.3)
            {
                slices.Add((null, "Other items", otherBytes, otherShare, Color.FromArgb(255, 110, 122, 140)));
            }
        }

        if (slices.Count == 0 || totalRef == 0)
        {
            var emptyRing = new Ellipse
            {
                Width = 192,
                Height = 192,
                Stroke = (Brush)Application.Current.Resources["DclutrBorderSubtle"],
                StrokeThickness = 36
            };
            Canvas.SetLeft(emptyRing, 14);
            Canvas.SetTop(emptyRing, 14);
            SunburstCanvas.Children.Add(emptyRing);
            return;
        }

        const double cx = 110.0;
        const double cy = 110.0;
        const double outerR = 96.0;
        const double innerR = 58.0;
        double sumBytes = slices.Sum(s => (double)s.Bytes);
        double currentAngle = -90.0;
        var subtleBorder = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
        var surfaceSec = (Brush)Application.Current.Resources["DclutrSurfaceSecondary"];
        var mutedBrush = (Brush)Application.Current.Resources["DclutrTextMuted"];

        foreach (var slice in slices)
        {
            double sweep = sumBytes > 0 ? (slice.Bytes / sumBytes) * 360.0 : 0.0;
            if (sweep < 0.8) continue;
            double drawSweep = Math.Min(sweep, 359.5);
            double startRad = currentAngle * Math.PI / 180.0;
            double endRad = (currentAngle + drawSweep) * Math.PI / 180.0;
            bool isLargeArc = drawSweep > 180.0;

            var pOuterStart = new Point(cx + outerR * Math.Cos(startRad), cy + outerR * Math.Sin(startRad));
            var pOuterEnd = new Point(cx + outerR * Math.Cos(endRad), cy + outerR * Math.Sin(endRad));
            var pInnerEnd = new Point(cx + innerR * Math.Cos(endRad), cy + innerR * Math.Sin(endRad));
            var pInnerStart = new Point(cx + innerR * Math.Cos(startRad), cy + innerR * Math.Sin(startRad));

            var figure = new PathFigure { StartPoint = pOuterStart, IsClosed = true, IsFilled = true };
            figure.Segments.Add(new ArcSegment
            {
                Point = pOuterEnd,
                Size = new Size(outerR, outerR),
                SweepDirection = SweepDirection.Clockwise,
                IsLargeArc = isLargeArc
            });
            figure.Segments.Add(new LineSegment { Point = pInnerEnd });
            figure.Segments.Add(new ArcSegment
            {
                Point = pInnerStart,
                Size = new Size(innerR, innerR),
                SweepDirection = SweepDirection.Counterclockwise,
                IsLargeArc = isLargeArc
            });

            var geo = new PathGeometry();
            geo.Figures.Add(figure);

            var pathShape = new XamlPath
            {
                Data = geo,
                Fill = new SolidColorBrush(slice.Color),
                Stroke = (Brush)Application.Current.Resources["DclutrSurfacePrimary"],
                StrokeThickness = 1.5
            };

            string sizeStr = DclutrCoreService.FormatBytes(slice.Bytes);
            string shareStr = $"{slice.Share:0.0}%";
            ToolTipService.SetToolTip(pathShape, $"{slice.Label} — {sizeStr} ({shareStr})");

            var legendRow = new Border
            {
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(8, 5, 8, 5),
                Background = surfaceSec,
                BorderThickness = new Thickness(1),
                BorderBrush = subtleBorder
            };
            var rowGrid = new Grid { ColumnSpacing = 8 };
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            rowGrid.Children.Add(new Ellipse
            {
                Width = 10,
                Height = 10,
                Fill = new SolidColorBrush(slice.Color),
                VerticalAlignment = VerticalAlignment.Center
            });
            var nameTb = new TextBlock
            {
                Text = slice.Label,
                FontSize = 12,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(nameTb, 1);
            rowGrid.Children.Add(nameTb);
            var valTb = new TextBlock
            {
                Text = $"{sizeStr} • {shareStr}",
                FontSize = 11,
                Foreground = mutedBrush,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(valTb, 2);
            rowGrid.Children.Add(valTb);
            legendRow.Child = rowGrid;

            var capturedSlice = slice;
            void OnEnter()
            {
                pathShape.Opacity = 0.82;
                legendRow.BorderBrush = new SolidColorBrush(capturedSlice.Color);
                SunburstCenterSizeText.Text = sizeStr;
                SunburstCenterLabelText.Text = capturedSlice.Label;
                SunburstHoverText.Text = $"{capturedSlice.Label} • {sizeStr} ({shareStr})";
            }
            void OnExit()
            {
                pathShape.Opacity = 1.0;
                legendRow.BorderBrush = subtleBorder;
                SunburstCenterSizeText.Text = defaultCenterSize;
                SunburstCenterLabelText.Text = defaultCenterLabel;
                SunburstHoverText.Text = "Hover or click a ring slice • Double-click to open";
            }

            pathShape.PointerEntered += (_, _) => OnEnter();
            pathShape.PointerExited += (_, _) => OnExit();
            legendRow.PointerEntered += (_, _) => OnEnter();
            legendRow.PointerExited += (_, _) => OnExit();

            if (capturedSlice.Item is ChildItemModel realItem)
            {
                pathShape.Tapped += (_, _) => FolderListView.SelectedItem = realItem;
                pathShape.DoubleTapped += (_, _) =>
                {
                    if (realItem.IsDir) DrillIntoItem(realItem);
                };
                legendRow.Tapped += (_, _) => FolderListView.SelectedItem = realItem;
                legendRow.DoubleTapped += (_, _) =>
                {
                    if (realItem.IsDir) DrillIntoItem(realItem);
                };
            }

            SunburstCanvas.Children.Add(pathShape);
            SunburstLegendPanel.Children.Add(legendRow);
            currentAngle += sweep;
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
            _breadcrumbTrail.Add((item.NodeId, item.Name, item.AllocatedBytes));
        }
        else if (_breadcrumbTrail.Count > 0)
        {
            _breadcrumbTrail[^1] = (item.NodeId, item.Name, item.AllocatedBytes);
        }
        _selectedBreakdownNodeId = item.NodeId;
        _currentNodeId = item.NodeId;
        _currentFolderAllocatedBytes = item.AllocatedBytes;
        BackFolderBtn.IsEnabled = _breadcrumbTrail.Count > 1;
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
        _breadcrumbTrail.Add((item.NodeId, item.Name, item.AllocatedBytes));
        _currentNodeId = item.NodeId;
        _currentFolderAllocatedBytes = item.AllocatedBytes;
        BackFolderBtn.IsEnabled = _breadcrumbTrail.Count > 1;
        AnalyzerSearchBox.Text = string.Empty;
        RenderCurrentFolder(updateVisuals: true);
    }

    private static string GetFriendlyLastModified(string fullPath, bool isDir)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return "—";
            DateTime dt = isDir ? Directory.GetLastWriteTime(fullPath) : File.GetLastWriteTime(fullPath);
            return dt.Year > 1980 ? dt.ToString("yyyy-MM-dd HH:mm") : "—";
        }
        catch
        {
            return "—";
        }
    }

    private void OnFolderItemSelected(object sender, SelectionChangedEventArgs e)
    {
        if (_core is null) return;
        _selectedChild = FolderListView.SelectedItem as ChildItemModel;
        if (_selectedChild is null) return;

        string fullPath = _core.GetFullPath(_selectedChild.NodeId);
        InspectorNameText.Text = _selectedChild.Name;
        InspectorGlyph.Glyph = _selectedChild.KindGlyph;

        if (_selectedChild.IsProtected)
        {
            InspectorIconBorder.Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "caution_soft");
            InspectorGlyph.Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "caution");
            InspectorSafetyBadge.Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "caution_soft");
            InspectorSafetyBadgeText.Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "caution");
            InspectorSafetyBadgeText.Text = "Protected OS";
        }
        else if (_selectedChild.IsCloudPlaceholder)
        {
            InspectorIconBorder.Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "review_soft");
            InspectorGlyph.Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "review");
            InspectorSafetyBadge.Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "review_soft");
            InspectorSafetyBadgeText.Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "review");
            InspectorSafetyBadgeText.Text = "Cloud Placeholder";
        }
        else
        {
            InspectorIconBorder.Background = _selectedChild.IsDir
                ? (Brush)Application.Current.Resources["DclutrAccentSoft"]
                : (Brush)Application.Current.Resources["DclutrSurfaceTertiary"];
            InspectorGlyph.Foreground = _selectedChild.IsDir
                ? (Brush)Application.Current.Resources["DclutrAccent"]
                : (Brush)Application.Current.Resources["DclutrTextPrimary"];
            InspectorSafetyBadge.Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "safe_soft");
            InspectorSafetyBadgeText.Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, "safe");
            InspectorSafetyBadgeText.Text = "Safe to Inspect";
        }

        InspectorSizeValue.Text = $"{_selectedChild.SizeDisplay} ({_selectedChild.ShareDisplay})";
        InspectorFilesValue.Text = _selectedChild.IsDir ? $"{_selectedChild.DescendantFiles:N0} files" : "1 file";
        InspectorTypeValue.Text = _selectedChild.IsDir
            ? "Directory"
            : _core.InspectLabel(fullPath, _selectedChild.IsCloudPlaceholder);
        InspectorModifiedValue.Text = GetFriendlyLastModified(fullPath, _selectedChild.IsDir);
        InspectorPathText.Text = fullPath;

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
        if (_breadcrumbTrail.Count <= 1 || _core is null) return;
        _breadcrumbTrail.RemoveAt(_breadcrumbTrail.Count - 1);
        var parent = _breadcrumbTrail[^1];
        _currentNodeId = parent.NodeId;
        _currentFolderAllocatedBytes = parent.AllocatedBytes;
        BackFolderBtn.IsEnabled = _breadcrumbTrail.Count > 1;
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
        ulong vaultFree = DclutrCoreService.GetVaultDriveFreeBytes();
        bool ok = await Task.Run(() => _core.QuarantinePath(path, "user.manual", "Staged from Space Analyzer", 14, vaultFree));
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
        _currentFolderAllocatedBytes = _currentFolderAllocatedBytes > removed.AllocatedBytes
            ? _currentFolderAllocatedBytes - removed.AllocatedBytes
            : 0;
        _rootAllocatedBytes = _rootAllocatedBytes > removed.AllocatedBytes
            ? _rootAllocatedBytes - removed.AllocatedBytes
            : 0;
        _selectedChild = null;
        InspectorNameText.Text = "Select an item";
        InspectorGlyph.Glyph = "\uE8B7";
        InspectorIconBorder.Background = (Brush)Application.Current.Resources["DclutrAccentSoft"];
        InspectorGlyph.Foreground = (Brush)Application.Current.Resources["DclutrAccent"];
        InspectorSafetyBadge.Background = (Brush)Application.Current.Resources["DclutrSurfaceTertiary"];
        InspectorSafetyBadgeText.Foreground = (Brush)Application.Current.Resources["DclutrTextSecondary"];
        InspectorSafetyBadgeText.Text = "Item removed";
        InspectorSizeValue.Text = "—";
        InspectorFilesValue.Text = "—";
        InspectorTypeValue.Text = "—";
        InspectorModifiedValue.Text = "—";
        InspectorPathText.Text = string.Empty;
        InspectorExplorerBtn.IsEnabled = false;
        InspectorRecycleBtn.IsEnabled = false;
        InspectorQuarantineBtn.IsEnabled = false;
        InspectorPermDeleteBtn.IsEnabled = false;
        RenderCurrentFolder(updateVisuals: true);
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
        _selectedDeclutterPaths.Clear();
        foreach (var item in _declutterItems)
        {
            if (item.RiskTier == "Safe")
            {
                _selectedDeclutterPaths.Add(item.Path);
            }
        }
        RenderDeclutterGroups();
        UpdateDeclutterSelectionSummary();
    }

    private void OnDeselectAllDeclutter(object sender, RoutedEventArgs e)
    {
        _selectedDeclutterPaths.Clear();
        RenderDeclutterGroups();
        UpdateDeclutterSelectionSummary();
    }

    private void UpdateDeclutterSelectionSummary()
    {
        int count = 0;
        ulong total = 0;
        foreach (var m in _declutterItems)
        {
            if (_selectedDeclutterPaths.Contains(m.Path))
            {
                count++;
                total += m.Bytes;
            }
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
        if (_core is null || _selectedDeclutterPaths.Count == 0) return;
        var selected = _declutterItems.Where(i => _selectedDeclutterPaths.Contains(i.Path)).ToList();
        if (selected.Count == 0) return;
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
                    "Closing these app(s) will close all open windows of the listed app(s) so Windows can release the locked files cleanly. Please save any unsaved work in them first.\n\n" +
                    $"Close these app(s) and retry cleaning?{sysNote}",
                PrimaryButtonText = "Close Apps & Retry",
                CloseButtonText = "Skip Locked Files",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = RootGrid.XamlRoot
            };

            if (await lockDialog.ShowAsync() == ContentDialogResult.Primary)
            {
                DeclutterHeroText.Text = "Closing locking apps and retrying cleanup...";
                await Task.Run(() => ProcessCloser.CloseAppsGracefully(closableApps));
                succeeded = await RunDeclutterBatchAsync(selected, mode, recycleBinVirtualPath);

                // Re-check if any closable apps still held locks after retry.
                var remainingLocks = await Task.Run(() =>
                {
                    var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var item in selected)
                    {
                        if (item.Path == recycleBinVirtualPath || !Directory.Exists(item.Path)) continue;
                        foreach (var app in _core.FindLockingApps(item.Path))
                        {
                            if (app.Closable) names.Add(app.AppName);
                        }
                    }
                    return names.OrderBy(n => n).ToList();
                });

                await RunPcClutterScanAsync();
                LoadQuarantineVault();
                RefreshDriveHealthCard();

                string retryDetail = remainingLocks.Count > 0
                    ? $"Cleaned {succeeded}/{selected.Count} item(s) via {dest}. Still in use by: {string.Join(", ", remainingLocks.Take(3))}."
                    : systemLocks.Count > 0
                        ? $"Cleaned {succeeded}/{selected.Count} item(s) via {dest}. Remaining files are locked by Windows services ({string.Join(", ", systemLocks.Take(3))})."
                        : $"Cleaned {succeeded}/{selected.Count} item(s) via {dest}.";
                ShowToast("Smart Declutter Complete", retryDetail, remainingLocks.Count > 0 ? InfoBarSeverity.Warning : InfoBarSeverity.Success);
                return;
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
            ulong vaultFree = DclutrCoreService.GetVaultDriveFreeBytes();
            foreach (var item in selected)
            {
                bool ok = item.Path == recycleBinVirtualPath
                    ? _core.EmptyRecycleBin()
                    : mode switch
                    {
                        "delete" => _core.PermanentDeletePath(item.Path),
                        "quarantine" => _core.QuarantinePath(item.Path, "smart.declutter", item.Summary, 14, vaultFree),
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
        _declutterItems = _core.LoadCleanupCandidates(_activeThemeKey);
        var validPaths = new HashSet<string>(_declutterItems.Select(i => i.Path), StringComparer.OrdinalIgnoreCase);
        _selectedDeclutterPaths.IntersectWith(validPaths);

        ulong total = 0;
        foreach (var item in _declutterItems) total += item.Bytes;
        NavDeclutterBadge.Text = DclutrCoreService.FormatBytes(total);
        DeclutterHeroText.Text = _declutterItems.Count > 0
            ? $"{DclutrCoreService.FormatBytes(total)} ready to reclaim safely ({_declutterItems.Count} items)"
            : "Your PC looks clean — no major clutter found";

        RenderDeclutterGroups();
        UpdateDeclutterSelectionSummary();
    }

    private void RenderDeclutterGroups()
    {
        DeclutterGroupsPanel.Children.Clear();
        var surfaceBg = (Brush)Application.Current.Resources["DclutrSurfacePrimary"];
        var surfaceSec = (Brush)Application.Current.Resources["DclutrSurfaceSecondary"];
        var surfaceTert = (Brush)Application.Current.Resources["DclutrSurfaceTertiary"];
        var borderBrush = (Brush)Application.Current.Resources["DclutrBorderSubtle"];
        var textSecondary = (Brush)Application.Current.Resources["DclutrTextSecondary"];
        var textMuted = (Brush)Application.Current.Resources["DclutrTextMuted"];

        if (_declutterItems.Count == 0)
        {
            DeclutterGroupsPanel.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(24),
                Background = surfaceBg,
                BorderThickness = new Thickness(1),
                BorderBrush = borderBrush,
                Child = new TextBlock
                {
                    Text = "No clutter candidates detected for the current scan scope. Click Scan Now anytime to re-check.",
                    FontSize = 13,
                    Foreground = textMuted,
                    HorizontalAlignment = HorizontalAlignment.Center
                }
            });
            return;
        }

        var groups = _declutterItems
            .GroupBy(i => i.CategoryKey)
            .OrderBy(g => CleanupItemModel.GetCategoryMeta(g.Key).SortOrder)
            .ToList();

        foreach (var grp in groups)
        {
            string catKey = grp.Key;
            var meta = CleanupItemModel.GetCategoryMeta(catKey);
            var items = grp.OrderByDescending(i => i.Bytes).ToList();
            ulong groupBytes = 0;
            int selectedCount = 0;
            bool allSafe = true;
            foreach (var it in items)
            {
                groupBytes += it.Bytes;
                if (_selectedDeclutterPaths.Contains(it.Path)) selectedCount++;
                if (it.RiskTier != "Safe") allSafe = false;
            }
            bool isExpanded = _expandedDeclutterCategories.Contains(catKey);

            var cardStack = new StackPanel { Spacing = 0 };

            // Header Row
            var headerGrid = new Grid { ColumnSpacing = 12, Padding = new Thickness(16, 14, 16, 14) };
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            bool? groupCheckState = selectedCount == 0 ? false : (selectedCount == items.Count ? true : null);
            var catCheck = new CheckBox
            {
                IsThreeState = false,
                IsChecked = groupCheckState,
                MinWidth = 0,
                Padding = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center
            };
            catCheck.Click += (_, _) =>
            {
                bool selectAll = selectedCount < items.Count;
                foreach (var it in items)
                {
                    if (selectAll) _selectedDeclutterPaths.Add(it.Path);
                    else _selectedDeclutterPaths.Remove(it.Path);
                }
                RenderDeclutterGroups();
                UpdateDeclutterSelectionSummary();
            };
            Grid.SetColumn(catCheck, 0);
            headerGrid.Children.Add(catCheck);

            var infoStack = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            titleRow.Children.Add(new TextBlock
            {
                Text = meta.Title,
                FontSize = 15,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            titleRow.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 2, 8, 2),
                Background = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, allSafe ? "safe_soft" : "review_soft"),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = allSafe ? "100% Safe" : "Review First",
                    FontSize = 11,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                    Foreground = DclutrCoreService.ResolveSemanticBrush(_activeThemeKey, allSafe ? "safe" : "review")
                }
            });
            titleRow.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(7, 2, 7, 2),
                Background = surfaceTert,
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = $"{items.Count} item{(items.Count == 1 ? "" : "s")}",
                    FontSize = 11,
                    Foreground = textSecondary
                }
            });
            infoStack.Children.Add(titleRow);
            infoStack.Children.Add(new TextBlock
            {
                Text = meta.Description,
                FontSize = 12,
                Foreground = textSecondary,
                TextWrapping = TextWrapping.Wrap
            });
            infoStack.Tapped += (_, _) =>
            {
                if (!_expandedDeclutterCategories.Remove(catKey)) _expandedDeclutterCategories.Add(catKey);
                RenderDeclutterGroups();
            };
            Grid.SetColumn(infoStack, 1);
            headerGrid.Children.Add(infoStack);

            var sizeTb = new TextBlock
            {
                Text = DclutrCoreService.FormatBytes(groupBytes),
                FontSize = 16,
                FontWeight = Microsoft.UI.Text.FontWeights.Bold,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(sizeTb, 2);
            headerGrid.Children.Add(sizeTb);

            var chevronBtn = new Button
            {
                Content = isExpanded ? "▾" : "▸",
                FontSize = 14,
                Width = 32,
                Height = 32,
                Padding = new Thickness(0),
                CornerRadius = new CornerRadius(8),
                Background = new SolidColorBrush(Colors.Transparent),
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center
            };
            ToolTipService.SetToolTip(chevronBtn, isExpanded ? "Collapse category" : "Expand category items");
            chevronBtn.Click += (_, _) =>
            {
                if (!_expandedDeclutterCategories.Remove(catKey)) _expandedDeclutterCategories.Add(catKey);
                RenderDeclutterGroups();
            };
            Grid.SetColumn(chevronBtn, 3);
            headerGrid.Children.Add(chevronBtn);

            cardStack.Children.Add(headerGrid);

            // Expanded items body
            if (isExpanded)
            {
                var bodyStack = new StackPanel { Spacing = 0 };
                foreach (var it in items)
                {
                    var itemBorder = new Border
                    {
                        Padding = new Thickness(44, 10, 16, 10),
                        Background = surfaceSec,
                        BorderThickness = new Thickness(0, 1, 0, 0),
                        BorderBrush = borderBrush
                    };
                    var itemGrid = new Grid { ColumnSpacing = 12 };
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    var itemCheck = new CheckBox
                    {
                        IsChecked = _selectedDeclutterPaths.Contains(it.Path),
                        MinWidth = 0,
                        Padding = new Thickness(0),
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    var capturedItem = it;
                    itemCheck.Click += (_, _) =>
                    {
                        if (itemCheck.IsChecked == true) _selectedDeclutterPaths.Add(capturedItem.Path);
                        else _selectedDeclutterPaths.Remove(capturedItem.Path);
                        RenderDeclutterGroups();
                        UpdateDeclutterSelectionSummary();
                    };
                    Grid.SetColumn(itemCheck, 0);
                    itemGrid.Children.Add(itemCheck);

                    var itemDetails = new StackPanel { Spacing = 3 };
                    var itemTitleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                    itemTitleRow.Children.Add(new TextBlock
                    {
                        Text = it.FriendlyTitle,
                        FontSize = 13,
                        FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
                    });
                    itemTitleRow.Children.Add(new Border
                    {
                        CornerRadius = new CornerRadius(8),
                        Padding = new Thickness(6, 1, 6, 1),
                        Background = it.BadgeBackground,
                        VerticalAlignment = VerticalAlignment.Center,
                        Child = new TextBlock
                        {
                            Text = it.BadgeText,
                            FontSize = 10,
                            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                            Foreground = it.BadgeForeground
                        }
                    });
                    itemDetails.Children.Add(itemTitleRow);
                    itemDetails.Children.Add(new TextBlock
                    {
                        Text = it.ProvenanceLine,
                        FontSize = 12,
                        Foreground = textSecondary,
                        TextWrapping = TextWrapping.Wrap
                    });
                    itemDetails.Children.Add(new TextBlock
                    {
                        Text = it.Path,
                        FontSize = 11,
                        FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                        Foreground = textMuted,
                        TextTrimming = TextTrimming.CharacterEllipsis
                    });
                    Grid.SetColumn(itemDetails, 1);
                    itemGrid.Children.Add(itemDetails);

                    var itemSizeTb = new TextBlock
                    {
                        Text = it.SizeDisplay,
                        FontSize = 13,
                        FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    Grid.SetColumn(itemSizeTb, 2);
                    itemGrid.Children.Add(itemSizeTb);

                    itemBorder.Child = itemGrid;
                    bodyStack.Children.Add(itemBorder);
                }
                cardStack.Children.Add(bodyStack);
            }

            DeclutterGroupsPanel.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(14),
                Background = surfaceBg,
                BorderThickness = new Thickness(1),
                BorderBrush = borderBrush,
                Child = cardStack
            });
        }
    }

    private async Task LoadInstalledAppsAsync()
    {
        if (_core is null) return;
        var rawApps = await Task.Run(() => _core.LoadInstalledAppsRaw());
        _allApps = rawApps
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
        NavAppsBadge.Text = _allApps.Count.ToString();
        UpdateAppFilterPills();
        ApplyAppFilter();
    }

    private async void OnRefreshApps(object sender, RoutedEventArgs e) => await LoadInstalledAppsAsync();
    private void OnAppSearchChanged(object sender, TextChangedEventArgs e) => ApplyAppFilter();
    private void OnAppSortChanged(object sender, SelectionChangedEventArgs e) => ApplyAppFilter();

    private void OnAppFilterAll(object sender, RoutedEventArgs e) { _appFilterMode = "all"; UpdateAppFilterPills(); ApplyAppFilter(); }
    private void OnAppFilterLarge(object sender, RoutedEventArgs e) { _appFilterMode = "large"; UpdateAppFilterPills(); ApplyAppFilter(); }
    private void OnAppFilterRarely(object sender, RoutedEventArgs e) { _appFilterMode = "rarely"; UpdateAppFilterPills(); ApplyAppFilter(); }
    private void OnAppFilterPortable(object sender, RoutedEventArgs e) { _appFilterMode = "portable"; UpdateAppFilterPills(); ApplyAppFilter(); }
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
        StylePill(AppFilterRarelyBtn, _appFilterMode == "rarely");
        StylePill(AppFilterPortableBtn, _appFilterMode == "portable");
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
        else if (_appFilterMode == "rarely")
        {
            filtered = filtered.Where(a => a.LastUsedDays >= 90);
        }
        else if (_appFilterMode == "portable")
        {
            filtered = filtered.Where(a => a.IsPortable);
        }
        else if (_appFilterMode == "protected")
        {
            filtered = filtered.Where(a => a.Protected);
        }

        filtered = (AppSortCombo?.SelectedIndex ?? 0) switch
        {
            1 => filtered.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase),
            2 => filtered.OrderByDescending(a => a.LeftoverBytes).ThenByDescending(a => a.SizeBytes),
            _ => filtered.OrderByDescending(a => a.SizeBytes).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
        };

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
        AppDetailPublisher.Text = $"{_selectedApp.Publisher} • {_selectedApp.BadgeText} • Last used {_selectedApp.LastUsedDisplay}";
        ulong combinedBytes = _selectedApp.SizeBytes + _selectedApp.LeftoverBytes;
        string combinedDisplay = combinedBytes > 0 ? DclutrCoreService.FormatBytes(combinedBytes) : "Size N/A";
        AppDetailTotalSize.Text = combinedDisplay;
        AppDetailLocation.Text = string.IsNullOrEmpty(_selectedApp.InstallLocation)
            ? "Install location not reported in registry"
            : _selectedApp.InstallLocation;

        _selectedAppDataLeftover = _selectedApp.LeftoverPath;
        bool hasLeftover = !string.IsNullOrEmpty(_selectedAppDataLeftover);
        AppDetailAppData.Text = hasLeftover
            ? $"{_selectedAppDataLeftover} ({DclutrCoreService.FormatBytes(_selectedApp.LeftoverBytes)})"
            : "No matching user AppData folder detected";
        FootprintAppDataCheck.IsEnabled = hasLeftover;
        FootprintAppDataCheck.IsChecked = hasLeftover;

        AppDetailReason.Text = _selectedApp.Protected
            ? "Protected Windows system component — uninstalling is disabled to keep your OS safe."
            : !string.IsNullOrEmpty(_selectedApp.UninstallCommand)
                ? "Verified Windows Registry uninstall entry. Native uninstaller will run first, followed by safe leftover quarantine."
                : "Registered Windows application. Clicking Clean Uninstall opens Windows Installed Apps for safe removal.";

        CleanUninstallBtn.IsEnabled = !_selectedApp.Protected;
        CleanUninstallBtn.Content = _selectedApp.Protected
            ? "Protected OS Component"
            : $"Clean Uninstall ({combinedDisplay})";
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
            if (!string.IsNullOrWhiteSpace(_selectedApp.UninstallCommand)
                && LaunchUninstallCommandSafely(_selectedApp.UninstallCommand))
            {
                // Launched directly without cmd.exe /c
            }
            else
            {
                await Launcher.LaunchUriAsync(new Uri("ms-settings:appsfeatures"));
            }

            if (sweepAppData)
            {
                ulong vaultFree = DclutrCoreService.GetVaultDriveFreeBytes();
                _core.QuarantinePath(_selectedAppDataLeftover, "uninstaller.leftover", $"AppData leftover for {_selectedApp.Name}", 14, vaultFree);
                LoadQuarantineVault();
            }

            ShowToast("Clean Uninstall Started", $"Launched native uninstaller for {_selectedApp.Name}.", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowToast("Uninstall Launch Failed", ex.Message, InfoBarSeverity.Warning);
        }
    }

    private static bool LaunchUninstallCommandSafely(string rawCommand)
    {
        string trimmed = rawCommand.Trim();
        if (string.IsNullOrEmpty(trimmed)) return false;

        string exe;
        string args = string.Empty;

        if (trimmed.StartsWith('"'))
        {
            int close = trimmed.IndexOf('"', 1);
            if (close <= 1) return false;
            exe = trimmed[1..close];
            args = trimmed[(close + 1)..].Trim();
        }
        else
        {
            int exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
            {
                int end = exeIdx + 4;
                exe = trimmed[..end].Trim();
                args = trimmed[end..].Trim();
            }
            else
            {
                int space = trimmed.IndexOf(' ');
                if (space > 0)
                {
                    exe = trimmed[..space].Trim();
                    args = trimmed[(space + 1)..].Trim();
                }
                else
                {
                    exe = trimmed;
                }
            }
        }

        exe = Environment.ExpandEnvironmentVariables(exe);
        if (string.IsNullOrWhiteSpace(exe)) return false;

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = false
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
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

    private void OnCancelDupScanClicked(object sender, RoutedEventArgs e)
    {
        _dupScanGeneration++;
        DupProgressBar.Visibility = Visibility.Collapsed;
        CancelDupScanBtn.Visibility = Visibility.Collapsed;
        SetTabSpinner(NavDuplicatesSpinner, false);
        DuplicatesResultText.Text = "Duplicate scan cancelled.";
        ShowToast("Duplicate Scan Cancelled", "Discarded the in-progress duplicate scan.", InfoBarSeverity.Informational);
    }

    private async Task RunDuplicateScanAsync(string target)
    {
        if (_core is null || string.IsNullOrEmpty(target)) return;
        int myGen = ++_dupScanGeneration;
        DupProgressBar.Visibility = Visibility.Visible;
        CancelDupScanBtn.Visibility = Visibility.Visible;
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

        if (myGen != _dupScanGeneration)
        {
            return;
        }

        DupProgressBar.Visibility = Visibility.Collapsed;
        CancelDupScanBtn.Visibility = Visibility.Collapsed;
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
        ulong vaultFree = DclutrCoreService.GetVaultDriveFreeBytes();
        foreach (var g in selected)
        {
            bool ok = action switch
            {
                "delete" => _core.PermanentDeletePath(g.DuplicatePath),
                "quarantine" => _core.QuarantinePath(g.DuplicatePath, "dedup.bulk", "Verified SHA-256 duplicate copy", 14, vaultFree),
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

        ulong vaultFree = DclutrCoreService.GetVaultDriveFreeBytes();
        if (_core.QuarantinePath(dupPath, "dedup.duplicate", "Verified SHA-256 duplicate copy", 14, vaultFree))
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
        _quarantineEntries = _core.LoadQuarantineEntries();
        QuarantineListView.ItemsSource = _quarantineEntries;
        NavHistoryBadge.Text = _quarantineEntries.Count.ToString();
        UpdateQuarantineSelectionSummary();
    }

    private void OnRefreshQuarantine(object sender, RoutedEventArgs e) => LoadQuarantineVault();

    private void OnQuarantineCheckClicked(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox cb || cb.Tag is not string id) return;
        bool isChecked = cb.IsChecked == true;
        for (int i = 0; i < _quarantineEntries.Count; i++)
        {
            if (string.Equals(_quarantineEntries[i].Id, id, StringComparison.Ordinal))
            {
                _quarantineEntries[i] = _quarantineEntries[i] with { IsSelected = isChecked };
                break;
            }
        }
        UpdateQuarantineSelectionSummary();
    }

    private void OnSelectAllQuarantine(object sender, RoutedEventArgs e)
    {
        _quarantineEntries = _quarantineEntries.Select(q => q with { IsSelected = true }).ToList();
        QuarantineListView.ItemsSource = _quarantineEntries;
        UpdateQuarantineSelectionSummary();
    }

    private void OnClearAllQuarantine(object sender, RoutedEventArgs e)
    {
        _quarantineEntries = _quarantineEntries.Select(q => q with { IsSelected = false }).ToList();
        QuarantineListView.ItemsSource = _quarantineEntries;
        UpdateQuarantineSelectionSummary();
    }

    private void UpdateQuarantineSelectionSummary()
    {
        int count = 0;
        ulong total = 0;
        foreach (var q in _quarantineEntries)
        {
            if (q.IsSelected)
            {
                count++;
                total += q.Bytes;
            }
        }
        QuarantineSelectedText.Text = $"Selected: {count} item{(count == 1 ? "" : "s")} ({DclutrCoreService.FormatBytes(total)})";
        QuarantineRestoreBtn.IsEnabled = count > 0;
        QuarantinePurgeBtn.IsEnabled = count > 0;
    }

    private async void OnRestoreSelectedQuarantine(object sender, RoutedEventArgs e)
    {
        if (_core is null) return;
        var selected = _quarantineEntries.Where(q => q.IsSelected).ToList();
        if (selected.Count == 0)
        {
            ShowToast("Select Items", "Check one or more quarantined items first.", InfoBarSeverity.Informational);
            return;
        }

        int restored = await Task.Run(() =>
        {
            int ok = 0;
            foreach (var item in selected)
            {
                if (_core.RestoreQuarantine(item.Id)) ok++;
            }
            return ok;
        });

        LoadQuarantineVault();
        RefreshDriveHealthCard();
        ShowToast(
            restored > 0 ? "Restored" : "Restore Failed",
            restored > 0
                ? $"Restored {restored}/{selected.Count} item(s) to their original locations."
                : "Destinations already exist or quarantine entries are missing.",
            restored > 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
    }

    private async void OnPurgeSelectedQuarantine(object sender, RoutedEventArgs e)
    {
        if (_core is null) return;
        var selected = _quarantineEntries.Where(q => q.IsSelected).ToList();
        if (selected.Count == 0)
        {
            ShowToast("Select Items", "Check one or more quarantined items first.", InfoBarSeverity.Informational);
            return;
        }

        ulong totalBytes = 0;
        foreach (var item in selected) totalBytes += item.Bytes;

        var dialog = new ContentDialog
        {
            Title = $"⚠ Permanently delete {selected.Count} quarantined item(s) ({DclutrCoreService.FormatBytes(totalBytes)})?",
            Content = $"Permanently delete {selected.Count} selected item(s) ({DclutrCoreService.FormatBytes(totalBytes)}) from the Quarantine Vault?\n\nThis CANNOT be undone and will free disk space immediately.",
            PrimaryButtonText = "Permanently Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = RootGrid.XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        int purged = await Task.Run(() =>
        {
            int ok = 0;
            foreach (var item in selected)
            {
                if (_core.PurgeQuarantine(item.Id)) ok++;
            }
            return ok;
        });

        LoadQuarantineVault();
        RefreshDriveHealthCard();
        ShowToast(
            purged > 0 ? "Purged from Quarantine" : "Purge Failed",
            purged > 0
                ? $"Permanently deleted {purged}/{selected.Count} item(s) ({DclutrCoreService.FormatBytes(totalBytes)})."
                : "Could not delete selected quarantined items (entries may already be removed or locked).",
            purged > 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
    }

    private async void OnEmptyQuarantineVault(object sender, RoutedEventArgs e)
    {
        if (_core is null) return;
        if (_quarantineEntries.Count == 0)
        {
            ShowToast("Vault Already Empty", "There are no items in the Quarantine Vault.", InfoBarSeverity.Informational);
            return;
        }

        ulong totalBytes = 0;
        foreach (var item in _quarantineEntries) totalBytes += item.Bytes;

        var dialog = new ContentDialog
        {
            Title = $"⚠ Empty Quarantine Vault ({DclutrCoreService.FormatBytes(totalBytes)})?",
            Content = $"Permanently delete all {_quarantineEntries.Count} quarantined item(s) ({DclutrCoreService.FormatBytes(totalBytes)})?\n\nThis CANNOT be undone and will free disk space immediately.",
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
