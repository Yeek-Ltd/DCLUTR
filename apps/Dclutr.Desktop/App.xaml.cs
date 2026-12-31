using Microsoft.UI.Xaml;

namespace Dclutr.Desktop;

public partial class App : Application
{
    private static Mutex? _instanceMutex;
    private Window? _mainWindow;

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            _instanceMutex = new Mutex(false, @"Global\DCLUTR_App_Instance_7B6F5C42");
        }
        catch
        {
            try
            {
                _instanceMutex = new Mutex(false, @"Local\DCLUTR_App_Instance_7B6F5C42");
            }
            catch { }
        }

        _mainWindow = new MainWindow();
        _mainWindow.Activate();
    }
}
