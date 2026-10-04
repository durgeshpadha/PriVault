using PassCrate.App.Services;
using PassCrate.Core.Interfaces;

namespace PassCrate.App;

public partial class App : Application
{
    private readonly AppShell _shell;
    private readonly IKeyManagementService _keyManagement;
    private readonly IAutoLockService _autoLock;
    private readonly ICloudSyncScheduler _cloudSync;
    private readonly ISensitiveClipboardService _clipboard;
    private readonly IFirstLaunchSecurityService _firstLaunchSecurity;
    private readonly IVaultSession _session;

    public App(
        AppShell shell,
        IKeyManagementService keyManagement,
        IAutoLockService autoLock,
        ICloudSyncScheduler cloudSync,
        ISensitiveClipboardService clipboard,
        IFirstLaunchSecurityService firstLaunchSecurity,
        IVaultSession session)
    {
        InitializeComponent();
        _shell = shell;
        _keyManagement = keyManagement;
        _autoLock = autoLock;
        _cloudSync = cloudSync;
        _clipboard = clipboard;
        _firstLaunchSecurity = firstLaunchSecurity;
        _session = session;
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var window = new Window(new ContentPage
        {
            Content = new ActivityIndicator { IsRunning = true, VerticalOptions = LayoutOptions.Center },
        });
        window.Created += async (_, _) => await InitializeWindowAsync(window);
        window.Activated += OnActivated;
        window.Deactivated += OnDeactivated;
        window.Stopped += (_, _) =>
        {
            _session.SetForeground(false);
            _cloudSync.NotifyBackgrounded();
            _ = _clipboard.ClearAsync();
        };
        return window;
    }

    private async Task InitializeWindowAsync(Window window)
    {
        try
        {
            await _firstLaunchSecurity.EnsureCleanInstallAsync();
            window.Page = _shell;
            _autoLock.Start();
            RefreshCaptureState();
        }
        catch
        {
            _keyManagement.LockVault();
            var retry = new Button { Text = "Retry secure startup" };
            retry.Clicked += async (_, _) =>
            {
                retry.IsEnabled = false;
                await InitializeWindowAsync(window);
            };
            window.Page = new ContentPage
            {
                Content = new VerticalStackLayout
                {
                    Padding = 24,
                    VerticalOptions = LayoutOptions.Center,
                    Children =
                    {
                        new Label { Text = "PassCrate must finish secure startup before opening your vault." },
                        retry,
                    },
                },
            };
        }
    }

    private void OnDeactivated(object? sender, EventArgs eventArgs)
    {
        // Native authentication can deactivate without backgrounding. Stopped
        // always invalidates it; iOS also covers the inactive window.
        if (_session.IsPlatformAuthenticationInProgress) return;
        var wasUnlocked = _keyManagement.IsUnlocked;
        _session.SetForeground(false);
        _cloudSync.NotifyBackgrounded();
        _ = _clipboard.ClearAsync();
        if (Shell.Current?.CurrentPage?.BindingContext is ViewModels.ISensitiveStateViewModel sensitive)
        {
            sensitive.ClearSensitiveState();
        }
        if (!wasUnlocked)
        {
            return;
        }

        _keyManagement.LockVault();
        _autoLock.NotifyActivity();
        MainThread.BeginInvokeOnMainThread(async () => await _shell.GoToAsync("//unlock"));
    }

    private void OnActivated(object? sender, EventArgs eventArgs)
    {
        _session.SetForeground(true);
        RefreshCaptureState();
        _cloudSync.NotifyForegrounded();
    }

    private static void RefreshCaptureState()
    {
#if IOS
        (UIKit.UIApplication.SharedApplication.Delegate as AppDelegate)?.RefreshCaptureState();
#endif
    }
}
