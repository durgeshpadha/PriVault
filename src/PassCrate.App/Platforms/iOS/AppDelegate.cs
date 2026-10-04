using Foundation;
using PassCrate.Core.Interfaces;
using UIKit;
using Google.SignIn;

namespace PassCrate.App;

[Register("AppDelegate")]
public class AppDelegate : MauiUIApplicationDelegate
{
    private UIView? privacyCover;
    private NSObject? captureObserver;
    private IUITraitChangeRegistration? sceneCaptureRegistration;
    private UIViewController? captureController;
    private bool wasCaptured;

    public void RefreshCaptureState()
    {
        RegisterSceneCaptureObserver(UIApplication.SharedApplication);
        HandleCaptureStateChanged(UIApplication.SharedApplication);
    }

    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
    {
        captureObserver = NSNotificationCenter.DefaultCenter.AddObserver(
            UIScreen.CapturedDidChangeNotification,
            _ => HandleCaptureStateChanged(application));
        return base.FinishedLaunching(application, launchOptions);
    }

    public override void OnResignActivation(UIApplication application)
    {
        base.OnResignActivation(application);
        ShowPrivacyCover(application);
    }

    public override void OnActivated(UIApplication application)
    {
        base.OnActivated(application);
        RegisterSceneCaptureObserver(application);
        HandleCaptureStateChanged(application);
        // MAUI can attach its key window after activation. Re-evaluate after
        // this run-loop turn, including the initial already-captured state.
        MainThread.BeginInvokeOnMainThread(() =>
        {
            RegisterSceneCaptureObserver(application);
            HandleCaptureStateChanged(application);
        });
    }

    public override bool OpenUrl(UIApplication application, NSUrl url, NSDictionary options) =>
        SignIn.SharedInstance.HandleUrl(url) || base.OpenUrl(application, url, options);

    private void ShowPrivacyCover(UIApplication application)
    {
        var window = FindKeyWindow(application);
        if (window is null || privacyCover is not null)
        {
            return;
        }

        privacyCover = new UIView(window.Bounds)
        {
            BackgroundColor = UIColor.FromRGB(11, 17, 32),
            AutoresizingMask = UIViewAutoresizing.FlexibleWidth | UIViewAutoresizing.FlexibleHeight,
        };
        var title = new UILabel(window.Bounds)
        {
            Text = "PassCrate\nVault locked",
            TextColor = UIColor.White,
            TextAlignment = UITextAlignment.Center,
            Lines = 2,
        };
        var boldFont = UIFont.BoldSystemFontOfSize(24);
        if (boldFont is not null)
        {
            title.Font = boldFont;
        }

        privacyCover.AddSubview(title);
        window.AddSubview(privacyCover);
    }

    private void HandleCaptureStateChanged(UIApplication application)
    {
        var captured = IsScreenCaptured(application);
        var captureEnded = wasCaptured && !captured;
        wasCaptured = captured;
        var services = IPlatformApplication.Current?.Services;
        services?.GetService<IVaultSession>()?.SetCaptured(captured);
        if (!captured)
        {
            if (application.ApplicationState == UIApplicationState.Active)
            {
                RemovePrivacyCover();
                if (captureEnded && Shell.Current is not null)
                    MainThread.BeginInvokeOnMainThread(async () => await Shell.Current.GoToAsync("//unlock"));
            }

            return;
        }

        ShowPrivacyCover(application);
        if (Shell.Current?.CurrentPage?.BindingContext is ViewModels.ISensitiveStateViewModel sensitive)
            sensitive.ClearSensitiveState();
        services?.GetService<ICloudSyncScheduler>()?.NotifyVaultLocked();
        services?.GetService<IKeyManagementService>()?.LockVault();
        _ = services?.GetService<ISensitiveClipboardService>()?.ClearAsync();
    }

    private void RemovePrivacyCover()
    {
        privacyCover?.RemoveFromSuperview();
        privacyCover?.Dispose();
        privacyCover = null;
    }

    private void RegisterSceneCaptureObserver(UIApplication application)
    {
        if (!OperatingSystem.IsIOSVersionAtLeast(17, 2))
        {
            return;
        }

        var controller = FindKeyWindow(application)?.RootViewController;
        if (ReferenceEquals(controller, captureController)) return;
        if (captureController is not null && sceneCaptureRegistration is not null)
            captureController.UnregisterForTraitChanges(sceneCaptureRegistration);
        captureController = controller;
        sceneCaptureRegistration = controller?.RegisterForTraitChanges<UITraitSceneCaptureState>(
            (_, _) => HandleCaptureStateChanged(application));
    }

    private static UIWindow? FindKeyWindow(UIApplication application) =>
        application.ConnectedScenes
            .OfType<UIWindowScene>()
            .SelectMany(scene => scene.Windows)
            .FirstOrDefault(window => window.IsKeyWindow);

    private static bool IsScreenCaptured(UIApplication application)
    {
        if (OperatingSystem.IsIOSVersionAtLeast(17, 2))
        {
            var scene = FindKeyWindow(application)?.WindowScene;
            // Until a scene exists there is no safe surface on which to unlock.
            return scene is null || scene.TraitCollection.SceneCaptureState == UISceneCaptureState.Active;
        }

        return UIScreen.MainScreen.Captured;
    }
}
