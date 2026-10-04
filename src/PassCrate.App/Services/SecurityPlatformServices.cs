using PassCrate.Core.Interfaces;
using PassCrate.Core.Security;
using PassCrate.Infrastructure.Services;
#if ANDROID
using Android.App;
#elif IOS
using Foundation;
#endif

namespace PassCrate.App.Services;

public sealed class LocalDataPathProvider : ILocalDataPathProvider
{
    public LocalDataPathProvider()
    {
#if ANDROID
        var directory = Android.App.Application.Context.NoBackupFilesDir?.AbsolutePath
            ?? throw new InvalidOperationException("Android no-backup storage is unavailable.");
#elif IOS
        var directory = NSSearchPath.GetDirectories(
            NSSearchPathDirectory.ApplicationSupportDirectory,
            NSSearchPathDomain.User)[0];
#else
        var directory = FileSystem.AppDataDirectory;
#endif
        Directory.CreateDirectory(directory);
        DatabasePath = Path.Combine(directory, "passcrate.db3");
        ReapplyBackupExclusion();
    }

    public string DatabasePath { get; }

    public void ReapplyBackupExclusion()
    {
#if IOS
        using var url = NSUrl.FromFilename(Path.GetDirectoryName(DatabasePath)!);
        using var excluded = NSNumber.FromBoolean(true);
        var applied = url.SetResource(NSUrl.IsExcludedFromBackupKey, excluded, out var writeError);
        using (writeError)
        {
            if (!applied || writeError is not null)
                throw new IOException("Could not exclude vault storage from iOS backup.");
        }
        // Use a fresh URL so a cached resource value cannot mask a failed write.
        using var verificationUrl = NSUrl.FromFilename(Path.GetDirectoryName(DatabasePath)!);
        var read = verificationUrl.TryGetResource(NSUrl.IsExcludedFromBackupKey, out var value, out var readError);
        using (value)
        using (readError)
        {
            if (!read || readError is not null || value is not NSNumber number || !number.BoolValue)
                throw new IOException("Could not verify iOS backup exclusion for vault storage.");
        }
#endif
    }
}

public sealed class MauiClipboardAccess : IClipboardAccess
{
    public Task<string?> GetTextAsync() => MainThread.InvokeOnMainThreadAsync(() => Clipboard.Default.GetTextAsync());
    public Task SetTextAsync(string value) => MainThread.InvokeOnMainThreadAsync(() => Clipboard.Default.SetTextAsync(value));
}

public sealed class UserErrorMessageMapper : IUserErrorMessageMapper
{
    public string ToUserMessage(Exception exception) => exception switch
    {
        AuthenticationFailedException => "Authentication was not completed. Try again.",
        UserInputValidationException validation => validation.Message,
        CredentialValidationException validation => validation.Message,
        VaultUnlockException => "That passphrase did not unlock your vault. Check it and try again.",
        VaultUnlockThrottledException throttled => throttled.Message,
        DeviceKeyUnavailableException => "This device can no longer open the saved vault. Restore a cloud backup or reset PassCrate.",
        CloudProviderConfigurationException configuration => configuration.Message,
        CloudAuthorizationRequiredException => "Reconnect your Google Drive or Dropbox account to continue.",
        CloudQuotaException => "Your cloud storage is temporarily unavailable or full. Try again later or free some space.",
        CloudResourceLimitException => "PassCrate found too much cloud data to process safely. Remove old backups and try again.",
        CloudRestoreFailedException => "That passphrase could not open this cloud backup. Check it and try again.",
        CloudKeyChangedException => "The cloud vault key has changed or its latest backup is unreadable. Preserve any unsynced changes, then restore the current backup using the new passphrase.",
        CloudSnapshotUnavailableException => "No usable PassCrate backup was found in this cloud account.",
        CloudVaultMismatchException => "This cloud account already contains a backup for a different PassCrate vault.",
        GroupNotEmptyException => "Move the secrets in this group before deleting it.",
        TimeoutException => "This is taking longer than expected. Try again; your changes on this device are safe.",
        HttpRequestException => "PassCrate could not reach the cloud service. Your changes on this device are safe.",
        IOException => "PassCrate could not read or save data on this device. Try again.",
        _ => "PassCrate could not complete this action. Try again.",
    };
}

public interface IFirstLaunchSecurityService
{
    Task EnsureCleanInstallAsync(CancellationToken cancellationToken = default);
}

public sealed class FirstLaunchSecurityService(
    IDeviceCredentialStore credentials,
    IDeviceKeyProtectionService deviceKeys,
    IGoogleDrivePlatformAuthorization googleAuthorization,
    IVaultRepository repository,
    IInstallationStateStore installationState,
    ResetJournal resetJournal,
    IApplicationResetService resetService) : IFirstLaunchSecurityService
{
    public async Task EnsureCleanInstallAsync(CancellationToken cancellationToken = default)
    {
        if (resetJournal.IsPending)
            await resetService.ResetAsync(CancellationToken.None).ConfigureAwait(false);
        if (installationState.IsCleanupComplete)
        {
            await repository.InitializeAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        await repository.InitializeAsync(cancellationToken);
        var hasLocalVault = await repository.GetVaultMetadataAsync(cancellationToken) is not null;
        if (!InstallationSecurityPolicy.ShouldClearDeviceSecurityState(
                installationState.IsCleanupComplete,
                hasLocalVault))
        {
            // A missing preference can follow an in-app reset or preference migration.
            // Vault metadata is authoritative: never destroy keys for an existing vault.
            installationState.MarkCleanupComplete();
            return;
        }

        await credentials.RemoveNamespaceAsync(cancellationToken);
        await deviceKeys.DeleteAllKeysAsync(cancellationToken);
        try
        {
            await googleAuthorization.DisconnectAsync(cancellationToken);
        }
        catch
        {
            // The platform may not have an active account/activity on first boot.
            // Local credential cleanup remains authoritative.
        }

        installationState.MarkCleanupComplete();
    }
}
