using PassCrate.Core.Interfaces;
using PassCrate.Infrastructure.Services;

namespace PassCrate.App.Services;

public sealed class ApplicationResetService(
    IVaultRepository repository,
    IVaultSession session,
    IDeviceCredentialStore credentials,
    IDeviceKeyProtectionService deviceKeys,
    ISensitiveClipboardService clipboard,
    ICloudSyncService cloudSync,
    ISyncRepository syncRepository,
    ICloudAuthorizationService cloudAuthorization,
    IAutoLockService autoLock,
    IInstallationStateStore installationState,
    HttpClient httpClient,
    ResetJournal resetJournal) : IApplicationResetService
{
    public async Task ResetAsync(CancellationToken cancellationToken = default)
    {
        // Destructive confirmation is owned by the caller. Once started, local
        // cleanup is deliberately non-cancellable and the independent journal
        // forces retry at startup after an interruption.
        cancellationToken.ThrowIfCancellationRequested();
        resetJournal.Begin();
        cloudSync.CancelActiveSync();
        session.Lock();
        using var pause = await cloudSync.PauseForResetAsync();
        PassCrate.Core.Models.CloudProviderKind? provider = null;
        try
        {
            provider = (await syncRepository.GetConfigurationAsync(CancellationToken.None))?.Provider;
        }
        catch
        {
            // A damaged sync configuration cannot block local destruction.
        }
        string? dropboxRevocationToken = null;
        if (provider == PassCrate.Core.Models.CloudProviderKind.Dropbox)
        {
            using var captureTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            try
            {
                dropboxRevocationToken = await cloudAuthorization.GetAccessTokenAsync(
                    provider.Value,
                    captureTimeout.Token);
            }
            catch
            {
            }
        }
        // Clipboard failure cannot retain the encrypted database or keys.
        // Keep the journal pending on any failed stage, but attempt all stages.
        await resetJournal.FinishAsync([
            () => clipboard.ClearAsync(CancellationToken.None),
            () => repository.DeleteAllAsync(CancellationToken.None),
            () => deviceKeys.DeleteAllKeysAsync(CancellationToken.None),
            () => credentials.RemoveNamespaceAsync(CancellationToken.None),
            () =>
            {
                installationState.ClearUserPreferencesForReset();
                autoLock.UpdateTimeout(PassCrate.Core.Models.AutoLockTimeout.OneMinute);
                cloudSync.ResetLocalState();
                ClearCacheDirectory();
                return Task.CompletedTask;
            },
        ]);

        try
        {
            if (provider == PassCrate.Core.Models.CloudProviderKind.Dropbox &&
                !string.IsNullOrWhiteSpace(dropboxRevocationToken))
            {
                using var request = new HttpRequestMessage(
                    HttpMethod.Post,
                    "https://api.dropboxapi.com/2/auth/token/revoke");
                request.Headers.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue(
                        "Bearer",
                        dropboxRevocationToken);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                using var response = await httpClient.SendAsync(request, timeout.Token);
            }
            else if (provider is not null)
            {
                await cloudAuthorization.DisconnectAsync(
                    provider.Value,
                    CancellationToken.None);
            }
        }
        catch
        {
            // Provider revocation is best effort and can never retain local data.
        }
    }

    private static void ClearCacheDirectory()
    {
        var cacheRoot = Path.GetFullPath(FileSystem.CacheDirectory);
        if (!Directory.Exists(cacheRoot)) return;
        foreach (var file in Directory.EnumerateFiles(cacheRoot, "*", SearchOption.AllDirectories))
        {
            var resolved = Path.GetFullPath(file);
            if (Path.GetRelativePath(cacheRoot, resolved).StartsWith("..", StringComparison.Ordinal))
            {
                throw new IOException("Cache cleanup escaped its directory.");
            }
            File.Delete(resolved);
        }
    }
}
