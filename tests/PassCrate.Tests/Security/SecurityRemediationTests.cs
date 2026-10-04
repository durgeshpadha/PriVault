using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PassCrate.Core.Interfaces;
using PassCrate.Core.Models;
using PassCrate.Core.Security;
using PassCrate.Infrastructure.Database;
using PassCrate.Infrastructure.KeyManagement;
using PassCrate.Infrastructure.Services;
using PassCrate.Infrastructure.Sync;
using SQLite;

namespace PassCrate.Tests.Security;

public sealed class SecurityRemediationTests
{
    private const string Passphrase = "correct horse battery staple 2026";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task LocalRecoveryRequiresOriginalDeviceKeyButCloudRecoveryRemainsPortable()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        var config = await ConfigureAsync(context);
        Assert.Equal(JsonSerializer.Serialize(config.Recovery, Json),
            JsonSerializer.Serialize((await context.Repository.GetConfigurationAsync())!.Recovery, Json));
        using (var database = new SQLiteConnection(context.DatabasePath))
        {
            var stored = database.ExecuteScalar<string>("SELECT RecoveryJson FROM CloudSyncConfiguration");
            Assert.DoesNotContain("recoveryKdf", stored);
            Assert.DoesNotContain(Convert.ToBase64String(config.Recovery.RecoveryKdf.Salt), stored);
        }
        var freshDevice = new TestDeviceKeyProtectionService(context.Encryption);
        await using var copied = new SqliteVaultRepository(context.DatabasePath, context.Encryption,
            new VaultSession(), freshDevice);
        await copied.InitializeAsync();
        Assert.NotNull(await copied.GetVaultMetadataAsync()); // Recovery/reset screen still works.
        await Assert.ThrowsAsync<DeviceKeyUnavailableException>(() => copied.GetConfigurationAsync());
        var kek = await context.Kdf.DeriveKeyAsync(Passphrase, config.Recovery.RecoveryKdf.Salt, config.Recovery.RecoveryKdf);
        var dek = context.Encryption.Decrypt(config.Recovery.WrappedDataEncryptionKey, kek,
            Encoding.UTF8.GetBytes("passcrate:cloud-recovery:v2:" + config.VaultId));
        try { Assert.Equal(context.Session.UseKey(key => key.ToArray()), dek); }
        finally { CryptographicOperations.ZeroMemory(kek); CryptographicOperations.ZeroMemory(dek); }
    }

    [Fact]
    public async Task MetadataAndRevisionsAreEncryptedAndSearchSurvivesReopen()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        var group = await context.Vault.CreateGroupAsync("private-group-canary", "x", "#123456");
        await context.Vault.AddSecretAsync(group.Id, new SecretDocument
        {
            Name = "private-title-canary",
            Fields = [new SecretField { Key = "private-label-canary", Value = "private-value-canary" }],
            Notes = "private-notes-canary",
        });
        await ConfigureAsync(context);
        await context.Repository.InitializeRecordVectorsAsync("test-device");
        await using var reopened = new SqliteVaultRepository(context.DatabasePath, context.Encryption,
            context.Session, context.DeviceProtection);
        await reopened.InitializeAsync();
        Assert.Single((await reopened.SearchAsync("PRIVATE-LABEL")).Secrets);
        Assert.Equal(group.Name, (await reopened.GetGroupsAsync())[0].Name);
        Assert.NotEmpty((await reopened.ExportStateV2Async("test-device")).Secrets);
        AssertCanariesAbsent(context.DatabasePath, "private-group-canary", "private-title-canary",
            "private-label-canary", "private-value-canary", "private-notes-canary");
    }

    [Fact]
    public async Task LegacyMigrationPreservesVaultAndRemovesOldLogicalPages()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        var group = await context.Vault.CreateGroupAsync("migration-group-canary", "x", "#123456");
        var id = await context.Vault.AddSecretAsync(group.Id, new SecretDocument
        {
            Name = "migration-title-canary",
            Fields = [new SecretField { Key = "migration-label-canary", Value = "preserved-value" }],
        });
        var config = await ConfigureAsync(context);
        var state = await context.Repository.ExportStateV2Async("test-device");
        await context.Repository.DisposeAsync();
        using (var database = new SQLiteConnection(context.DatabasePath))
        {
            database.ExecuteScalar<int>("PRAGMA secure_delete = OFF");
            database.Execute("UPDATE Groups SET Name = ?, Icon = ?, Color = ?", group.Name, group.Icon, group.Color);
            database.Execute("UPDATE Secrets SET Name = ?, SearchableFieldNames = ?", "migration-title-canary", "migration-label-canary");
            database.Execute("UPDATE CloudSyncConfiguration SET RecoveryJson = ?", JsonSerializer.Serialize(config.Recovery, Json));
            foreach (var revision in state.Groups.SelectMany(item => item.Revisions))
                database.Execute("UPDATE SyncRecordRevisions SET PayloadJson = ? WHERE RevisionId = ?", JsonSerializer.Serialize(revision.Payload, Json), revision.RevisionId);
            foreach (var revision in state.Secrets.SelectMany(item => item.Revisions))
                database.Execute("UPDATE SyncRecordRevisions SET PayloadJson = ? WHERE RevisionId = ?", JsonSerializer.Serialize(revision.Payload, Json), revision.RevisionId);
            database.Execute("DROP TABLE StorageProtection");
        }
        await using var migrated = new SqliteVaultRepository(context.DatabasePath, context.Encryption, context.Session, context.DeviceProtection);
        await migrated.InitializeAsync();
        Assert.Single((await migrated.SearchAsync("migration-label")).Secrets);
        Assert.Equal(group.Name, (await migrated.GetGroupsAsync())[0].Name);
        Assert.Equal(config.VaultId, (await migrated.GetConfigurationAsync())!.VaultId);
        var vault = new VaultService(migrated, context.Encryption, context.Session, new NullCloudSyncScheduler());
        Assert.Equal("preserved-value", (await vault.ReadSecretAsync(id)).Fields[0].Value);
        Assert.Equal(state.Secrets.Count, (await migrated.ExportStateV2Async("test-device")).Secrets.Count);
        AssertCanariesAbsent(context.DatabasePath, "migration-group-canary", "migration-title-canary", "migration-label-canary");
    }

    [Fact]
    public async Task DelayedUnlockCannotUndoLockEvenAfterForegroundReturns()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        context.Keys.LockVault();
        var paused = new PausedKdf(context.Kdf);
        var keys = new KeyManagementService(paused, new TestParameterProvider(), context.Encryption,
            context.Repository, context.Session, context.DeviceProtection, context.Credentials);
        var pending = keys.UnlockVaultAsync(Passphrase);
        await paused.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        context.Session.SetForeground(false);
        context.Session.SetForeground(true);
        paused.Resume.SetResult();
        await Assert.ThrowsAsync<VaultLockedException>(() => pending);
        Assert.False(context.Session.IsUnlocked);
        await context.Keys.UnlockVaultAsync(Passphrase);
        Assert.True(context.Session.IsUnlocked);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CaptureAndBackgroundBlockAuthenticationAndInvalidateOldOperations(bool capture)
    {
        using var session = new VaultSession();
        var generation = session.Generation;
        if (capture) session.SetCaptured(true); else session.SetForeground(false);
        Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], generation));
        Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], session.Generation));
        if (capture) session.SetCaptured(false); else session.SetForeground(true);
        Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], generation));
        session.Unlock(new byte[32], session.Generation);
        Assert.True(session.IsUnlocked);
    }

    [Fact]
    public async Task ConcurrentFailuresCannotSkipThePassphraseThrottle()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        context.Keys.LockVault();
        var failures = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            Record.ExceptionAsync(() => context.Keys.UnlockVaultAsync("incorrect but long enough passphrase"))));
        Assert.Equal(5, failures.Count(error => error is VaultUnlockException));
        Assert.Single(failures, error => error is VaultUnlockThrottledException);
        Assert.Equal(5, (await context.Repository.GetVaultMetadataAsync())!.FailedUnlockAttempts);
    }

    [Fact]
    public async Task DelayedCreationCannotActivateAfterLock()
    {
        await using var context = await TestContext.CreateAsync();
        var paused = new PausedKdf(context.Kdf);
        var keys = new KeyManagementService(paused, new TestParameterProvider(), context.Encryption,
            context.Repository, context.Session, context.DeviceProtection, context.Credentials);
        var pending = keys.InitializeVaultAsync(Passphrase);
        await paused.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        keys.LockVault();
        paused.Resume.SetResult();
        await Assert.ThrowsAsync<VaultLockedException>(() => pending);
        Assert.False(context.Session.IsUnlocked);
        Assert.Null(await context.Repository.GetVaultMetadataAsync());
    }

    [Fact]
    public void NativeAuthenticationDoesNotOverrideCaptureOrActualBackgrounding()
    {
        using var session = new VaultSession();
        var generation = session.Generation;
        using (session.EnterPlatformAuthentication())
        {
            Assert.True(session.IsPlatformAuthenticationInProgress);
            session.SetForeground(false);
            session.SetForeground(true);
            Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], generation));
            session.SetCaptured(true);
            Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], session.Generation));
        }
        Assert.False(session.IsPlatformAuthenticationInProgress);
    }

    [Fact]
    public void CompetingAuthenticationCannotReplaceAnAlreadyActivatedSession()
    {
        using var session = new VaultSession();
        var generation = session.Generation;
        session.Unlock(new byte[32], generation);
        Assert.Throws<VaultLockedException>(() => session.Unlock(new byte[32], generation));
        Assert.True(session.IsUnlocked);
    }

    [Fact]
    public async Task LockedServiceAndStaleConfirmationCannotReadOrMutate()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(Passphrase);
        var group = await context.Vault.CreateGroupAsync("Protected", "x", "#123456");
        var id = await context.Vault.AddSecretAsync(group.Id, new SecretDocument { Name = "Protected" });
        using (context.Session.EnterOperation())
        {
            context.Keys.LockVault();
            // Simulate another successful unlock while an old confirmation is open.
            await context.Keys.UnlockVaultAsync(Passphrase);
            await Assert.ThrowsAsync<VaultLockedException>(() => context.Vault.DeleteSecretAsync(id));
        }
        context.Keys.LockVault();
        await Assert.ThrowsAsync<VaultLockedException>(() => context.Vault.GetGroupsAsync());
        await Assert.ThrowsAsync<VaultLockedException>(() => context.Vault.SearchAsync("Protected"));
        await Assert.ThrowsAsync<VaultLockedException>(() => context.Vault.DeleteSecretAsync(id));
        await Assert.ThrowsAsync<VaultLockedException>(() => context.Vault.CreateGroupAsync("Blocked", "x", "#123456"));
        await Assert.ThrowsAsync<VaultLockedException>(() => context.Repository.DeleteSecretAsync(id));
        await context.Keys.UnlockVaultAsync(Passphrase);
        Assert.Equal("Protected", (await context.Vault.ReadSecretAsync(id)).Name);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task ResetAttemptsEveryStageAndResumesAfterFailure(int failingStage)
    {
        var path = Path.Combine(Path.GetTempPath(), $"passcrate-reset-{Guid.NewGuid():N}");
        var journal = new ResetJournal(path);
        try
        {
            journal.Begin();
            var visited = new List<int>();
            await Assert.ThrowsAsync<AggregateException>(() => journal.FinishAsync(
                Enumerable.Range(0, 4).Select<int, Func<Task>>(index => () =>
                {
                    visited.Add(index);
                    return index == failingStage ? Task.FromException(new IOException()) : Task.CompletedTask;
                })));
            Assert.Equal([0, 1, 2, 3], visited);
            var restarted = new ResetJournal(path);
            Assert.True(restarted.IsPending);
            await restarted.FinishAsync([() => Task.CompletedTask]);
            Assert.False(restarted.IsPending);
        }
        finally { File.Delete(path); }
    }

    private static async Task<CloudSyncConfiguration> ConfigureAsync(TestContext context)
    {
        var snapshots = new CloudSnapshotService(context.Kdf, new TestParameterProvider(), context.Encryption);
        var dek = context.Session.UseKey(key => key.ToArray());
        try
        {
            var config = new CloudSyncConfiguration
            {
                IsEnabled = true, Provider = CloudProviderKind.Dropbox, VaultId = "test-vault", DeviceId = "test-device",
                Recovery = await snapshots.CreateRecoveryEnvelopeAsync("test-vault", Passphrase, dek),
            };
            await context.Repository.SaveConfigurationAsync(config);
            return config;
        }
        finally { CryptographicOperations.ZeroMemory(dek); }
    }

    private static void AssertCanariesAbsent(string path, params string[] canaries)
    {
        foreach (var file in new[] { path, path + "-wal", path + "-shm", path + "-journal" }.Where(File.Exists))
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            var text = Encoding.UTF8.GetString(buffer.ToArray());
            foreach (var canary in canaries) Assert.DoesNotContain(canary, text, StringComparison.Ordinal);
        }
    }

    private sealed class PausedKdf(IKeyDerivationService inner) : IKeyDerivationService
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task<byte[]> DeriveKeyAsync(string secret, byte[] salt, KeyDerivationParameters parameters,
            CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            return await inner.DeriveKeyAsync(secret, salt, parameters, cancellationToken);
        }
    }
}
