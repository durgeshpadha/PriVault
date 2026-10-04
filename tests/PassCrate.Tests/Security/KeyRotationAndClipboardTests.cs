using System.Security.Cryptography;
using System.Text;
using PassCrate.Core.Models;
using PassCrate.Core.Security;
using PassCrate.Infrastructure.KeyManagement;
using PassCrate.Infrastructure.Services;
using PassCrate.Infrastructure.Sync;

namespace PassCrate.Tests.Security;

public sealed class KeyRotationAndClipboardTests
{
    private const string OldPhrase = "correct horse battery staple 2026";
    private const string NewPhrase = "new correct horse battery staple 2026";

    [Fact]
    public async Task RotationReencryptsSecretsAndRevokesOldKeyWithoutChangingContent()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(OldPhrase);
        var group = await context.Vault.CreateGroupAsync("Accounts", "A", "#123456");
        var secret = await context.Vault.AddSecretAsync(group.Id, new SecretDocument { Name = "Email", Notes = "private note" });
        var oldKey = context.Session.UseKey(key => key.ToArray());
        await context.Credentials.SetAsync("biometric.envelope.v2", "old shortcut");
        await context.Keys.ChangePassphraseAsync(OldPhrase, NewPhrase);
        var newKey = context.Session.UseKey(key => key.ToArray());
        Assert.NotEqual(oldKey, newKey);
        Assert.Null(await context.Credentials.GetAsync("biometric.envelope.v2"));
        Assert.Equal("private note", (await context.Vault.ReadSecretAsync(secret)).Notes);
        var state = await context.Repository.ExportStateV2Async("test-device");
        foreach (var revision in Assert.Single(state.Secrets).Revisions)
        {
            var payload = revision.Payload!;
            var aad = Encoding.UTF8.GetBytes($"passcrate:secret:{payload.EncryptionVersion}:{payload.Id}:{payload.GroupId}");
            Assert.ThrowsAny<CryptographicException>(() => context.Encryption.Decrypt(payload.EncryptedPayload, oldKey, aad));
            var plaintext = context.Encryption.Decrypt(payload.EncryptedPayload, newKey, aad);
            Assert.Contains("private note", Encoding.UTF8.GetString(plaintext));
            CryptographicOperations.ZeroMemory(plaintext);
        }
        context.Session.Lock();
        await context.Keys.UnlockVaultAsync(NewPhrase);
        Assert.Equal("private note", (await context.Vault.ReadSecretAsync(secret)).Notes);
        CryptographicOperations.ZeroMemory(oldKey);
        CryptographicOperations.ZeroMemory(newKey);
    }

    [Fact]
    public async Task RotationPreservesAllConflictRevisionsAndTombstones()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(OldPhrase);
        var group = await context.Vault.CreateGroupAsync("Accounts", "A", "#123456");
        await context.Vault.AddSecretAsync(group.Id, new SecretDocument { Name = "Email", Notes = "first" });
        var state = await context.Repository.ExportStateV2Async("first-device");
        var envelope = Assert.Single(state.Secrets);
        var first = Assert.Single(envelope.Revisions);
        var secret = first.Payload!;
        var oldKey = context.Session.UseKey(key => key.ToArray());
        var newKey = RandomNumberGenerator.GetBytes(32);
        var aad = Encoding.UTF8.GetBytes($"passcrate:secret:{secret.EncryptionVersion}:{secret.Id}:{secret.GroupId}");
        var second = SyncRevisionFactory.Create(SyncEntityKind.Secret, secret.Id,
            new VersionVector().Increment("second-device"), false, null,
            secret with { EncryptedPayload = context.Encryption.Encrypt("conflicting value"u8, oldKey, aad) }, true);
        var deleted = SyncRevisionFactory.Create<VaultSecret>(SyncEntityKind.Secret, secret.Id,
            new VersionVector().Increment("deleted-device"), true, DateTimeOffset.UtcNow, null, true);
        state = state with { Secrets = [envelope with { Revisions = [first, second, deleted] }] };
        var rotated = DataKeyRotation.Reencrypt(state, oldKey, newKey, context.Encryption);
        var revisions = Assert.Single(rotated.Secrets).Revisions;
        Assert.Equal(3, revisions.Count);
        Assert.Same(deleted, revisions[2]);
        Assert.True(revisions[1].IsConflict);
        Assert.Equal(second.Vector, revisions[1].Vector);
        Assert.NotEqual(second.RevisionId, revisions[1].RevisionId);
        foreach (var revision in revisions.Where(item => item.Payload is not null))
            Assert.ThrowsAny<CryptographicException>(() => context.Encryption.Decrypt(revision.Payload!.EncryptedPayload, oldKey, aad));
        Assert.Equal("conflicting value", Encoding.UTF8.GetString(context.Encryption.Decrypt(revisions[1].Payload!.EncryptedPayload, newKey, aad)));
        CryptographicOperations.ZeroMemory(oldKey);
        CryptographicOperations.ZeroMemory(newKey);
    }

    [Fact]
    public async Task FailedAtomicRotationKeepsOldPassphraseAndRecords()
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(OldPhrase);
        var group = await context.Vault.CreateGroupAsync("Accounts", "A", "#123456");
        var secret = await context.Vault.AddSecretAsync(group.Id, new SecretDocument { Name = "Email", Notes = "kept" });
        await Assert.ThrowsAnyAsync<Exception>(() => context.Keys.RotateDataKeyAsync(OldPhrase, NewPhrase,
            async (oldKey, newKey, metadata, token) =>
            {
                Assert.False(context.Session.IsUnlocked);
                Assert.Throws<VaultLockedException>(() => context.Session.Unlock(oldKey.Span));
                var state = await context.Repository.ExportStateV2Async("test", token);
                var rotated = DataKeyRotation.Reencrypt(state, oldKey, newKey, context.Encryption);
                // Duplicate secret IDs force a transaction failure after metadata replacement.
                rotated = rotated with { Secrets = [rotated.Secrets[0], rotated.Secrets[0]] };
                await context.Repository.CommitPassphraseRotationAsync(metadata, rotated, null, token);
            }));
        await context.Keys.VerifyPassphraseAsync(OldPhrase);
        Assert.Equal("kept", (await context.Vault.ReadSecretAsync(secret)).Notes);
        await Assert.ThrowsAsync<VaultUnlockException>(() => context.Keys.VerifyPassphraseAsync(NewPhrase));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CommittedRotationRemainsUsableAfterBackgroundingOrPostCommitFailure(bool background)
    {
        await using var context = await TestContext.CreateAsync();
        await context.Keys.InitializeVaultAsync(OldPhrase);
        var group = await context.Vault.CreateGroupAsync("Accounts", "A", "#123456");
        var secretId = await context.Vault.AddSecretAsync(group.Id, new SecretDocument { Name = "Email", Notes = "committed" });
        var operation = context.Keys.RotateDataKeyAsync(OldPhrase, NewPhrase,
            async (oldKey, newKey, metadata, token) =>
            {
                var state = await context.Repository.ExportStateV2Async("test", token);
                var rotated = DataKeyRotation.Reencrypt(state, oldKey, newKey, context.Encryption);
                await context.Repository.CommitPassphraseRotationAsync(metadata, rotated, null, token);
                if (background) context.Session.SetForeground(false);
                else throw new IOException("post-commit notification failed");
            });
        if (background)
        {
            await operation;
            Assert.False(context.Session.IsUnlocked);
            context.Session.SetForeground(true);
        }
        else
        {
            await Assert.ThrowsAsync<IOException>(() => operation);
            Assert.Equal("committed", (await context.Vault.ReadSecretAsync(secretId)).Notes);
            context.Session.Lock();
        }
        await context.Keys.UnlockVaultAsync(NewPhrase);
        Assert.Equal("committed", (await context.Vault.ReadSecretAsync(secretId)).Notes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ClipboardRetriesTransientReadAndClearFailures(bool failRead)
    {
        using var session = new VaultSession();
        session.Unlock(RandomNumberGenerator.GetBytes(32));
        var clipboard = new FakeClipboard { FailReads = failRead ? 2 : 0, FailClears = failRead ? 0 : 2 };
        var service = new RetryingSensitiveClipboard(session, clipboard, TimeSpan.FromMilliseconds(10));
        await service.CopyAsync("secret", TimeSpan.Zero);
        await clipboard.Cleared.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(string.Empty, clipboard.Value);
        Assert.True(clipboard.ReadCount >= 3);
    }

    [Fact]
    public async Task ClipboardExplicitFailureSchedulesRetryAndPreservesExternalText()
    {
        using var session = new VaultSession();
        session.Unlock(RandomNumberGenerator.GetBytes(32));
        var clipboard = new FakeClipboard();
        var service = new RetryingSensitiveClipboard(session, clipboard, TimeSpan.FromMilliseconds(10));
        await service.CopyAsync("secret", TimeSpan.FromHours(1));
        clipboard.FailReads = 1;
        await Assert.ThrowsAsync<IOException>(() => service.ClearAsync());
        clipboard.Value = "text from another app";
        await clipboard.ReadAfterFailure.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await service.ClearAsync();
        Assert.Equal("text from another app", clipboard.Value);
        Assert.False(clipboard.Cleared.Task.IsCompleted);
    }

    [Fact]
    public async Task ClipboardOldRetryCannotClearNewCopy()
    {
        using var session = new VaultSession();
        session.Unlock(RandomNumberGenerator.GetBytes(32));
        var clipboard = new FakeClipboard();
        var service = new RetryingSensitiveClipboard(session, clipboard, TimeSpan.FromHours(1));
        await service.CopyAsync("old", TimeSpan.FromHours(1));
        clipboard.FailReads = 1;
        await Assert.ThrowsAsync<IOException>(() => service.ClearAsync());
        await service.CopyAsync("new", TimeSpan.FromHours(1));
        Assert.Equal("new", clipboard.Value);
        await service.ClearAsync();
        Assert.Equal(string.Empty, clipboard.Value);
    }

    private sealed class FakeClipboard : IClipboardAccess
    {
        public string? Value { get; set; }
        public int FailReads { get; set; }
        public int FailClears { get; set; }
        public int ReadCount { get; private set; }
        private bool _failed;
        public TaskCompletionSource Cleared { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReadAfterFailure { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<string?> GetTextAsync()
        {
            ReadCount++;
            if (FailReads > 0) { FailReads--; _failed = true; throw new IOException("clipboard unavailable"); }
            if (_failed) ReadAfterFailure.TrySetResult();
            return Task.FromResult(Value);
        }
        public Task SetTextAsync(string value)
        {
            if (value.Length == 0 && FailClears > 0) { FailClears--; throw new IOException("clipboard unavailable"); }
            Value = value;
            if (value.Length == 0) Cleared.TrySetResult();
            return Task.CompletedTask;
        }
    }
}
