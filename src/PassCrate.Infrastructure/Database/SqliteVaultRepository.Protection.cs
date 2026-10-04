using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PassCrate.Core.Interfaces;
using PassCrate.Core.Models;
using PassCrate.Core.Security;
using PassCrate.Infrastructure.Encryption;

namespace PassCrate.Infrastructure.Database;

public sealed partial class SqliteVaultRepository
{
    private const string StorageKeyAlias = "passcrate.storage.v4";
    private readonly IDeviceKeyProtectionService _deviceProtection;
    private readonly IEncryptionService _storageEncryption = new AesGcmEncryptionService();
    private byte[]? _storageKey;

    private async Task InitializeStorageProtectionAsync(CancellationToken token)
    {
        await _database.ExecuteScalarAsync<int>("PRAGMA secure_delete = ON").ConfigureAwait(false);
        var protection = await _database.FindAsync<StorageProtectionEntity>(1).ConfigureAwait(false);
        if (protection is null && await _database.FindAsync<VaultMetadataEntity>(1).ConfigureAwait(false) is null)
            return; // A welcome/reset screen must not create device keys.
        if (protection is null)
        {
            var key = RandomNumberGenerator.GetBytes(SecurityDefaults.KeySize);
            try
            {
                var wrapped = await _deviceProtection.ProtectAsync(key,
                    DeviceKeyProtectionPolicy.DeviceOnly, StorageKeyAlias, token).ConfigureAwait(false);
                // Verify platform persistence before touching any existing record.
                var verification = await _deviceProtection.UnprotectAsync(wrapped, token).ConfigureAwait(false);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(key, verification))
                        throw new CryptographicException("Storage key verification failed.");
                }
                finally { CryptographicOperations.ZeroMemory(verification); }
                protection = new StorageProtectionEntity
                {
                    ProtectedKeyJson = JsonSerializer.Serialize(wrapped, JsonOptions),
                };
                await _database.InsertAsync(protection).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        var payload = Deserialize<DeviceProtectedPayload>(protection.ProtectedKeyJson);
        if (payload.KeyAlias != StorageKeyAlias || payload.Policy != DeviceKeyProtectionPolicy.DeviceOnly)
            throw new VaultCorruptedException();
        ClearStorageKey();
        try { _storageKey = await _deviceProtection.UnprotectAsync(payload, token).ConfigureAwait(false); }
        catch (DeviceKeyUnavailableException) when (protection.MigrationComplete)
        {
            // Keep metadata/reset/recovery navigation available; protected reads
            // and writes still fail closed without the device key.
            await CompleteProtectionCleanupAsync(protection).ConfigureAwait(false);
            return;
        }
        if (_storageKey.Length != SecurityDefaults.KeySize)
        {
            ClearStorageKey();
            throw new VaultCorruptedException();
        }

        if (!protection.MigrationComplete)
        {
            // SQLite rolls back all changes together if migration is interrupted.
            await _database.RunInTransactionAsync(connection =>
            {
                foreach (var group in connection.Table<GroupEntity>().ToArray())
                {
                    group.Name = Seal(group.Name, $"name:{group.Id}");
                    group.Icon = Seal(group.Icon, $"icon:{group.Id}");
                    group.Color = Seal(group.Color, $"color:{group.Id}");
                    connection.Update(group);
                }
                foreach (var secret in connection.Table<SecretEntity>().ToArray())
                {
                    secret.Name = Seal(secret.Name, $"name:{secret.Id}");
                    secret.SearchableFieldNames = Seal(secret.SearchableFieldNames, $"labels:{secret.Id}");
                    connection.Update(secret);
                }
                foreach (var config in connection.Table<CloudSyncConfigurationEntity>().ToArray())
                {
                    config.RecoveryJson = Seal(config.RecoveryJson, $"recovery:{config.VaultId}");
                    connection.Update(config);
                }
                foreach (var revision in connection.Table<SyncRecordRevisionEntity>().ToArray())
                {
                    if (revision.PayloadJson is not null)
                        revision.PayloadJson = Seal(revision.PayloadJson,
                            $"revision:{revision.EntityKind}:{revision.RecordId}:{revision.RevisionId}");
                    connection.Update(revision);
                }
                protection.MigrationComplete = true;
                protection.CleanupPending = true;
                connection.Update(protection);
            }).ConfigureAwait(false);
        }

        await CompleteProtectionCleanupAsync(protection).ConfigureAwait(false);
    }

    private async Task CompleteProtectionCleanupAsync(StorageProtectionEntity protection)
    {
        if (protection.CleanupPending)
        {
            // Repeat after a crash until old logical pages/journals are reclaimed.
            // This cannot erase historical backups or guarantee flash-cell erasure.
            await _database.ExecuteScalarAsync<int>("PRAGMA wal_checkpoint(TRUNCATE)").ConfigureAwait(false);
            await _database.ExecuteScalarAsync<string>("PRAGMA journal_mode = DELETE").ConfigureAwait(false);
            await _database.ExecuteAsync("VACUUM").ConfigureAwait(false);
            protection.CleanupPending = false;
            await _database.UpdateAsync(protection).ConfigureAwait(false);
        }
    }

    private string Seal(string value, string context)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return JsonSerializer.Serialize(_storageEncryption.Encrypt(bytes,
                _storageKey ?? throw new DeviceKeyUnavailableException(),
                Encoding.UTF8.GetBytes("passcrate:storage:v4:" + context)), JsonOptions);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private string Unseal(string value, string context)
    {
        var bytes = _storageEncryption.Decrypt(Deserialize<EncryptedPayload>(value),
            _storageKey ?? throw new DeviceKeyUnavailableException(),
            Encoding.UTF8.GetBytes("passcrate:storage:v4:" + context));
        try { return Encoding.UTF8.GetString(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private void ClearStorageKey()
    {
        if (_storageKey is not null) CryptographicOperations.ZeroMemory(_storageKey);
        _storageKey = null;
    }
}
