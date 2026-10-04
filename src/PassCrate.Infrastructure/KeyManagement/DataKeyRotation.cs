using System.Security.Cryptography;
using System.Text;
using PassCrate.Core.Interfaces;
using PassCrate.Core.Models;
using PassCrate.Infrastructure.Sync;

namespace PassCrate.Infrastructure.KeyManagement;

public static class DataKeyRotation
{
    public static CloudVaultStateV2 Reencrypt(CloudVaultStateV2 state,
        ReadOnlyMemory<byte> oldKey, ReadOnlyMemory<byte> newKey, IEncryptionService encryption)
    {
        return state with
        {
            Secrets = state.Secrets.Select(envelope => envelope with
            {
                Revisions = envelope.Revisions.Select(revision =>
                {
                    if (revision.Payload is not { } secret) return revision;
                    var aad = Encoding.UTF8.GetBytes(
                        $"passcrate:secret:{secret.EncryptionVersion}:{secret.Id}:{secret.GroupId}");
                    var plaintext = encryption.Decrypt(secret.EncryptedPayload, oldKey.Span, aad);
                    try
                    {
                        var rotated = secret with
                        {
                            EncryptedPayload = encryption.Encrypt(plaintext, newKey.Span, aad),
                        };
                        return SyncRevisionFactory.Create(SyncEntityKind.Secret, envelope.RecordId,
                            revision.Vector, revision.IsDeleted, revision.DeletedAt, rotated, revision.IsConflict);
                    }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                }).ToArray(),
            }).ToArray(),
        };
    }
}
