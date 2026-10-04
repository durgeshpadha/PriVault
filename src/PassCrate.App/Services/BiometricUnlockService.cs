using System.Security.Cryptography;
using System.Text.Json;
using PassCrate.Core.Interfaces;
using PassCrate.Core.Models;

#if ANDROID
using Android.Content;
using Android.Hardware.Biometrics;
#elif IOS
using LocalAuthentication;
#endif

namespace PassCrate.App.Services;

public interface IBiometricUnlockService
{
    Task<bool> IsAvailableAsync();
    Task<bool> IsEnabledAsync();
    Task<bool> EnableAsync();
    Task DisableAsync();
    Task<bool> UnlockAsync();
}

public sealed class BiometricUnlockService(
    IVaultSession session,
    IDeviceKeyProtectionService deviceProtection,
    IDeviceCredentialStore credentials,
    IVaultRepository repository) : IBiometricUnlockService
{
    private const string EnvelopeCredentialName = "biometric.envelope.v2";
    private const string BiometricKeyAlias = "passcrate.biometric.current-set.v2";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private sealed record BiometricCredential(DeviceProtectedPayload Envelope, string VaultKeyBinding);

    private async Task<string> GetVaultKeyBindingAsync()
    {
        var metadata = await repository.GetVaultMetadataAsync()
            ?? throw new PassCrate.Core.Security.VaultLockedException();
        return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            metadata.DeviceProtectedWrappedDataEncryptionKey, JsonOptions)));
    }

    public Task<bool> IsAvailableAsync() => IsPlatformAvailableAsync();

    public async Task<bool> IsEnabledAsync()
    {
        if (!await IsPlatformAvailableAsync()) return false;
        var json = await credentials.GetAsync(EnvelopeCredentialName);
        if (string.IsNullOrWhiteSpace(json)) return false;
        try
        {
            var saved = JsonSerializer.Deserialize<BiometricCredential>(json, JsonOptions);
            if (saved?.Envelope is not null) return saved.VaultKeyBinding == await GetVaultKeyBindingAsync();
            // Preserve pre-upgrade enrollment until the first rotation. Rotation
            // deletes this credential before committing, and new enrollments are bound.
            var legacy = JsonSerializer.Deserialize<DeviceProtectedPayload>(json, JsonOptions);
            return legacy?.Policy == DeviceKeyProtectionPolicy.BiometricCurrentSet && legacy.KeyAlias == BiometricKeyAlias;
        }
        catch (JsonException) { return false; }
    }

    public async Task<bool> EnableAsync()
    {
        if (!session.IsUnlocked || !await IsPlatformAvailableAsync())
        {
            return false;
        }

        using var operation = session.EnterOperation();
        var binding = await GetVaultKeyBindingAsync();
        var dataEncryptionKey = session.UseKey(key => key.ToArray());
        try
        {
            var envelope = await deviceProtection.ProtectAsync(
                dataEncryptionKey,
                DeviceKeyProtectionPolicy.BiometricCurrentSet,
                BiometricKeyAlias);
            session.ValidateAccess();
            await credentials.SetAsync(
                EnvelopeCredentialName,
                JsonSerializer.Serialize(new BiometricCredential(envelope, binding), JsonOptions));
            session.ValidateAccess();
            return true;
        }
        catch (Exception exception) when (exception is OperationCanceledException or PassCrate.Core.Security.VaultLockedException)
        {
            await credentials.RemoveAsync(EnvelopeCredentialName);
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataEncryptionKey);
        }
    }

    public async Task DisableAsync()
    {
        await credentials.RemoveAsync(EnvelopeCredentialName);
        await deviceProtection.DeleteKeyAsync(BiometricKeyAlias);
    }

    public async Task<bool> UnlockAsync()
    {
        var generation = session.Generation;
        var json = await credentials.GetAsync(EnvelopeCredentialName);
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        DeviceProtectedPayload? envelope;
        string? binding;
        try
        {
            var saved = JsonSerializer.Deserialize<BiometricCredential>(json, JsonOptions);
            envelope = saved?.Envelope ?? JsonSerializer.Deserialize<DeviceProtectedPayload>(json, JsonOptions);
            binding = saved?.Envelope is not null ? saved.VaultKeyBinding ?? string.Empty : null;
        }
        catch (JsonException)
        {
            await DisableAsync();
            return false;
        }

        if (envelope is null || (binding is not null && binding != await GetVaultKeyBindingAsync()) ||
            envelope.Policy != DeviceKeyProtectionPolicy.BiometricCurrentSet ||
            envelope.KeyAlias != BiometricKeyAlias)
        {
            await DisableAsync();
            return false;
        }

        byte[]? dataEncryptionKey = null;
        try
        {
            using var platformAuthentication = session.EnterPlatformAuthentication();
            dataEncryptionKey = await deviceProtection.UnprotectAsync(envelope);
            if (binding is not null && binding != await GetVaultKeyBindingAsync()) return false;
            session.Unlock(dataEncryptionKey, generation);
            return true;
        }
        catch (Exception exception) when (
            exception is OperationCanceledException or CryptographicException or PassCrate.Core.Security.DeviceKeyUnavailableException or PassCrate.Core.Security.VaultLockedException)
        {
            if (exception is not OperationCanceledException)
            {
                await DisableAsync();
            }

            return false;
        }
        finally
        {
            if (dataEncryptionKey is not null)
            {
                CryptographicOperations.ZeroMemory(dataEncryptionKey);
            }
        }
    }

    private static Task<bool> IsPlatformAvailableAsync()
    {
#if ANDROID
        try
        {
            var activity = Platform.CurrentActivity;
            var manager = activity?.GetSystemService(Context.BiometricService) as BiometricManager;
            return Task.FromResult(
                manager?.CanAuthenticate((int)BiometricManagerAuthenticators.BiometricStrong) ==
                BiometricCode.Success);
        }
        catch (Exception exception) when (exception is Java.Lang.SecurityException or InvalidOperationException)
        {
            return Task.FromResult(false);
        }
#elif IOS
        using var context = new LAContext();
        try
        {
            return Task.FromResult(context.CanEvaluatePolicy(
                LAPolicy.DeviceOwnerAuthenticationWithBiometrics,
                out _));
        }
        catch
        {
            return Task.FromResult(false);
        }
#else
        return Task.FromResult(false);
#endif
    }
}
