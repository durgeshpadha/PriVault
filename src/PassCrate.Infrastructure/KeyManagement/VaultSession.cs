using System.Security.Cryptography;
using PassCrate.Core.Interfaces;
using PassCrate.Core.Security;

namespace PassCrate.Infrastructure.KeyManagement;

public sealed class VaultSession : IVaultSession, IDisposable
{
    private readonly object _sync = new();
    private byte[]? _dataEncryptionKey;
    private long _generation;
    private bool _foreground = true;
    private bool _captured;
    private bool _rotating;
    private int _platformAuthentications;
    private readonly AsyncLocal<long?> _operationGeneration = new();

    public long Generation { get { lock (_sync) return _generation; } }
    public bool HasOperation => _operationGeneration.Value is not null;
    public bool IsPlatformAuthenticationInProgress => Volatile.Read(ref _platformAuthentications) > 0;
    public IDisposable EnterPlatformAuthentication()
    {
        Interlocked.Increment(ref _platformAuthentications);
        return new OperationScope(() => Interlocked.Decrement(ref _platformAuthentications));
    }

    public void ValidateGeneration(long generation)
    {
        lock (_sync)
            if (_generation != generation || !_foreground || _captured || _rotating)
                throw new VaultLockedException();
    }

    public IDisposable EnterKeyRotation()
    {
        lock (_sync)
        {
            ValidateAccess();
            if (_rotating) throw new VaultLockedException();
            Lock();
            _rotating = true;
            return new OperationScope(() => { lock (_sync) _rotating = false; });
        }
    }

    public IDisposable EnterOperation()
    {
        lock (_sync)
        {
            ValidateAccess();
            var prior = _operationGeneration.Value;
            _operationGeneration.Value = _generation;
            return new OperationScope(() => _operationGeneration.Value = prior);
        }
    }

    public void ValidateAccess()
    {
        lock (_sync)
            if (_dataEncryptionKey is null || !_foreground || _captured || _rotating ||
                (_operationGeneration.Value is long expected && expected != _generation))
                throw new VaultLockedException();
    }

    public void ExecuteAuthorized(Action action)
    {
        lock (_sync) { ValidateAccess(); action(); }
    }

    public void SetForeground(bool foreground)
    {
        lock (_sync) { _foreground = foreground; if (!foreground) Lock(); }
    }

    public void SetCaptured(bool captured)
    {
        lock (_sync) { _captured = captured; if (captured) Lock(); }
    }

    public bool IsUnlocked
    {
        get
        {
            lock (_sync)
            {
                return _dataEncryptionKey is not null;
            }
        }
    }

    public T UseKey<T>(Func<ReadOnlyMemory<byte>, T> operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        byte[] keyCopy;
        lock (_sync)
        {
            ValidateAccess();
            if (_dataEncryptionKey is null)
            {
                throw new VaultLockedException();
            }

            keyCopy = _dataEncryptionKey.ToArray();
        }

        try
        {
            var result = operation(keyCopy);
            ValidateAccess();
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public void Unlock(ReadOnlySpan<byte> dataEncryptionKey) => Unlock(dataEncryptionKey, Generation);

    public void Unlock(ReadOnlySpan<byte> dataEncryptionKey, long expectedGeneration)
    {
        if (dataEncryptionKey.Length != SecurityDefaults.KeySize)
        {
            throw new ArgumentException("The data encryption key must be 256 bits.", nameof(dataEncryptionKey));
        }

        lock (_sync)
        {
            ValidateGeneration(expectedGeneration);
            ClearKey();
            _dataEncryptionKey = dataEncryptionKey.ToArray();
            _generation++; // A different successful authentication invalidates competing work too.
        }
    }

    public void Lock()
    {
        lock (_sync)
        {
            _generation++;
            ClearKey();
        }
    }

    public void Dispose() => Lock();

    private sealed class OperationScope(Action dispose) : IDisposable
    {
        private Action? _dispose = dispose;
        public void Dispose() => Interlocked.Exchange(ref _dispose, null)?.Invoke();
    }

    private void ClearKey()
    {
        if (_dataEncryptionKey is null)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_dataEncryptionKey);
        _dataEncryptionKey = null;
    }
}
