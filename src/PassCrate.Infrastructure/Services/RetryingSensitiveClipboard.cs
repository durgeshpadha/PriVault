using PassCrate.Core.Interfaces;

namespace PassCrate.Infrastructure.Services;

public interface IClipboardAccess
{
    Task<string?> GetTextAsync();
    Task SetTextAsync(string value);
}

/// <summary>Owns cleanup until the copied value is cleared or replaced.</summary>
public sealed class RetryingSensitiveClipboard(
    IVaultSession session,
    IClipboardAccess clipboard,
    TimeSpan? retryDelay = null) : ISensitiveClipboardService
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CancellationTokenSource? _cleanup;
    private string? _value;

    public async Task CopyAsync(string sensitiveValue, TimeSpan? clearAfter = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sensitiveValue);
        if (clearAfter < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(clearAfter));
        using var operation = session.EnterOperation();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            session.ValidateAccess();
            CancelCleanup();
            try { await ClearOwnedValueAsync().ConfigureAwait(false); }
            catch
            {
                ScheduleCleanup(TimeSpan.Zero);
                throw;
            }
            _value = sensitiveValue;
            try
            {
                await clipboard.SetTextAsync(sensitiveValue).ConfigureAwait(false);
                session.ValidateAccess();
                ScheduleCleanup(clearAfter ?? TimeSpan.FromSeconds(30));
            }
            catch
            {
                // A platform write can succeed and still report failure. Retain
                // ownership and attempt cleanup even when copying was interrupted.
                ScheduleCleanup(TimeSpan.Zero);
                throw;
            }
        }
        finally { _gate.Release(); }
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            CancelCleanup();
            try { await ClearOwnedValueAsync().ConfigureAwait(false); }
            catch
            {
                ScheduleCleanup(retryDelay ?? TimeSpan.FromSeconds(2));
                throw; // Explicit cleanup callers (including reset) must see failure.
            }
        }
        finally { _gate.Release(); }
    }

    private async Task ClearOwnedValueAsync()
    {
        if (_value is null) return;
        var current = await clipboard.GetTextAsync().ConfigureAwait(false);
        if (string.Equals(current, _value, StringComparison.Ordinal))
            await clipboard.SetTextAsync(string.Empty).ConfigureAwait(false);
        _value = null;
    }

    private void CancelCleanup()
    {
        _cleanup?.Cancel();
        _cleanup?.Dispose();
        _cleanup = null;
    }

    private void ScheduleCleanup(TimeSpan delay)
    {
        _cleanup = new CancellationTokenSource();
        _ = ClearAfterAsync(delay, _cleanup.Token);
    }

    private async Task ClearAfterAsync(TimeSpan delay, CancellationToken token)
    {
        try
        {
            while (true)
            {
                await Task.Delay(delay, token).ConfigureAwait(false);
                await _gate.WaitAsync(token).ConfigureAwait(false);
                try
                {
                    // A newer copy cancels this owner while it is waiting for the gate.
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        await ClearOwnedValueAsync().ConfigureAwait(false);
                        return;
                    }
                    catch (Exception) when (!token.IsCancellationRequested)
                    {
                        delay = retryDelay ?? TimeSpan.FromSeconds(2);
                    }
                }
                finally { _gate.Release(); }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }
}
