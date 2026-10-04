namespace PassCrate.Infrastructure.Services;

/// <summary>A reset intent survives preferences cleanup and process termination.</summary>
public sealed class ResetJournal(string path)
{
    private readonly string _path = Path.GetFullPath(path);
    public bool IsPending => File.Exists(_path);

    public void Begin()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        using var file = new FileStream(_path, FileMode.Create, FileAccess.Write,
            FileShare.None, 1, FileOptions.WriteThrough);
        file.WriteByte(1);
        file.Flush(flushToDisk: true);
    }

    public void Complete() => File.Delete(_path);

    public async Task FinishAsync(IEnumerable<Func<Task>> requiredStages)
    {
        if (!IsPending) throw new InvalidOperationException("Reset intent must be persisted first.");
        var failures = new List<Exception>();
        foreach (var stage in requiredStages)
        {
            try { await stage().ConfigureAwait(false); }
            catch (Exception exception) { failures.Add(exception); }
        }
        if (failures.Count != 0)
            throw new AggregateException("Local reset is incomplete and must be resumed.", failures);
        Complete();
    }
}
