namespace PassCrate.Core.Security;

public sealed class CloudKeyChangedException() : Exception(
    "The latest cloud backup cannot be opened with this device's key. Restore the current backup before syncing.");
