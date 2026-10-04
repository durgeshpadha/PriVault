# Security regression tests

The original exposure probes have been replaced with the fail-closed regression tests in `tests/PassCrate.Tests/Security/SecurityRemediationTests.cs`. They run in the normal test suite and are linked into this isolated project for focused validation. Passing now means the asserted security behavior was verified, not that an exposure was reproduced.

The tests cover device-bound local recovery storage, portable cloud recovery, metadata/revision confidentiality, legacy database migration, lock and creation races, concurrent throttling, native-authentication session policy, locked/stale mutations, and resumable reset stages. Test device keys are simulated. Real biometric, capture, and backup behavior requires device testing.

From the repository root:

```powershell
dotnet test docs/security-review/PassCrate.SecurityReview.csproj --configuration Release --artifacts-path .security-build -p:RestoreLockedMode=true
```

See [the remediation record](../SECURITY_REMEDIATION_2026-09-06.md) for implementation and verification details.
