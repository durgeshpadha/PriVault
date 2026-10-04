# PassCrate PC-01–PC-06 remediation

The subsequent [findings 1–3 fixes](SECURITY_FOLLOWUP_2026-10-04.md) add data-key rotation, verified iOS backup exclusion, and retrying clipboard cleanup. The preservation notes below describe the initial PC-01–PC-06 migration; changing the passphrase now rotates the DEK.

All six findings from the [security review](SECURITY_REVIEW_2026-09-06.md) have implementation fixes. Managed regression tests verify storage, session, and reset policy behavior. Native device verification remains a release requirement; this is not a claim of complete breach prevention.

| Finding | Implemented change |
|---|---|
| PC-01 | Local cloud recovery envelopes are encrypted under a random storage key protected by Android Keystore/iOS Keychain. Cloud recovery stays portable and uses its existing format. |
| PC-02 | Lock and successful authentication advance the session generation. Delayed passphrase, biometric, creation, and restore activation must match the expected generation. Background/capture state blocks activation. Native biometric deactivation is distinguished from actual backgrounding. Passphrase operations are serialized. |
| PC-03 | Names, labels, group presentation fields, and revision payloads are authenticated and encrypted locally. Existing V3 databases migrate transactionally, with a persistent cleanup flag, secure deletion, WAL truncation, and VACUUM. Search uses decrypted models. |
| PC-04 | Vault-service operations preserve authorization across awaits. User mutation transactions revalidate that same session, and stale confirmations cannot act after relocking. Data views and clipboard operations also validate session state. |
| PC-05 | Reset intent is flushed to an independent journal before destruction. Sync is drained, all cleanup stages are attempted, failures retain the journal, and startup retries before opening the normal shell. iOS key-deletion failures are checked. |
| PC-06 | iOS enforces capture state on activation and after attaching its window, registers against the current scene controller, covers the view, clears sensitive state, and blocks key activation while captured. An unavailable initial scene fails closed. |

## Compatibility

The vault passphrase, secret DEK, record identifiers, cloud V2 snapshot format, provider scopes, and cloud recovery format are preserved. Existing tests continue to cover editing, search, passphrase rotation, restore, cloud mismatch resolution, merge, and conflict handling. A new migration test verifies that existing secrets, names, search labels, recovery configuration, and revisions survive the upgrade.

The local metadata upgrade is one-way: older application binaries cannot interpret the newly encrypted local fields. It removes old logical SQLite pages and journals, but cannot erase earlier external database copies or guarantee physical erasure on flash. A device-bound storage key remains necessary to read the migrated local metadata. Loss of device keys still requires cloud recovery/reset; setup metadata and reset navigation remain accessible.

The repository retains its local storage key for its lifetime, clearing it on disposal/reset. The vault DEK is session-scoped and cleared on lock. The public application services require an unlocked session for user data access; low-level setup/recovery repository operations remain available to trusted application code.

## Verification

- Main managed Release suite: **114 tests passed**, including the original 99 tests and 15 new security regression cases.
- Android Release build: passed with zero warnings/errors. Final managed compilation is also checked after cleanup changes.
- iOS managed Release compilation: passed with zero warnings/errors. This Windows-host check does not produce or validate a signed iOS application.
- The old exposure probes were removed. Their isolated project now links the fail-closed regression tests from the main test project.
- No package versions were changed. The pre-existing mobile lockfile modification was preserved. A fresh isolated locked mobile restore encountered a runtime-identifier mismatch; mobile compilation used the existing restored assets.

Commands used from the repository root:

```powershell
dotnet test tests/PassCrate.Tests/PassCrate.Tests.csproj --no-restore --configuration Release --artifacts-path .security-build
dotnet build src/PassCrate.App/PassCrate.App.csproj -f net10.0-android --no-restore --configuration Release -p:AndroidBuildApplicationPackage=false
dotnet build src/PassCrate.App/PassCrate.App.csproj -f net10.0-android --no-restore --configuration Release -t:Compile
dotnet build src/PassCrate.App/PassCrate.App.csproj -f net10.0-ios --no-restore --configuration Release -t:Compile -p:RuntimeIdentifier=ios-arm64 -p:EnableCodeSigning=false
```

## Required device validation before release

Test biometric success/cancellation and app switching during both biometric and passphrase unlock; cold launch with capture already running; capture start/stop and scene replacement; interrupted reset at each native stage; real provider OAuth/restore/rotation flows; and backup exclusions on supported Android/iOS devices. Re-run the existing release checklist and independent mobile security review. Automated tests use simulated device-key protection and cannot substitute for these native checks.
