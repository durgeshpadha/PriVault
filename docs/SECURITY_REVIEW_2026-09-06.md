# PassCrate security review — 2026-09-06

## Remediation status

PC-01 through PC-06 have now been addressed in code with security regressions. See [the remediation record](SECURITY_REMEDIATION_2026-09-06.md) for current verification and platform-testing limits. The original exposure probes have been replaced by fail-closed regressions in the main suite.

The remainder of this document is the historical pre-fix assessment and evidence; its original file line numbers and test results describe that reviewed version.

**Original assessment: do not approve for production under the requested security standard.**

Four exposures were reproduced against the current application services and SQLite storage. Two additional issues were identified by source inspection and require mobile/device fault testing. These are local storage and lifecycle issues; this review did not demonstrate an unauthenticated remote exploit.

This is a source review and managed-code verification, not an independent mobile penetration test or security certification. No application can guarantee zero breaches or 100% data security. Application code was not changed in this review. The added isolated probes document current weaknesses; they are not fixes or passing security acceptance tests.

## Findings

### PC-01 — High: local cloud recovery material bypasses device-bound key protection

**Evidence:** `src/PassCrate.Infrastructure/Database/SqliteVaultRepository.cs:1002` serializes the complete recovery envelope directly into SQLite `RecoveryJson`. Line 958 reads it back without device protection. `CloudSnapshotService.CreateRecoveryEnvelopeAsync` wraps the same DEK used for local records using only the passphrase-derived key.

**Trigger and impact:** after cloud synchronization has been configured, an attacker who extracts the database also obtains the recovery salt, KDF parameters, wrapped DEK, and vault ID. A correct or successfully guessed passphrase then decrypts local secrets without the originating Android Keystore/iOS Keychain material. The attacker does not need cloud access, and app throttling does not apply to offline guessing. A strong passphrase still provides meaningful protection; this is not recovery without a passphrase.

**Reproduction:** `LocalRecoveryEnvelopeDecryptsSecretWithoutDeviceKeys` creates a vault and recovery configuration, destroys every simulated device key, confirms normal unlock fails, then reads `RecoveryJson` through raw SQLite and decrypts a secret canary using the passphrase alone. The probe uses the existing test KDF profile for speed; the bypass is independent of whether the passphrase KDF is PBKDF2 or production Argon2id.

**Required fix:** protect the locally persisted recovery envelope using device-bound protection, including every configuration write, rotation transaction, restore transaction, and legacy database/sidecar path. Keep the portable recovery envelope only where cloud recovery actually requires it. Plan an explicit storage-format transition; merely protecting future writes does not remove old recoverable copies. Add a regression showing an extracted sync-enabled database cannot recover the DEK with only the passphrase. Correct the current architecture claim that every copied database requires the originating device key.

### PC-02 — High: an in-flight authentication can undo a subsequent lock

**Evidence:** `src/PassCrate.Infrastructure/KeyManagement/KeyManagementService.cs:106` awaits key recovery and then unconditionally invokes `session.Unlock`. `LockVault` at line 131 only clears the current key. There is no session generation or invalidation token connecting those operations. `src/PassCrate.App/App.xaml.cs:50` also returns from deactivation if the session is currently locked, which is exactly its state during a passphrase unlock. Biometric completion has the same unconditional unlock pattern in `Services/BiometricUnlockService.cs`.

**Trigger and impact:** start a valid unlock, then background or lock the app before key derivation finishes. Its delayed completion can repopulate the session with the DEK after the lock event. This requires an authentication already in progress; it does not make an incorrect passphrase valid.

**Reproduction:** `InFlightUnlockOverridesLaterLock` pauses the KDF, explicitly calls the normal lock method, resumes the KDF, and observes `IsUnlocked == true`. This verifies the service race deterministically. Android/iOS event timing, including biometric prompts, still needs device validation.

**Required fix:** make lock invalidate all outstanding authentication and sensitive operations even when no key is currently installed. Commit unlock atomically only if its captured session generation is still current and the app/capture state permits it. Apply the policy to biometric unlock, creation, restore activation, and passphrase change. Cancellation alone is insufficient without checking at commit. Prevent stale page loads and clipboard operations from publishing sensitive state after lock. Test both event orderings on real devices, including native authentication interruptions.

### PC-03 — Medium: searchable local metadata is plaintext

**Evidence:** `src/PassCrate.Infrastructure/Database/DatabaseEntities.cs:32` and lines 45–46 store group names, secret names, and field labels as ordinary SQLite columns. Sync revision payloads also preserve record presentation metadata.

**Trigger and impact:** extracting the database exposes account/service names and user-entered labels without knowing the passphrase or device key. The existing architecture explicitly documents this behavior, so it is a design limitation rather than a newly introduced regression. It nevertheless conflicts with the requested protection of all data. Field values and notes remained encrypted in the reviewed paths.

**Reproduction:** `ExtractedDatabaseRevealsSearchableMetadata` retrieves all three canaries directly through SQLite after locking the vault.

**Required fix:** encrypt sensitive metadata and its revision history at rest, and search a decrypted index that exists only while unlocked, or adopt an appropriately keyed encrypted-database design. Cover database journals, old rows, and migration/restore artifacts. Test names, labels, values, and notes across every persistent file, not only secret values in the main database file.

### PC-04 — Medium: service operations do not enforce the locked state

**Evidence:** `src/PassCrate.Infrastructure/Services/VaultService.cs:18`, lines 99–107, and lines 189–192 delegate metadata reads, search, and deletion to the repository without requiring an unlocked session. Group mutations have the same omission. Navigation checks exist, but do not establish service authorization.

**Trigger and impact:** an in-process caller or previously started UI operation can read metadata or delete records after the vault locks. For example, deletion confirmation is asynchronous and its completion does not revalidate the session. This is a defense-in-depth/lifecycle gap, not evidence that another sandboxed app can directly invoke these .NET methods.

**Reproduction:** `LockedVaultServiceCanReadMetadataAndDeleteSecret` locks a populated vault, reads/searches its metadata through `IVaultService`, deletes a secret, and verifies the record is gone.

**Required fix:** enforce session authorization in all user-facing vault operations and revalidate the same session at mutation commit. Keep unauthenticated setup/recovery repository functions narrowly separated. A single entry-time `IsUnlocked` check does not close races across awaited operations. Add regressions for lock while awaiting confirmation, repository work, and UI updates.

### PC-05 — Medium: reset is not durably resumable before destructive stages

**Evidence:** `src/PassCrate.App/Services/ApplicationResetService.cs:49` awaits clipboard clearing before any database/key destruction; an exception aborts the remaining steps. Lines 50–53 delete data, keys, and credentials before clearing preferences. No reset-in-progress marker is persisted first. `FirstLaunchSecurityService` returns immediately when the existing installation cleanup sentinel is true. `InstallationStateStore.ClearUserPreferencesForReset` clears preferences and immediately restores that sentinel.

**Trigger and impact:** a clipboard failure can prevent an authorized reset from deleting anything. A process death or exception between destructive stages can leave surviving keys/credentials without next-launch cleanup resuming. The README/checklist's reset fault-tolerance claim is not established by this implementation.

**Verification level:** source inspection only; native clipboard failure and process-kill fault injection were not performed.

**Required fix:** durably record reset intent before destructive work; resume it before normal vault startup independently of the ordinary installation sentinel. Make cleanup stages idempotent, continue independent destruction when clipboard cleanup fails, and clear the reset journal only after required local stages succeed. Fault-inject every await and process-death boundary. Do not destroy a legitimate existing vault simply because an ordinary installation preference is absent.

### PC-06 — Medium: iOS activation does not enforce already-active capture

**Evidence:** `src/PassCrate.App/Platforms/iOS/AppDelegate.cs:31` checks capture on activation only to decide whether to remove an existing cover. It does not call `HandleCaptureStateChanged` or create a cover when capture is already active. Registering the trait observer at line 99 handles future changes, not necessarily the initial state. A capture notification received before a key window exists also cannot establish a cover.

**Trigger and impact:** a cold launch while capture is already active can lack both a cover and a persistent prohibition on unlocking if no new capture-change callback occurs. This is narrower than a claim that every iOS recording bypasses protection.

**Verification level:** source inspection; reproduce on supported iOS versions before assigning a device-specific exploitability conclusion.

**Required fix:** evaluate and enforce current capture state when a window becomes available and on every activation, as well as on change notifications. Reject unlock while captured, clear sensitive view state, and test cold launch, capture already running, scene changes, and transitions during authentication.

## Verification performed

| Check | Result |
|---|---|
| Existing managed Release tests | 99 passed, 0 failed, 0 skipped |
| Isolated exposure probes | 4 passed: all four weaknesses were reproduced |
| NuGet audit, solution-wide, transitive packages included | No known vulnerable packages reported by the configured feeds |
| npm audit, website lockfile | 0 reported vulnerabilities; 182 total dependencies reported |
| Physical Android/iOS testing, release binary inspection, live cloud testing | Not performed |

Commands, run from the repository root unless noted:

```powershell
dotnet test tests/PassCrate.Tests/PassCrate.Tests.csproj --configuration Release --artifacts-path .security-build -p:RestoreLockedMode=true
dotnet list PassCrate.slnx package --vulnerable --include-transitive --no-restore
# From src/PassCrate.WebSite/ClientApp:
npm audit --json --ignore-scripts
# Back at the repository root:
dotnet test docs/security-review/PassCrate.SecurityReview.csproj --configuration Release --artifacts-path .security-build -p:RestoreLockedMode=true
```

The original default-output test command encountered an access-denied error in an existing `obj` directory. Isolated build artifacts and authorized network access allowed the managed tests to complete. No vulnerability audit was disabled to obtain the results. NuGet package listing used the existing restored project assets; the mobile lockfile had a pre-existing user modification and was preserved. These results are point-in-time advisory checks, not a guarantee against unknown vulnerabilities or toolchain compromise.

## Additional hardening and review gaps

- Serialize passphrase attempts and make throttle updates atomic. The current read/derive/write flow allows concurrent attempts to pass the initial throttle check; caller busy flags are not a service-level guarantee.
- `NeedsUpgrade` is defined but is not invoked during successful unlock. The documentation's automatic KDF-upgrade claim is not implemented in that path. Existing profiles need an explicitly verified upgrade strategy.
- Retained cloud snapshots contain passphrase-wrapped copies of the same DEK. Changing only its wrapping passphrase cannot revoke an old DEK obtainable from an attacker-retained snapshot. UI rejection of an older passphrase is not cryptographic revocation. Document this and design DEK rotation if historical credential compromise is in scope.
- Verify native backup-exclusion failures and platform key deletion return codes. iOS backup-exclusion and Keychain deletion status are currently discarded in reviewed paths.
- Provider snapshot streams are bounded, but some listing, token, and upload-response bodies are fully buffered before parsing. Add explicit response-size bounds where hostile provider responses are within the threat model.
- The public website enables production HTTPS redirection/HSTS. Its reviewed `Program.cs` does not configure CSP, framing restrictions, or other response hardening. Treat these as hardening tasks, not evidence of demonstrated XSS. Verify final hosting headers and dependency/build provenance.
- Full real-device release checks remain necessary: biometric enrollment changes, app-switch previews, clipboard timing, backups/transfers, final binary/log/storage canaries, hostile cloud responses, and two-/three-device recovery/rotation. The existing release checklist remains applicable.

## Security reference and acceptance criteria

Use the OWASP mobile verification requirements for [sensitive storage](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) and [local authentication](https://mas.owasp.org/MASVS/controls/MASVS-AUTH-2/) to guide remediation and independent validation. These references establish relevant control objectives; they do not certify this application.

Resolve PC-01 and PC-02 before release; address the other findings against the stated confidentiality and lifecycle requirements. Convert exposure probes into regressions that assert secure behavior after remediation. Complete device/platform verification and an independent mobile penetration test before a production approval. Root/OS compromise, already-decrypted data, malicious keyboards/accessibility, physical observation, provider withholding/rollback, and attacker-retained backups remain threat-model considerations even after those fixes.
