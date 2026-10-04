# Security follow-up: findings 1–3

## 1. Passphrase changes rotate the data key

Changing the passphrase now generates a fresh random 256-bit data encryption key. All secret payloads, including retained conflict revisions and payload-bearing tombstones, are decrypted with the previous key and encrypted with the new key. Plaintext buffers and temporary keys are zeroed. Record identifiers, group metadata, version vectors, deletion state, and conflict variants are preserved; encrypted revision fingerprints are recalculated.

The vault enters an exclusive locked rotation state so edits and competing authentication cannot install or use the old key during the transition. One SQLite transaction replaces the wrapped key, current records, revision history, and recovery configuration. Failed transactions keep the old vault usable. A background transition prevents automatic unlock after the transaction. If a callback fails after the transaction, key activation checks the durable metadata rather than assuming rollback.

For previously cloud-connected vaults, rotation requires cloud access, even when automatic sync is disabled, so remote heads can be incorporated safely. A verified old-key checkpoint precedes the local transaction. A pending recovery configuration is committed with the new key and encrypted records; publication failure retries on subsequent sync (or reconnection if sync is disabled). New snapshots use the new key and a new key-derived namespace. Updated devices refuse to sync if the authoritative cloud snapshot cannot be decrypted with their key. Snapshot V2 remains the cloud wire format.

Biometric enrollment is removed before committing the new key. New biometric credentials are also bound to the current wrapped vault key, preventing a delayed enrollment from reinstalling an obsolete key. Existing pre-upgrade enrollment remains usable until rotation. After rotation, enable biometric unlock again. Other devices must restore the updated cloud backup using the new passphrase after preserving unsynced changes.

This does not revoke already-stolen historical snapshots or erase their copies. Old binaries do not gain the new stale-device checks. Cloud storage compromise can still cause deletion, rollback, or denial of service; a client-only snapshot protocol cannot promise availability or absolute rollback prevention.

## 2. iOS backup exclusion is checked

The Application Support directory exclusion now checks both the native success result and error, then reads the flag using a fresh URL and requires it to be true. Failure throws before vault storage is opened. This is fail-closed behavior; the native behavior still needs validation on an iOS device.

## 3. Clipboard cleanup retries

Clipboard ownership and scheduling moved to a testable infrastructure service. Transient native read/clear errors retain ownership and retry every two seconds. Each attempt compares the current clipboard text before clearing it. New copies cancel the previous cleanup owner; replacement text from another app is preserved. Failed copy attempts also schedule cleanup because the platform might have written before reporting failure. Explicit cleanup failures still propagate to reset callers while retaining a retry.

The MAUI adapter dispatches native clipboard access to the main thread. Timers cannot guarantee clearing while the OS suspends or terminates the process, and equal text copied independently cannot be distinguished using the portable text-only clipboard API.

## Validation

The managed suite covers old-key rejection for local records and future cloud snapshots, conflict/tombstone preservation, transaction rollback, post-commit failure, backgrounding, pending cloud recovery, disconnected-sync reconnection, and transient clipboard failures. Existing vault, search, merge, restore, and conflict tests remain in the suite.

Managed Release results: **125 tests passed**, including 11 new cases added for this follow-up. Android Release build and final Android/iOS managed compilations passed with zero warnings and errors. The iOS compile used the `iossimulator-x64` runtime available in the existing restored assets. `git diff --check` passed. Tests use the existing restored dependencies and `.security-build` artifact directory.

Mobile validation on this Windows host checks Android Release and iOS managed compilation. Signed iOS builds, backup inspection, native biometric prompts, clipboard suspension/resumption, and real-provider interrupted rotation remain device/release checks. No dependency versions were changed; the pre-existing app lockfile changes were preserved.
