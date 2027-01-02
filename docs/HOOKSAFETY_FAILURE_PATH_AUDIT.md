# HookSafety failure-path audit: thread release after unverified rollback

Status: source audit finding; no runtime code changed.

Reviewed branch: `hook-safety-cloud-tests`  
Reviewed revision: `e954b02bce38fc580d927b774fcc0c025b64c26e`  
Frozen host branch: `port/0816-exact-1.7.104` (not modified)

## Finding HS-FP-001 — threads may be resumed after rollback failure

Severity: **blocking / P0 for production integration**

### Evidence

In `src/HookSafety.cpp`, `Registry::InstallImpl` has several paths that attempt to release suspended threads even when code rollback or instruction-cache restoration has not been verified.

1. The post-write failure branch calls `RollbackOriginalBytes(...)`, records whether it succeeded, restores page protection, and then calls `threads.Release(...)` unconditionally. Only after releasing threads does it decide to return `RollbackFailed` when rollback/flush or protection restoration failed.
2. The page-protection restore failure branch attempts to reopen writable memory and roll back the original bytes. It then retries protection restoration, calls `threads.Release(...)` unconditionally, and only afterwards returns `RollbackFailed` if rollback/protection recovery was not verified.
3. The exception cleanup lambda `cleanupNoAlloc` attempts rollback when `wrote` is true, attempts page protection restoration, and then calls `threads.Release(...)` regardless of `outcome.rollbackOk` or `outcome.restored`. The catch handlers return an error after this release attempt.

The relevant source operations are all in `Registry::InstallImpl`; no external hook integration is required to trigger these internal failure paths because the test build has fault-injection points after write, during flush, and during protection restoration.

### Why this is unsafe

If the write occurred and rollback cannot be confirmed, the bytes at the patch site may be partially modified or may still contain the replacement. If instruction-cache flush failed, the processor's view of the instruction stream is not confirmed coherent with the memory bytes.

Resuming threads in that state permits execution to continue through code whose state has not been proven to be either:
- the fully restored original instruction stream; or
- the fully installed replacement instruction stream with successful cache flush and verified page-protection state.

Returning `RollbackFailed` after threads have already been resumed does not contain the execution risk.

### Required invariant

**Do not release a quiescence lease after a write unless the code state has been positively classified and all required coherence/protection conditions for that state have been verified.**

A conservative recovery state machine should distinguish:

- `NoWriteOccurred`: release is allowed after restoring any changed page protections.
- `OriginalBytesVerifiedAndFlushed`: release may be allowed once original page protections are also verified.
- `ReplacementBytesVerifiedAndFlushed`: release may be allowed only if the install is committed and the registry records the installed replacement before release.
- `CodeStateUnknown`: do not resume covered threads; mark the process/installer poisoned and require an explicit recovery policy.
- `ProtectionStateUnknown`: do not report normal recovery; retain a poisoned state even if bytes match.

This is a fail-stop policy. It may leave the process suspended or require terminating the process when recovery cannot be proven. That operational consequence must be designed explicitly; silently resuming is not an acceptable fallback.

### Required implementation changes (not applied)

1. Introduce an explicit write/code-state enum updated only after successful byte comparison and instruction-cache flush.
2. Centralize all cleanup paths so thread release is conditional on the verified code state and verified protection state.
3. If rollback bytes or cache flush cannot be verified, do not call normal `Release`; transfer ownership of the lease/handles to a process-poison recovery object that prevents subsequent writes and cannot be mistaken for successful release.
4. If protection restoration cannot be verified, preserve a distinct protection-poison state. Do not collapse it into an ordinary patch failure.
5. Record registry state consistently before any permitted release of threads after a successful install.
6. Add deterministic tests for:
   - post-write byte verification failure + rollback write failure;
   - rollback byte match + rollback cache flush failure;
   - protection restore failure + rollback failure;
   - exception after write + rollback failure;
   - each case asserts that no worker resumes and that all subsequent installs are refused;
   - successful rollback asserts original bytes, cache flush, protection restoration, and thread release.
7. Keep this work on the isolated HookSafety branch. Do not connect it to Community Shaders production hooks until this finding, the quiescence-scope issue, and the independent machine-code/ABI audit are resolved.

## Scope note

The standalone test workflow succeeding does not refute this finding. A passing test count is meaningful only for the failure paths actually asserted. The current test suite must be extended to assert the release decision after an unverified rollback, not merely that an error code is returned.

