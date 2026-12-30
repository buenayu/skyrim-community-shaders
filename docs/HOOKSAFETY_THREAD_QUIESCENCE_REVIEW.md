# HookSafety thread-quiescence design review

Status: design-only review. This document does not change runtime code, hook sites, build configuration, or the frozen port branch.

Reviewed revision: `8571f70e4e257df5025bc310b5a279711d5f9080` on `hook-safety-cloud-tests`.

## Decision

The current Toolhelp + SuspendThread implementation is useful as a fail-closed best-effort guard, but it is not a process-wide atomic quiescence barrier. It must not be represented as a general guarantee that no thread can execute the patch range while bytes are being changed. Do not connect it to production hooks on the strength of the current tests.

## What the current implementation actually guarantees

During one install attempt, while holding HookSafety's process-local install mutex, it:

1. Enumerates other threads belonging to the current process using a Toolhelp snapshot.
2. Opens handles and suspends the enumerated threads.
3. Takes another Toolhelp snapshot and refuses if the observed thread ID set differs.
4. Reads the suspended threads' instruction pointers and refuses if an RIP lies inside the patch range.
5. Performs bounded patch work, restores page protection, flushes the instruction cache, and attempts to resume/close every acquired thread handle.
6. Retains failed resume/close operations in a pending-recovery table and refuses subsequent installs while recovery remains pending.

This is a meaningful best-effort protocol. The second snapshot detects some races; it does not make thread creation atomic with the snapshot or patch write.

## Unresolved safety limits

### 1. Thread-set race is not closed

The second enumeration is a point-in-time observation. A thread can be created after that snapshot and before the patch write. An external process with sufficient rights may create a thread in the target process. The target process cannot make a Toolhelp snapshot and a later code write one indivisible operation.

The current test that changes the fake enumeration result validates refusal when a difference is observed. It does not test or eliminate a thread created after the final snapshot.

### 2. Arbitrary suspension can freeze a thread while it owns a lock

SuspendThread does not wait for a safe point. It can stop a thread while it owns a loader, heap, CRT, graphics, or application lock. The installing thread may then call an API that needs that same lock. This can deadlock even if the enumerated thread set remains unchanged.

Checking RIP does not reveal locks held by the suspended thread, nor does it prove the thread is at a safe point.

### 3. Toolhelp and Win32 internals are not covered by the C++ allocation test

The no-allocation test intercepts C++ `new/new[]`. It does not prove that Toolhelp, loader, heap, or Win32 internals do not allocate or acquire locks while other threads are suspended.

The active-worker stress test (8 workers, 3 rounds) demonstrates progress in that controlled test process. It is not a proof against loader-lock/heap-lock contention, third-party worker behavior, or external thread creation.

### 4. The current provider is process-global in effect but not process-wide atomic

HookSafety's mutex serializes HookSafety callers only. It does not coordinate with other mod/plugin hook frameworks, arbitrary engine threads, or external processes.

## Required design boundary

A future abstraction may separate the *mechanism* that establishes quiescence from the patch validator/writer, but the abstraction must not imply guarantees the host cannot provide.

A provider contract should state, explicitly:

- Which threads are covered (all process threads, a named host-owned set, or a documented startup-only set).
- Whether every covered thread reaches a cooperative safe point rather than being asynchronously suspended.
- Whether covered threads are prevented from starting/resuming until the token is released.
- Whether thread creation is blocked or coordinated during the critical section.
- Whether acquisition/release are bounded, non-allocating, and safe when other threads are stopped.
- What happens on timeout, partial acquisition, host shutdown, or provider failure.

A capability such as `CooperativeHostThreadsOnly` must not be accepted as proof that arbitrary third-party or externally created threads are quiescent. If the provider cannot establish the exact scope required by a patch, installation must fail closed.

## Viable operating modes

### Mode A — startup-only installation (preferred if the host can prove it)

Install only in a documented single-threaded initialization phase, before the host starts worker threads and before any other component can concurrently execute the affected code. The host must provide a verifiable lifecycle guarantee, not merely a boolean assertion from an arbitrary caller.

If the plugin load order or other plugins make this phase impossible to prove, this mode is unavailable.

### Mode B — cooperative host barrier (limited scope)

The host can stop its own managed worker pool at explicit safe points and prevent those workers from leaving the barrier until patching completes. This avoids asynchronously freezing host workers while they hold locks.

This mode is valid only if the patched code is reachable exclusively from the covered host-managed threads during the barrier. If arbitrary threads can enter it, or third-party code can create uncoordinated threads, the provider must report insufficient coverage and HookSafety must refuse.

### Mode C — arbitrary live-process patching

A general guarantee would need coordination with every possible thread creator and every execution path that can enter the patched code. A plugin-local Toolhelp snapshot cannot provide this. Do not claim this mode is supported unless a separately proven process-wide mechanism exists.

## Recommended next implementation sequence

1. Keep the current Toolhelp guard isolated and label it best-effort; do not wire it into production hooks.
2. Add a design-level provider interface only after the host's lifecycle and thread ownership model is documented.
3. Make provider coverage explicit in the result (for example, startup-exclusive, cooperative-host-set, or insufficient); never silently treat a partial host barrier as process-wide.
4. Add deterministic tests for partial acquisition, timeout, cancellation, shutdown, and a provider that reports incomplete coverage.
5. Add integration tests in the actual host process before any production use. A standalone synthetic process test cannot establish the Skyrim/Community Shaders lifecycle guarantee.
6. Re-run the machine-code/ABI audit for every hook site independently. Thread quiescence does not repair invalid patch offsets, instruction boundaries, or thunk ABI.

## Host lifecycle cross-check (frozen port source)

A read-only cross-check against `port/0816-exact-1.7.104` found two distinct hook-install phases:

- `src/XSEPlugin.cpp`: `SKSEPlugin_Load` initializes SKSE and calls `Load()`. Near the end of `Load()`, it calls `Hooks::InstallEarlyHooks()`, then invokes each loaded feature's `Load()`.
- `src/XSEPlugin.cpp`: the `kPostPostLoad` messaging case calls `Deferred::Hooks::Install()`, `Hooks::Install()`, and `EngineFix::InstallOnPostPostLoadFixes()`, then runs feature `PostPostLoad()`. It may then start the shader-cache file watcher.
- `src/Hooks.cpp`: `Hooks::Install()` installs a large set of inline detours, call-site patches, vtable hooks, and raw memory patches. `Hooks::InstallEarlyHooks()` installs IAT hooks for D3D11/DXGI entry points.

This source inspection does **not** prove that the process has no other threads at either phase, nor that no other component can execute or patch the same code concurrently. In particular, `kPostPostLoad` is a lifecycle message, not by itself a documented process-wide thread-quiescence guarantee. The existing source does not expose a host-wide worker barrier or a thread-creation gate.

Therefore, Mode A (startup-only installation) is not currently established by source evidence. Before considering it, the host lifecycle must be documented and verified for the exact Skyrim AE 1.7.104 / SKSE 2.3.1 runtime and relevant plugin load order. Do not infer single-threaded execution merely because a callback runs during plugin initialization.

## Current release gate

- HookSafety C++ standalone tests: 23 PASS / 0 FAIL at the reviewed revision.
- Real Win32 test: eight actively executing controlled workers across three install rounds.
- Positive loaded-module capture: tested with `kernel32.dll`, not `SkyrimSE.exe`.
- Thread-set race after final enumeration: unresolved.
- Arbitrary lock-safe suspension: unproven.
- Production hook integration: prohibited pending a valid host lifecycle/quiescence proof and the separate machine-code/ABI audit.
- Frozen branch `port/0816-exact-1.7.104`: must remain unchanged by this work.

