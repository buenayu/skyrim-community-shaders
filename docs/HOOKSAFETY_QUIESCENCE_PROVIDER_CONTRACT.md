# HookSafety quiescence provider contract

Status: design specification only. This document does not add runtime code, alter hook installation, change build configuration, or modify the frozen port branch.

Target branch: `hook-safety-cloud-tests`.

## 1. Purpose and non-goals

The current Toolhelp + SuspendThread guard is a best-effort implementation. It is not a process-wide atomic quiescence barrier and must not be promoted to one by wrapping it in a generic interface.

A provider abstraction is useful only if it makes coverage guarantees explicit and makes insufficient coverage impossible to accept accidentally.

This contract does not claim that Skyrim AE 1.7.104.0 / SKSE 2.3.1 currently provides a suitable barrier. The frozen host-source review found no documented process-wide worker barrier, thread-creation gate, or proof that either Community Shaders hook-install phase is single-threaded.

## 2. Core rule: describe the execution domain, not just the paused threads

A patch site is safe to modify only if every thread that can execute the affected instruction range is prevented from doing so for the entire write/verification interval.

The relevant set is not merely the set of threads observed by a snapshot. It includes:
- threads already executing in the process;
- threads that can be created or injected during acquisition or while the patch is applied;
- threads that can resume or enter the patched code through callbacks, third-party components, or other execution paths.

A provider that pauses only a subset of host-owned workers cannot claim process-wide coverage.

## 3. Proposed public vocabulary

The following is conceptual API vocabulary, not an implementation proposal to merge without further review:

```cpp
enum class QuiescenceScope : std::uint8_t {
    Insufficient,
    BestEffortObservedThreads,
    HostManagedSet,
    StartupExclusive,
    ProcessWideAtomic
};

enum class QuiescenceFailure : std::uint8_t {
    None,
    UnsupportedScope,
    AcquisitionFailed,
    TimedOut,
    PartialAcquisition,
    ThreadSetChanged,
    ShutdownInProgress,
    ReleaseFailed,
    ProviderFault
};

struct QuiescenceRequest {
    QuiescenceScope minimumScope;
    // Identifies the execution domain whose callers may reach the patch site.
    // This must be a stable, audited identity, not a caller-supplied "safe" bool.
    ExecutionDomainId executionDomain;
    std::chrono::milliseconds timeout;
};

struct QuiescenceEvidence {
    QuiescenceScope establishedScope;
    ProviderId provider;
    std::uint32_t contractVersion;
    std::uint64_t generation;
    std::size_t coveredThreadCount;
    bool preventsCoveredThreadResume;
    bool coordinatesThreadCreation;
    bool cooperativeSafePoint;
    // Provider-owned evidence/diagnostic identifier; not caller-authored proof.
    EvidenceId evidence;
};

class QuiescenceLease {
public:
    QuiescenceLease(QuiescenceLease&&) noexcept;
    QuiescenceLease& operator=(QuiescenceLease&&) noexcept;
    ~QuiescenceLease() noexcept;
    QuiescenceLease(const QuiescenceLease&) = delete;
    QuiescenceLease& operator=(const QuiescenceLease&) = delete;

    const QuiescenceEvidence& evidence() const noexcept;
    ReleaseResult Release() noexcept;
};

class IQuiescenceProvider {
public:
    virtual AcquireResult Acquire(const QuiescenceRequest&) noexcept = 0;
    virtual ~IQuiescenceProvider() = default;
};
```

The types above are illustrative. In particular, `ExecutionDomainId`, `ProviderId`, and `EvidenceId` need a trusted registration/ownership model; they must not be arbitrary strings or booleans supplied by each hook call.

## 4. Scope semantics and acceptance policy

| Scope | Meaning | Default installer policy |
|---|---|---|
| `Insufficient` | Provider cannot establish the requested coverage. | Always refuse. |
| `BestEffortObservedThreads` | Snapshot-based or otherwise non-atomic observation/suspension. | Refuse production writes. Retain only for isolated experiments. |
| `HostManagedSet` | Cooperative barrier for an explicitly identified host-owned thread set. | Accept only if an independent audit proves the patched code is reachable exclusively from that exact set during the lease. Otherwise refuse. |
| `StartupExclusive` | Host proves a specific initialization phase in which no other thread can execute the target domain and no new thread can enter it until the lease ends. | Accept only for the exact host/runtime/version/phase for which that guarantee is documented and tested. |
| `ProcessWideAtomic` | All existing and newly created threads capable of entering the target domain are coordinated atomically for the complete lease. | Accept for arbitrary live-process patching only if the provider's implementation and trust boundary are independently verified. |

The installer must compare the provider's established scope against the patch's required scope. It must not silently downgrade a request.

A `HostManagedSet` lease is not equivalent to `ProcessWideAtomic`. A count of covered threads, a second Toolhelp snapshot, or a successful stress test does not upgrade the scope.

## 5. Evidence requirements

A successful acquisition must return provider-owned evidence sufficient for diagnostics and audit. At minimum it identifies:
- the provider implementation and contract version;
- the exact scope established;
- the execution domain to which the evidence applies;
- a generation/lease identity;
- the number of covered threads where applicable;
- whether covered threads can resume before release;
- whether thread creation capable of entering the execution domain is coordinated;
- whether acquisition uses cooperative safe points or asynchronous suspension.

The installer must validate evidence against a pre-registered provider capability policy. A provider must not be allowed to self-promote a weaker mechanism merely by setting a stronger enum value. The provider implementation, capability declaration, and host integration must be reviewed together.

For `StartupExclusive`, evidence must identify the exact host lifecycle phase and runtime build. A plugin-load callback or SKSE message name alone is not evidence of single-threaded process execution.

For `HostManagedSet`, evidence must identify the managed set and the independent proof that no uncoordinated thread can reach the patch site during the lease. If that proof is absent, the result is `Insufficient`.

## 6. Installer state machine

The installer must follow this order:

1. Validate patch metadata, trusted function extent, instruction boundaries, expected bytes, replacement target, and ABI requirements before acquiring a lease.
2. Request the minimum scope declared for the patch's execution domain.
3. Reject if acquisition fails, times out, is partial, or returns a scope/evidence combination that does not satisfy the request.
4. Revalidate volatile bytes and registration state after acquisition; refuse if anything changed.
5. Perform only the bounded write, protection restoration, instruction-cache flush, and post-write verification covered by the lease.
6. Release the lease on every exit path.
7. Treat release failure as a critical recovery state: retain provider-owned recovery state, mark the installer unavailable/poisoned, and refuse every subsequent installation until recovery is explicitly confirmed.

No patch bytes may be written before step 3 succeeds. A partial lease must never be treated as a successful lease.

## 7. Failure and recovery contract

Provider implementations must define bounded behavior for:
- timeout while acquiring;
- partial acquisition after some threads have reached the barrier;
- cancellation during acquisition;
- host shutdown/unload during acquisition or while a lease is active;
- a covered thread failing to reach a cooperative safe point;
- thread creation or set-generation changes;
- release failure;
- repeated recovery attempts and terminal unrecoverable failure.

If acquisition fails after partial suspension, the provider owns the responsibility to release every resource it acquired before returning. If it cannot prove full release, it must return a recovery-required state and prevent the caller from writing any patch.

If release fails after a patch was written, the process must be considered unsafe for further HookSafety writes. A best-effort retry may be exposed, but success must be explicitly confirmed by the provider; a destructor must not silently swallow the failure and report success.

No API may return a plain `bool success` that hides partial coverage, recovery state, or release failure.

## 8. Current Toolhelp provider classification

The existing Toolhelp + SuspendThread implementation must report, at most, `BestEffortObservedThreads`.

It:
- snapshots current process thread IDs;
- opens and suspends observed threads;
- takes a second snapshot and refuses if the observed set differs;
- checks suspended-thread RIP values against the patch range;
- performs bounded writes and attempts resume/handle cleanup;
- records failed resume/close operations as pending recovery.

It does not atomically coordinate thread creation with the final snapshot and patch write. It can suspend a thread while that thread owns a loader, heap, CRT, graphics, or application lock. The local install mutex does not coordinate other hook frameworks or external processes.

The 8-active-worker × 3-round test is controlled-process evidence only. It does not upgrade this provider's scope.

## 9. Required tests before any provider is production-eligible

Provider contract tests must cover:
- insufficient scope is rejected;
- weaker scope cannot satisfy a stronger request;
- invalid or mismatched evidence is rejected;
- partial acquisition releases all acquired resources or returns recovery-required;
- timeout and cancellation do not permit writes;
- shutdown during acquisition/lease fails closed;
- thread-set/generation change invalidates the lease;
- release failure poisons the installer and blocks later writes;
- successful recovery is required before the installer becomes available again;
- host-managed coverage is rejected when an uncoordinated execution path exists.

Tests must distinguish mock-provider state-machine tests, real Win32 mechanism tests, and integration tests in the actual host process. Passing one category must not be described as passing another.

## 10. Preconditions for implementation

Do not implement or wire this abstraction into production until all of the following are available:

1. A documented execution-domain inventory for each hook site or hook group.
2. A host lifecycle proof for any proposed `StartupExclusive` mode, tied to Skyrim AE 1.7.104.0, SKSE 2.3.1, and the relevant initialization phase.
3. A thread-ownership/reachability proof for any proposed `HostManagedSet` mode.
4. A provider implementation whose actual mechanism matches its declared scope.
5. Deterministic failure/recovery tests and actual-host integration tests.
6. Independent machine-code, patch-length, calling-convention, and thunk-ABI approval for every hook site.

Until then, keep HookSafety isolated. Do not connect it to existing Community Shaders hooks, do not build a distributable DLL from this work, and do not treat standalone test success as evidence that Skyrim can run safely.
