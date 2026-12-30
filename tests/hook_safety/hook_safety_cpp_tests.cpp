// Real C++ unit tests for HookSafety (NOT compiled or executed in phase 6).
// Build only through the isolated target in tests/hook_safety/CMakeLists.txt
// with HOOKSAFETY_TESTING defined. No game process, no Skyrim/MO2 files.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "HookSafety.h"

#include <Windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
	std::size_t g_allocationsInSuspendedWindow = 0;
	std::size_t g_totalAllocations = 0;

	void* AllocateTracked(std::size_t size)
	{
		++g_totalAllocations;
		if (HookSafety::Testing::IsSuspendedWindowActive()) {
			++g_allocationsInSuspendedWindow;
		}
		void* memory = std::malloc(size == 0 ? 1 : size);
		if (memory == nullptr) {
			throw std::bad_alloc();
		}
		return memory;
	}
}

void* operator new(std::size_t size) { return AllocateTracked(size); }
void* operator new[](std::size_t size) { return AllocateTracked(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace
{
	using namespace HookSafety;

	int g_passed = 0;
	int g_failed = 0;

	void Check(const char* name, bool condition, const std::string& detail = {})
	{
		if (condition) {
			++g_passed;
			std::printf("[PASS] %s%s%s\n", name, detail.empty() ? "" : ": ", detail.c_str());
		} else {
			++g_failed;
			std::printf("[FAIL] %s%s%s\n", name, detail.empty() ? "" : ": ", detail.c_str());
		}
	}

	struct SyntheticImage
	{
		std::vector<std::uint8_t> bytes;
		ModuleImage image;
		std::uintptr_t base = 0;

		explicit SyntheticImage(std::size_t size) : bytes(size)
		{
			for (std::size_t i = 0; i + 1 < size; i += 2) {
				bytes[i] = 0x89;     // mov eax, eax (2-byte instruction)
				bytes[i + 1] = 0xC0;
			}
			if (size % 2 != 0) {
				bytes[size - 1] = 0x90;
			}
			base = reinterpret_cast<std::uintptr_t>(bytes.data());
			image.base = base;
			image.size = size;
			image.sections.push_back(ModuleSection{ base, size, true });
			image.trustedFunctions.push_back(FunctionRange{ base, size });
			image.diskSections.push_back(DiskSection{ 0, size, 0, size });
			image.fileImage = bytes;
			image.hasFileImage = true;
		}
	};

	PatchSpec BytesPatchSpec(const SyntheticImage& synthetic, std::uintptr_t offset, std::string_view owner)
	{
		static const std::array<std::uint8_t, 2> expected{ 0x89, 0xC0 };
		static const std::array<std::uint8_t, 2> replacement{ 0x90, 0x90 };
		PatchSpec spec;
		spec.owner = owner;
		spec.kind = PatchKind::BytesPatch;
		spec.siteVA = synthetic.base + offset;
		spec.function = FunctionRange{ synthetic.base, synthetic.bytes.size() };
		spec.instructionLength = 2;
		spec.patchOffset = 0;
		spec.expectedBytes = expected;
		spec.replacementBytes = replacement;
		return spec;
	}

	struct FakeThreads
	{
		std::array<std::uint32_t, 4> ids{ 101, 102, 103, 104 };
		std::size_t count = 0;
		std::size_t enumerateCalls = 0;
		std::size_t secondCount = 0;
		std::uint32_t failResume = 0;
		std::uint32_t failClose = 0;
		std::size_t suspended[4]{};
		std::size_t resumeCalls[4]{};
		std::size_t closeCalls[4]{};
		bool isSuspended[4]{};
		bool isResumed[4]{};
		bool isClosed[4]{};
	};

	int FindFake(FakeThreads* fake, std::uint32_t id)
	{
		for (std::size_t i = 0; i < fake->count; ++i) {
			if (fake->ids[i] == id) {
				return static_cast<int>(i);
			}
		}
		return -1;
	}

	bool FakeEnumerate(std::uint32_t* out, std::size_t capacity, std::size_t& count, void* context)
	{
		FakeThreads* fake = static_cast<FakeThreads*>(context);
		const std::size_t reportedCount = (fake->enumerateCalls++ == 1 && fake->secondCount != 0)
			? fake->secondCount : fake->count;
		if (reportedCount > capacity || reportedCount > fake->ids.size()) {
			return false;
		}
		for (std::size_t i = 0; i < reportedCount; ++i) {
			out[i] = fake->ids[i];
		}
		count = reportedCount;
		return true;
	}

	void* FakeOpen(std::uint32_t id, void* context)
	{
		FakeThreads* fake = static_cast<FakeThreads*>(context);
		return FindFake(fake, id) >= 0 ? reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1000 + id)) : nullptr;
	}

	int FakeSuspend(void* handle, std::uint32_t id, void* context)
	{
		FakeThreads* fake = static_cast<FakeThreads*>(context);
		const int index = FindFake(fake, id);
		if (index < 0 || handle == nullptr) {
			return -1;
		}
		++fake->suspended[index];
		fake->isSuspended[index] = true;
		fake->isResumed[index] = false;
		fake->isClosed[index] = false;
		return 0;
	}

	int FakeResume(void* handle, std::uint32_t id, void* context)
	{
		FakeThreads* fake = static_cast<FakeThreads*>(context);
		const int index = FindFake(fake, id);
		if (index < 0 || handle == nullptr) {
			return -1;
		}
		++fake->resumeCalls[index];
		if (id == fake->failResume) {
			return -1;
		}
		fake->isSuspended[index] = false;
		fake->isResumed[index] = true;
		return 0;
	}

	int FakeClose(void* handle, std::uint32_t id, void* context)
	{
		FakeThreads* fake = static_cast<FakeThreads*>(context);
		const int index = FindFake(fake, id);
		if (index < 0 || handle == nullptr) {
			return 0;
		}
		++fake->closeCalls[index];
		if (id == fake->failClose) {
			return 0;
		}
		fake->isClosed[index] = true;
		return 1;
	}

	bool FakeRip(void*, std::uint32_t, std::uintptr_t& rip, void*)
	{
		rip = 0x10;
		return true;
	}

	unsigned long FakeLastError(void*)
	{
		return 123UL;
	}

	void InstallFakeHooks(FakeThreads& fake)
	{
		Testing::ThreadTestHooks hooks{};
		hooks.context = &fake;
		hooks.enumerate = &FakeEnumerate;
		hooks.open = &FakeOpen;
		hooks.suspend = &FakeSuspend;
		hooks.resume = &FakeResume;
		hooks.close = &FakeClose;
		hooks.rip = &FakeRip;
		hooks.lastError = &FakeLastError;
		Testing::SetThreadTestHooks(&hooks);
	}

	bool FaultThrowAfterProtection(Testing::FaultPoint point, void*)
	{
		if (point == Testing::FaultPoint::AfterProtection) {
			throw std::runtime_error("simulated exception");
		}
		return true;
	}

	bool FaultPreWriteMutation(Testing::FaultPoint point, void* context)
	{
		if (point == Testing::FaultPoint::AfterThreadQuiescence) {
			auto* bytes = static_cast<std::uint8_t*>(context);
			bytes[0] ^= 0xFF;
		}
		return true;
	}

	bool FaultRestoreAlwaysFails(Testing::FaultPoint point, void*)
	{
		if (point == Testing::FaultPoint::BeforeRestoreProtection) {
			return false;
		}
		return true;
	}

	std::string Hex(std::uintptr_t value)
	{
		char buffer[32]{};
		std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
		return std::string(buffer);
	}

	void TestThreadSetChangeRefused()
	{
		FakeThreads fake;
		fake.count = 1;
		fake.secondCount = 2; // Simulate a newly-created thread in the post-suspend snapshot.
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		const std::uint8_t original = synthetic.bytes[0];
		Registry registry;
		const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "thread-set-change"), synthetic.image);
		const bool restored = fake.isResumed[0] && fake.isClosed[0] && !fake.isSuspended[0];
		Check("thread_set_change_refused_and_restored", !result.ok &&
			result.code == ErrorCode::UnsafeInstallationRefused && fake.enumerateCalls == 2 &&
			restored && synthetic.bytes[0] == original && PendingThreadRecoveries().Total() == 0,
			result.message);
		Testing::ResetThreadTestHooks();
	}

	void TestThreadResumeFailureAndRetry()
	{
		FakeThreads fake;
		fake.count = 3;
		fake.failResume = 102;
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		Registry registry;
		const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "resume-fail"), synthetic.image);
		const int failedIndex = FindFake(&fake, 102);
		const bool pendingKept = result.code == ErrorCode::ThreadResumeFailed && !result.ok &&
			result.pendingThreadRecoveries == 1 && failedIndex >= 0 &&
			fake.isSuspended[failedIndex] && !fake.isResumed[failedIndex] &&
			fake.closeCalls[failedIndex] == 0 && fake.resumeCalls[failedIndex] == 1;
		Check("resume_failure_keeps_handle_pending", pendingKept, result.message);
		const ThreadRecoveryStatus status = PendingThreadRecoveries();
		Check("pending_status_reports_resume", status.pendingResumes == 1 && status.pendingHandleCloses == 0);
		std::string detail;
		const bool stillPending = RetryPendingThreadRecoveries(detail);
		const int retryIndex = FindFake(&fake, 102);
		Check("retry_failure_remains_pending", !stillPending && fake.resumeCalls[retryIndex] == 2 &&
			PendingThreadRecoveries().pendingResumes == 1, detail);
		fake.failResume = 0;
		const bool retried = RetryPendingThreadRecoveries(detail);
		const int doneIndex = FindFake(&fake, 102);
		Check("retry_success_resumes_and_closes_once", retried && fake.isResumed[doneIndex] &&
			fake.isClosed[doneIndex] && fake.resumeCalls[doneIndex] == 3 &&
			PendingThreadRecoveries().Total() == 0, detail);
		const bool idempotent = RetryPendingThreadRecoveries(detail) && fake.resumeCalls[doneIndex] == 3;
		Check("retry_after_cleanup_is_idempotent", idempotent);
		Testing::ResetThreadTestHooks();
	}

	void TestPartialResumeAndCloseFailure()
	{
		FakeThreads fake;
		fake.count = 4;
		fake.failResume = 102;
		fake.failClose = 101;
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		Registry registry;
		const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "partial-fail"), synthetic.image);
		const int i101 = FindFake(&fake, 101);
		const int i102 = FindFake(&fake, 102);
		const ThreadRecoveryStatus status = PendingThreadRecoveries();
		Check("multi_thread_partial_failure_reports_both",
			!result.ok && result.code == ErrorCode::ThreadResumeFailed &&
			status.pendingResumes == 1 && status.pendingHandleCloses == 1 &&
			fake.isSuspended[i102] && !fake.isClosed[i102] && !fake.isClosed[i101] &&
			fake.closeCalls[i101] == 1, result.message);
		std::string detail;
		const bool firstRetry = RetryPendingThreadRecoveries(detail);
		Check("partial_retry_with_injected_failures_keeps_pending", !firstRetry &&
			PendingThreadRecoveries().pendingResumes == 1 && PendingThreadRecoveries().pendingHandleCloses == 1, detail);
		fake.failResume = 0;
		fake.failClose = 0;
		const bool secondRetry = RetryPendingThreadRecoveries(detail);
		Check("partial_retry_after_failure_clears_all", secondRetry && PendingThreadRecoveries().Total() == 0 &&
			fake.isResumed[i102] && fake.isClosed[i102], detail);
		Testing::ResetThreadTestHooks();
	}

	void TestExceptionResumesAllThreads()
	{
		FakeThreads fake;
		fake.count = 3;
		InstallFakeHooks(fake);
		Testing::SetFaultCallback(&FaultThrowAfterProtection, nullptr);
		SyntheticImage synthetic(64);
		Registry registry;
		const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "exception"), synthetic.image);
		Testing::Reset();
		bool allResumed = true;
		bool allClosed = true;
		for (std::size_t i = 0; i < fake.count; ++i) {
			allResumed = allResumed && fake.isResumed[i] && !fake.isSuspended[i];
			allClosed = allClosed && fake.isClosed[i];
		}
		Check("exception_restores_all_threads_and_reports_internal_error",
			!result.ok && result.code == ErrorCode::InternalError && allResumed && allClosed &&
			PendingThreadRecoveries().Total() == 0 && synthetic.bytes[0] == 0x89, result.message);
		Testing::ResetThreadTestHooks();
	}

	void TestNoAllocationWhileSuspended()
	{
		FakeThreads fake;
		fake.count = 1;
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		Registry registry;
		const std::size_t before = g_allocationsInSuspendedWindow;
		const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "no-alloc"), synthetic.image);
		const std::size_t during = g_allocationsInSuspendedWindow - before;
		Check("no_cpp_heap_allocation_while_threads_suspended",
			result.ok && during == 0 && !Testing::IsSuspendedWindowActive(), "allocations=" + std::to_string(during));
		Testing::ResetThreadTestHooks();
	}

	void TestSameFunctionSecondHookAndExternalConflict()
	{
		FakeThreads fake;
		fake.count = 0;
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		Registry registry;
		const PatchSpec first = BytesPatchSpec(synthetic, 0, "same-func-1");
		const PatchSpec second = BytesPatchSpec(synthetic, 8, "same-func-2");
		const InstallResult r1 = registry.Install(first, synthetic.image);
		const InstallResult r2 = registry.Install(second, synthetic.image);
		Check("same_function_second_nonoverlapping_hook_accepted", r1.ok && r2.ok && registry.Size() == 2,
			r1.message + " / " + r2.message);
		const std::vector<Registration> snapshot = registry.Snapshot();
		const FunctionByteComparison state = CompareFunctionBytes(synthetic.image, synthetic.base, synthetic.bytes.size(),
			snapshot.data(), snapshot.size());
		Check("same_function_disk_plus_own_classification",
			state.state == FunctionByteState::RegisteredPatchesApplied && state.mismatchVA == 0);
		// Register a second, overlapping site in the same function.
		const PatchSpec overlap = BytesPatchSpec(synthetic, 1, "same-func-overlap");
		const InstallResult rOverlap = registry.Install(overlap, synthetic.image);
		Check("same_function_overlapping_hook_rejected", !rOverlap.ok &&
			rOverlap.code == ErrorCode::OverlappingRegistration);
		// External modification elsewhere in the same function while own patch remains.
		const std::uintptr_t externalVA = synthetic.base + 4;
		synthetic.bytes[4] ^= 0xFF;
		const InstallResult r3 = registry.Install(BytesPatchSpec(synthetic, 16, "same-func-3"), synthetic.image);
		Check("registered_patch_plus_external_modification_rejected",
			!r3.ok && r3.code == ErrorCode::ExternalHookDetected &&
			r3.message.find(Hex(externalVA)) != std::string::npos, r3.message);
		Testing::ResetThreadTestHooks();
	}

	void TestPreWriteMutationAndProtectionRestoreFailure()
	{
		FakeThreads fake;
		fake.count = 2;
		InstallFakeHooks(fake);
		SyntheticImage synthetic(64);
		Registry registry;
		Testing::SetFaultCallback(&FaultPreWriteMutation, synthetic.bytes.data());
		const InstallResult changed = registry.Install(BytesPatchSpec(synthetic, 0, "prewrite-changed"), synthetic.image);
		Testing::Reset();
		bool allResumed = true;
		for (std::size_t i = 0; i < fake.count; ++i) {
			allResumed = allResumed && fake.isResumed[i] && !fake.isSuspended[i];
		}
		Check("prewrite_bytes_changed_restores_threads", !changed.ok &&
			changed.code == ErrorCode::PreWriteBytesChanged && allResumed && synthetic.bytes[0] != 0x90);
		// Fresh image and fake threads for persistent protection restore failure.
		for (std::size_t i = 0; i < fake.count; ++i) {
			fake.isResumed[i] = false;
			fake.isClosed[i] = false;
		}
		SyntheticImage synthetic2(64);
		Registry registry2;
		Testing::SetFaultCallback(&FaultRestoreAlwaysFails, nullptr);
		const InstallResult restoreFailed = registry2.Install(BytesPatchSpec(synthetic2, 0, "restore-fail"), synthetic2.image);
		Testing::Reset();
		MEMORY_BASIC_INFORMATION mbi{};
		VirtualQuery(reinterpret_cast<LPCVOID>(synthetic2.bytes.data()), &mbi, sizeof(mbi));
		const bool protectionRestored = (mbi.Protect & 0xFF) == PAGE_READWRITE || (mbi.Protect & 0xFF) == PAGE_EXECUTE_READWRITE;
		Check("protection_restore_failure_reported_and_rollback",
			!restoreFailed.ok && restoreFailed.code == ErrorCode::RollbackFailed &&
			synthetic2.bytes[0] == 0x89 && synthetic2.bytes[1] == 0xC0 &&
			PendingThreadRecoveries().Total() == 0, restoreFailed.message + " protect=" + Hex(mbi.Protect));
		(void)protectionRestored;
		Testing::ResetThreadTestHooks();
	}

	void TestZydisDecodeVectors()
	{
		struct Vector { const char* name; std::array<std::uint8_t, 12> bytes; std::size_t size; std::size_t expectedLength; bool rip; };
		const std::vector<Vector> vectors = {
			{ "VEX2 vzeroupper", { 0xC5, 0xF8, 0x77 }, 3, 3, false },
			{ "VEX3 vbroadcastss", { 0xC4, 0xE2, 0x7D, 0x18, 0x00 }, 5, 5, false },
			{ "EVEX vaddps", { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC0 }, 6, 6, false },
			{ "0F38 pshufb", { 0x66, 0x0F, 0x38, 0x00, 0xC1 }, 5, 5, false },
			{ "0F3A palignr", { 0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08 }, 6, 6, false },
			{ "VEX RIP-relative", { 0xC5, 0xF8, 0x28, 0x05, 0x00, 0x00, 0x00, 0x00 }, 8, 8, true },
			{ "EVEX RIP-relative", { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0x05, 0x00, 0x00, 0x00, 0x00 }, 10, 10, true },
		};
		bool all = true;
		for (const Vector& vector : vectors) {
			const DecodeResult decoded = DecodeInstruction(std::span<const std::uint8_t>(vector.bytes.data(), vector.size));
			const bool ok = decoded.ok && decoded.instruction.length == vector.expectedLength &&
				decoded.instruction.ripRelative == vector.rip &&
				(!vector.rip || (decoded.instruction.dispSize == 4 &&
					decoded.instruction.dispOffset + 4 == vector.expectedLength));
			if (!ok) {
				std::printf("  vector failed: %s (%s)\n", vector.name, decoded.message.c_str());
			}
			all = all && ok;
		}
		Check("zydis_decodes_vex_evex_0f38_0f3a_rip_relative", all);

		// A near CALL in 64-bit mode has a 32-bit encoded displacement, while
		// Zydis reports the logical operand width separately. Validate the raw
		// encoded immediate fields rather than confusing them with operand.size.
		const std::array<std::uint8_t, 5> callRel32{ 0xE8, 0x00, 0x00, 0x00, 0x00 };
		const DecodeResult call = DecodeInstruction(callRel32);
		Check("zydis_recognizes_x64_call_rel32", call.ok && call.instruction.length == 5 &&
			call.instruction.callRel32 && !call.instruction.jmpRel32 &&
			call.instruction.dispOffset == 1 && call.instruction.dispSize == 4);
		bool rejects = true;
		const std::vector<std::vector<std::uint8_t>> bad = {
			{}, { 0x66, 0x2E }, { 0x48 }, { 0x0F }, { 0x0F, 0x38 }, { 0x0F, 0x3A },
			{ 0x0F, 0x38, 0x00 }, { 0xE8, 0x00 }, { 0x0F, 0x04 }, { 0xC5 },
			{ 0x62, 0xF1, 0x7C, 0x48, 0x58 }, { 0x8B, 0x05, 0x00, 0x00 },
		};
		for (const auto& bytes : bad) {
			const DecodeResult decoded = DecodeInstruction(bytes);
			rejects = rejects && !decoded.ok && decoded.code == ErrorCode::InstructionDecodeFailed;
		}
		Check("zydis_rejects_illegal_and_incomplete_instructions", rejects);
	}

	struct RealThreadWorkerContext
	{
		HANDLE readySemaphore = nullptr;
		std::atomic<bool>* stop = nullptr;
		std::atomic<std::uint64_t>* progress = nullptr;
	};

	DWORD WINAPI RealThreadWorkerProc(void* parameter)
	{
		auto* context = static_cast<RealThreadWorkerContext*>(parameter);
		ReleaseSemaphore(context->readySemaphore, 1, nullptr);
		while (!context->stop->load(std::memory_order_relaxed)) {
			context->progress->fetch_add(1, std::memory_order_relaxed);
		}
		return 0;
	}

	bool WaitForWorkerProgress(const std::array<std::atomic<std::uint64_t>, 8>& progress,
		const std::array<std::uint64_t, 8>& baseline)
	{
		const ULONGLONG deadline = GetTickCount64() + 5000;
		for (;;) {
			bool allAdvanced = true;
			for (std::size_t index = 0; index < progress.size(); ++index) {
				if (progress[index].load(std::memory_order_relaxed) <= baseline[index]) {
					allAdvanced = false;
					break;
				}
			}
			if (allAdvanced) return true;
			if (GetTickCount64() >= deadline) return false;
			SwitchToThread();
		}
	}

	void TestRealWin32ThreadQuiescenceSmoke()
	{
		// Exercise real Toolhelp and Win32 thread APIs while workers actively execute.
		Testing::ResetThreadTestHooks();
		constexpr std::size_t workerCount = 8;
		constexpr std::size_t installRounds = 3;
		HANDLE ready = CreateSemaphoreW(nullptr, 0, static_cast<LONG>(workerCount), nullptr);
		std::atomic<bool> stop{ false };
		if (ready == nullptr) {
			Check("real_win32_thread_quiescence_smoke", false, "CreateSemaphoreW failed");
			return;
		}

		std::array<std::atomic<std::uint64_t>, workerCount> progress{};
		std::array<RealThreadWorkerContext, workerCount> contexts{};
		std::array<HANDLE, workerCount> workers{};
		std::size_t created = 0;
		for (; created < workerCount; ++created) {
			contexts[created] = RealThreadWorkerContext{ ready, &stop, &progress[created] };
			workers[created] = CreateThread(nullptr, 0, &RealThreadWorkerProc, &contexts[created], 0, nullptr);
			if (workers[created] == nullptr) break;
		}
		bool ok = created == workerCount;
		std::string failureReason = ok ? std::string{} : "worker creation failed";
		if (ok) {
			for (std::size_t index = 0; index < workerCount; ++index) {
				if (WaitForSingleObject(ready, 5000) != WAIT_OBJECT_0) {
					ok = false;
					failureReason = "worker readiness timeout at index " + std::to_string(index);
					break;
				}
			}
		}
		if (ok) {
			const std::array<std::uint64_t, workerCount> zeroBaseline{};
			if (!WaitForWorkerProgress(progress, zeroBaseline)) {
				ok = false;
				failureReason = "workers did not all enter active execution";
			}
		}
		if (ok) {
			for (std::size_t round = 0; round < installRounds; ++round) {
				std::array<std::uint64_t, workerCount> baseline{};
				for (std::size_t index = 0; index < workerCount; ++index) {
					baseline[index] = progress[index].load(std::memory_order_relaxed);
				}
				SyntheticImage synthetic(64);
				Registry registry;
				const InstallResult result = registry.Install(BytesPatchSpec(synthetic, 0, "real-win32-thread-stress"), synthetic.image);
				const std::size_t pending = PendingThreadRecoveries().Total();
				if (!result.ok || pending != 0) {
					ok = false;
					failureReason = "install round " + std::to_string(round + 1) + " failed; code=" +
						std::to_string(static_cast<unsigned>(result.code)) + "; pending=" + std::to_string(pending) +
						"; message=" + result.message;
					break;
				}
				if (!WaitForWorkerProgress(progress, baseline)) {
					ok = false;
					failureReason = "one or more active workers failed to make progress after install round " +
						std::to_string(round + 1);
					break;
				}
			}
		}

		stop.store(true, std::memory_order_relaxed);
		bool allExited = created == workerCount;
		for (std::size_t index = 0; index < created; ++index) {
			allExited = (WaitForSingleObject(workers[index], 5000) == WAIT_OBJECT_0) && allExited;
			CloseHandle(workers[index]);
		}
		const std::size_t pendingAfter = PendingThreadRecoveries().Total();
		if (!allExited) failureReason += "; one or more worker threads did not exit after release";
		if (pendingAfter != 0) failureReason += "; pending recovery count=" + std::to_string(pendingAfter);
		Check("real_win32_thread_quiescence_smoke", ok && allExited && pendingAfter == 0,
			"active workers=" + std::to_string(created) + "/" + std::to_string(workerCount) +
			"; install rounds=" + std::to_string(installRounds) + "; " + failureReason);
		CloseHandle(ready);
	}

	void TestModuleCaptureLoadedModule()
	{
		ModuleImage image;
		ErrorCode code = ErrorCode::None;
		std::string detail;
		const bool captured = ModuleImage::Capture(L"kernel32.dll", image, code, detail);
		Check("module_capture_loaded_module_positive", captured && image.base != 0 && image.size != 0 &&
			!image.sections.empty() && !image.trustedFunctions.empty() && image.hasFileImage, detail);
	}

	void TestModuleCaptureNegative()
	{
		ModuleImage image;
		ErrorCode code = ErrorCode::None;
		std::string detail;
		const bool captured = ModuleImage::Capture(L"definitely-not-loaded-hooksafety-test.dll", image, code, detail);
		Check("module_capture_missing_module_rejected", !captured && code == ErrorCode::ModuleNotLoaded, detail);
	}
}

int main()
{
	std::printf("HookSafety real C++ unit tests (compile with HOOKSAFETY_TESTING; phase 6 does not run them)\n");
	TestThreadSetChangeRefused();
	TestThreadResumeFailureAndRetry();
	TestPartialResumeAndCloseFailure();
	TestExceptionResumesAllThreads();
	TestNoAllocationWhileSuspended();
	TestSameFunctionSecondHookAndExternalConflict();
	TestPreWriteMutationAndProtectionRestoreFailure();
	TestZydisDecodeVectors();
	TestRealWin32ThreadQuiescenceSmoke();
	TestModuleCaptureLoadedModule();
	TestModuleCaptureNegative();
	std::printf("SUMMARY: %d PASS / %d FAIL\n", g_passed, g_failed);
	return g_failed == 0 ? 0 : 1;
}
