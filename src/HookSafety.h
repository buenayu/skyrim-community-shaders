#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace HookSafety
{
	/**
	 * Pre-install hook safety: trusted function-range/module checks, expected
	 * machine-code verification, Zydis-backed strict instruction-boundary and
	 * coverage checks, CALL/JMP/RIP-relative classification, external/unknown
	 * byte modification refusal, thread-quiescent no-allocation writes,
	 * per-page protection restoration and post-write byte verification.
	 *
	 * This module is standalone and does not install or modify any existing hook.
	 */
	enum class ErrorCode
	{
		None,
		InvalidArgument,
		ModuleNotLoaded,
		ModuleNameMismatch,
		ModuleHeaderInvalid,
		AddressOutsideModule,
		AddressOutsideExecutableSection,
		AddressNotReadable,
		AddressOverflow,
		FunctionOutsideModule,
		FunctionRangeInvalid,
		FunctionRangeNotTrusted,
		SiteOutsideFunction,
		InstructionCrossesFunctionBoundary,
		InstructionDecodeFailed,
		InstructionLengthMismatch,
		SiteNotInstructionBoundary,
		PatchRangeOutsideInstruction,
		ExpectedBytesLengthMismatch,
		ExpectedBytesMismatch,
		Rel32OpcodeMismatch,
		Rel32ExpectedTargetMismatch,
		Rel32TargetOutsideModule,
		RipRelativeNotDetected,
		RipRelativeOffsetMismatch,
		RipRelativeExpectedTargetMismatch,
		RipRelativeTargetOutsideModule,
		ReplacementTargetMismatch,
		ReplacementTargetNotExecutable,
		ReplacementTargetNotReadable,
		ExternalHookDetected,
		ExternalHookVerificationUnavailable,
		ExternalHookConflict,
		DuplicateRegistration,
		OverlappingRegistration,
		PreWriteBytesChanged,
		MemoryProtectionFailed,
		ProtectionRestoreFailed,
		FlushInstructionCacheFailed,
		PostWriteVerificationFailed,
		RollbackFailed,
		UnsafeInstallationRefused,
		ThreadSuspendFailed,
		ThreadContextInspectionFailed,
		ThreadRipInPatchRange,
		ThreadResumeFailed,
		MemoryAllocationFailed,
		InternalError,
		AlreadyInstalled,
	};

	const char* ToString(ErrorCode code);

	enum class PatchKind
	{
		CallRel32,
		JmpRel32,
		RipRelativeDisp32,
		BytesPatch,
	};

	struct FunctionRange
	{
		std::uintptr_t begin = 0;
		std::size_t size = 0;

		std::uintptr_t End() const { return begin + size; }
	};

	struct PatchSpec
	{
		std::string_view owner;
		PatchKind kind = PatchKind::BytesPatch;
		std::uintptr_t siteVA = 0;
		/** Must exactly match the function range from ModuleImage::trustedFunctions. */
		FunctionRange function{};
		std::size_t instructionLength = 0;
		std::size_t patchOffset = 0;
		std::span<const std::uint8_t> expectedBytes{};
		std::span<const std::uint8_t> replacementBytes{};
		std::uintptr_t expectedTargetVA = 0;
		std::uintptr_t replacementTargetVA = 0;
		bool allowExternalReplacementTarget = false;
	};

	struct InstructionInfo
	{
		std::size_t length = 0;
		bool callRel32 = false;
		bool jmpRel32 = false;
		bool ripRelative = false;
		std::size_t dispOffset = 0;
		std::size_t dispSize = 0;
		std::int32_t displacement = 0;
	};

	struct DecodeResult
	{
		bool ok = false;
		ErrorCode code = ErrorCode::None;
		InstructionInfo instruction{};
		std::string message;
	};

	/**
	 * Strict fail-closed x86-64 decoder backed by the vendored Zydis v4.1.1.
	 * Unsupported or incomplete encodings are rejected; instruction length and
	 * relative displacement location/size are taken from Zydis's decoded raw
	 * fields, never inferred from opcode defaults.
	 */
	DecodeResult DecodeInstruction(std::span<const std::uint8_t> bytes);

	struct ModuleSection
	{
		std::uintptr_t begin = 0;
		std::size_t size = 0;
		bool executable = false;
	};

	struct DiskSection
	{
		std::size_t rva = 0;
		std::size_t virtualSize = 0;
		std::size_t rawOffset = 0;
		std::size_t rawSize = 0;
	};

	struct ModuleImage
	{
		std::uintptr_t base = 0;
		std::size_t size = 0;
		std::vector<ModuleSection> sections;
		/** Sorted non-overlapping function extents from the module exception directory. */
		std::vector<FunctionRange> trustedFunctions;
		std::vector<DiskSection> diskSections;
		std::vector<std::uint8_t> fileImage;
		bool hasFileImage = false;

		static bool Capture(std::wstring_view moduleName, ModuleImage& out, ErrorCode& code, std::string& detail);

		bool Contains(std::uintptr_t va, std::size_t length) const;
		bool ExecutableContains(std::uintptr_t va, std::size_t length) const;
		bool ReadableContains(std::uintptr_t va, std::size_t length) const;
		bool IsReadableMemory(std::uintptr_t va, std::size_t length) const;
		bool IsExecutableMemory(std::uintptr_t va, std::size_t length) const;
		bool FindTrustedFunction(std::uintptr_t siteVA, FunctionRange& out) const;

		enum class OriginalBytesStatus
		{
			Match,
			Modified,
			Unavailable,
		};
		OriginalBytesStatus CompareOriginalBytes(std::uintptr_t va, std::size_t length) const;
		bool ReadOriginalBytes(std::uintptr_t va, std::size_t length, std::vector<std::uint8_t>& out) const;
	};

	struct ValidationResult
	{
		bool ok = false;
		ErrorCode code = ErrorCode::None;
		std::string message;
		InstructionInfo instruction{};
		std::vector<std::uint8_t> originalInstructionBytes;
	};

	ValidationResult Validate(const PatchSpec& spec, const ModuleImage& module);

	struct Registration
	{
		std::uint64_t id = 0;
		std::string owner;
		PatchKind kind = PatchKind::BytesPatch;
		std::uintptr_t siteVA = 0;
		std::size_t instructionLength = 0;
		std::size_t patchOffset = 0;
		std::vector<std::uint8_t> originalInstructionBytes;
		std::vector<std::uint8_t> replacementBytes;
		FunctionRange function{};
		std::uintptr_t expectedTargetVA = 0;
		std::uintptr_t replacementTargetVA = 0;
		bool allowExternalReplacementTarget = false;
		bool external = false;

		std::uintptr_t Begin() const { return siteVA; }
		std::uintptr_t End() const { return siteVA + instructionLength; }
	};

	/**
	 * Classification of the current bytes of a trusted function relative to the
	 * on-disk image plus HookSafety's own verified registrations.
	 */
	enum class FunctionByteState
	{
		DiskOriginal,
		RegisteredPatchesApplied,
		ExternalOrUnknownModification,
		RegistrySnapshotInconsistent,
		Unavailable,
	};

	struct FunctionByteComparison
	{
		FunctionByteState state = FunctionByteState::Unavailable;
		std::uintptr_t mismatchVA = 0;
	};

	/** Pure, bounded, non-allocating comparison usable while threads are suspended. */
	FunctionByteComparison CompareFunctionBytes(const ModuleImage& module, std::uintptr_t va, std::size_t length,
		const Registration* registrations, std::size_t registrationCount) noexcept;

	struct ExternalHookDescriptor
	{
		std::string_view owner;
		std::uintptr_t siteVA = 0;
		std::size_t length = 0;
	};

	struct InstallResult
	{
		bool ok = false;
		bool alreadyInstalled = false;
		ErrorCode code = ErrorCode::None;
		std::string message;
		std::uint64_t registrationId = 0;
		/** Threads whose ResumeThread failed or whose handles still need closing; retry via RetryPendingThreadRecoveries(). */
		std::size_t pendingThreadRecoveries = 0;
	};

	/** Pending threads are never silently abandoned after ResumeThread/CloseHandle failure. */
	struct ThreadRecoveryStatus
	{
		std::size_t pendingResumes = 0;
		std::size_t pendingHandleCloses = 0;

		std::size_t Total() const { return pendingResumes + pendingHandleCloses; }
	};

	ThreadRecoveryStatus PendingThreadRecoveries();
	/** Attempts each pending resume/close at most once per call. Returns true only when no pending entries remain. */
	bool RetryPendingThreadRecoveries(std::string& detail);

	class Registry
	{
	public:
		ValidationResult ValidatePatch(const PatchSpec& spec, const ModuleImage& module) const;

		/** Always rejects an existing site/overlap. */
		InstallResult Install(const PatchSpec& spec, const ModuleImage& module);

		/** Thread-safe repeated-init path: identical registration is a no-op success, conflicts reject. */
		InstallResult InstallOnce(const PatchSpec& spec, const ModuleImage& module);

		/** Register a hook managed outside HookSafety so overlapping installs are refused. */
		InstallResult RegisterExternal(const ExternalHookDescriptor& external);

		std::vector<Registration> Snapshot() const;
		std::size_t Size() const;

	private:
		InstallResult InstallImpl(const PatchSpec& spec, const ModuleImage& module, bool idempotent);
		static bool SameRegistration(const Registration& existing, const PatchSpec& spec);

		mutable std::mutex mutex_;
		std::vector<Registration> registrations_;
		std::uint64_t nextId_ = 1;
	};

#ifdef HOOKSAFETY_TESTING
	namespace Testing
	{
		enum class FaultPoint
		{
			AfterValidate,
			AfterThreadQuiescence,
			AfterProtection,
			AfterWrite,
			AfterFlush,
			BeforeRestoreProtection,
			BeforeRollbackFlush,
		};

		using FaultCallback = bool (*)(FaultPoint, void*);
		void SetFaultCallback(FaultCallback callback, void* context);
		void Reset();
		bool RaiseFault(FaultPoint point);

		/** True while at least one thread is suspended by HookSafety or retained pending recovery. */
		bool IsSuspendedWindowActive() noexcept;

		/**
		 * Deterministic test seam for thread-quiescence failure paths. Returning
		 * -1 from Suspend/Resume or 0 from Close simulates Win32 failure. Null hook
		 * fields fall back to the real Win32 operation. Only available in test builds.
		 */
		struct ThreadTestHooks
		{
			void* context = nullptr;
			bool (*enumerate)(std::uint32_t* ids, std::size_t capacity, std::size_t& count, void* context) = nullptr;
			void* (*open)(std::uint32_t id, void* context) = nullptr;
			int (*suspend)(void* handle, std::uint32_t id, void* context) = nullptr;
			int (*resume)(void* handle, std::uint32_t id, void* context) = nullptr;
			int (*close)(void* handle, std::uint32_t id, void* context) = nullptr;
			bool (*rip)(void* handle, std::uint32_t id, std::uintptr_t& rip, void* context) = nullptr;
			unsigned long (*lastError)(void* context) = nullptr;
		};
		void SetThreadTestHooks(const ThreadTestHooks* hooks);
		void ResetThreadTestHooks();
	}
#endif
}
