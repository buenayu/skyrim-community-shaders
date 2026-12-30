#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "HookSafety.h"

#include <Windows.h>
#include <TlHelp32.h>

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <exception>
#include <iterator>
#include <limits>
#include <utility>

namespace HookSafety
{
#ifdef HOOKSAFETY_TESTING
	namespace Testing
	{
		namespace
		{
			FaultCallback g_faultCallback = nullptr;
			void* g_faultContext = nullptr;
			ThreadTestHooks g_threadHooks{};
			bool g_threadHooksEnabled = false;
		}

		void SetFaultCallback(FaultCallback callback, void* context)
		{
			g_faultCallback = callback;
			g_faultContext = context;
		}

		void Reset()
		{
			g_faultCallback = nullptr;
			g_faultContext = nullptr;
		}

		bool RaiseFault(FaultPoint point)
		{
			if (g_faultCallback == nullptr) {
				return true;
			}
			return g_faultCallback(point, g_faultContext);
		}

		void SetThreadTestHooks(const ThreadTestHooks* hooks)
		{
			if (hooks == nullptr) {
				g_threadHooksEnabled = false;
				g_threadHooks = ThreadTestHooks{};
				return;
			}
			g_threadHooks = *hooks;
			g_threadHooksEnabled = true;
		}

		void ResetThreadTestHooks()
		{
			g_threadHooksEnabled = false;
			g_threadHooks = ThreadTestHooks{};
		}
	}
#endif

	namespace
	{
		constexpr std::size_t kMaxInstructionLength = 15;
		constexpr std::size_t kMaxThreads = 4096;
		constexpr std::size_t kMaxPendingRecoveries = kMaxThreads * 2;

#ifdef HOOKSAFETY_TESTING
#define HOOKSAFETY_FAULT_POINT(name) HookSafety::Testing::RaiseFault(HookSafety::Testing::FaultPoint::name)
#else
#define HOOKSAFETY_FAULT_POINT(name) true
#endif

		/** Fixed-size diagnostic buffer: safe to write while other threads are suspended. */
		struct Diagnostic
		{
			std::array<char, 512> text{};
			std::size_t length = 0;

			void Clear() noexcept
			{
				length = 0;
				text[0] = '\0';
			}

			void Append(const char* value) noexcept
			{
				if (value == nullptr) {
					return;
				}
				while (*value != '\0' && length + 1 < text.size()) {
					text[length++] = *value++;
				}
				text[length] = '\0';
			}

			void AppendChar(char value) noexcept
			{
				if (length + 1 < text.size()) {
					text[length++] = value;
					text[length] = '\0';
				}
			}

			void AppendHex(std::uintptr_t value) noexcept
			{
				static constexpr char digits[] = "0123456789ABCDEF";
				char buffer[2 + sizeof(std::uintptr_t) * 2];
				std::size_t count = 0;
				buffer[count++] = '0';
				buffer[count++] = 'x';
				bool started = false;
				const unsigned bits = static_cast<unsigned>(sizeof(std::uintptr_t) * 8);
				for (unsigned remaining = bits; remaining > 0;) {
					remaining -= 4;
					const unsigned digit = static_cast<unsigned>((value >> remaining) & 0xFu);
					if (digit != 0 || started || remaining == 0) {
						started = true;
						buffer[count++] = digits[digit];
					}
				}
				for (std::size_t index = 0; index < count; ++index) {
					AppendChar(buffer[index]);
				}
			}

			void AppendUnsigned(std::uint64_t value) noexcept
			{
				char buffer[24];
				std::size_t count = 0;
				do {
					buffer[count++] = static_cast<char>('0' + (value % 10));
					value /= 10;
				} while (value != 0);
				while (count > 0) {
					AppendChar(buffer[--count]);
				}
			}
		};

		std::string HexValue(std::uintptr_t value)
		{
			Diagnostic diagnostic;
			diagnostic.AppendHex(value);
			return std::string(diagnostic.text.data(), diagnostic.length);
		}

		std::mutex g_installMutex;
		std::atomic<unsigned> g_suspendedThreadCount{ 0 };

		struct PendingThreadRecovery
		{
			void* handle = nullptr;
			std::uint32_t id = 0;
			unsigned long lastError = 0;
			bool needsResume = false;
		};

		// Guarded by g_installMutex. Fixed capacity, no allocation during failure transfer.
		std::array<PendingThreadRecovery, kMaxPendingRecoveries> g_pendingRecoveries{};
		std::size_t g_pendingRecoveryCount = 0;

		void AdjustSuspendedCount(int delta) noexcept
		{
			if (delta > 0) {
				g_suspendedThreadCount.fetch_add(1, std::memory_order_acq_rel);
			} else if (delta < 0) {
				g_suspendedThreadCount.fetch_sub(1, std::memory_order_acq_rel);
			}
		}

		bool AddPendingRecovery(void* handle, std::uint32_t id, bool needsResume, unsigned long lastError) noexcept
		{
			if (g_pendingRecoveryCount >= g_pendingRecoveries.size()) {
				return false;
			}
			g_pendingRecoveries[g_pendingRecoveryCount++] = PendingThreadRecovery{ handle, id, lastError, needsResume };
			return true;
		}

		std::size_t PendingResumeCountInternal() noexcept
		{
			std::size_t count = 0;
			for (std::size_t index = 0; index < g_pendingRecoveryCount; ++index) {
				if (g_pendingRecoveries[index].needsResume) {
					++count;
				}
			}
			return count;
		}

		std::size_t PendingCloseCountInternal() noexcept
		{
			std::size_t count = 0;
			for (std::size_t index = 0; index < g_pendingRecoveryCount; ++index) {
				if (!g_pendingRecoveries[index].needsResume) {
					++count;
				}
			}
			return count;
		}

		unsigned long LastErrorForOperation() noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.lastError != nullptr) {
				return Testing::g_threadHooks.lastError(Testing::g_threadHooks.context);
			}
#endif
			return static_cast<unsigned long>(GetLastError());
		}

		bool EnumerateOtherThreadIds(std::uint32_t* out, std::size_t capacity, std::size_t& count, Diagnostic* detail) noexcept
		{
			count = 0;
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.enumerate != nullptr) {
				const bool ok = Testing::g_threadHooks.enumerate(out, capacity, count, Testing::g_threadHooks.context);
				if (!ok) {
					if (detail != nullptr) {
						detail->Append("thread enumeration failed");
					}
					return false;
				}
				if (count > capacity) {
					if (detail != nullptr) {
						detail->Append("thread count exceeds supported bound");
					}
					return false;
				}
				return true;
			}
#endif
			const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
			if (snapshot == INVALID_HANDLE_VALUE) {
				if (detail != nullptr) {
					detail->Append("CreateToolhelp32Snapshot failed");
				}
				return false;
			}
			THREADENTRY32 entry{};
			entry.dwSize = sizeof(entry);
			if (!Thread32First(snapshot, &entry)) {
				const DWORD error = GetLastError();
				CloseHandle(snapshot);
				if (error != ERROR_NO_MORE_FILES) {
					if (detail != nullptr) {
						detail->Append("Thread32First failed");
					}
					return false;
				}
				return true;
			}
			bool ok = true;
			do {
				if (entry.th32OwnerProcessID == GetCurrentProcessId() && entry.th32ThreadID != GetCurrentThreadId()) {
					if (count >= capacity) {
						if (detail != nullptr) {
							detail->Append("thread count exceeds supported bound");
						}
						ok = false;
						break;
					}
					out[count++] = static_cast<std::uint32_t>(entry.th32ThreadID);
				}
			} while (Thread32Next(snapshot, &entry));
			const DWORD error = GetLastError();
			if (error != ERROR_NO_MORE_FILES) {
				if (detail != nullptr) {
					detail->Append("Thread32Next failed");
				}
				ok = false;
			}
			CloseHandle(snapshot);
			return ok;
		}

		void* OpenThreadForQuiescence(std::uint32_t id) noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.open != nullptr) {
				return Testing::g_threadHooks.open(id, Testing::g_threadHooks.context);
			}
#endif
			return reinterpret_cast<void*>(OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
				FALSE, static_cast<DWORD>(id)));
		}

		bool SuspendThreadForQuiescence(void* handle, std::uint32_t id) noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.suspend != nullptr) {
				return Testing::g_threadHooks.suspend(handle, id, Testing::g_threadHooks.context) == 0;
			}
#endif
			return SuspendThread(reinterpret_cast<HANDLE>(handle)) != static_cast<DWORD>(-1);
		}

		bool ResumeThreadForQuiescence(void* handle, std::uint32_t id) noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.resume != nullptr) {
				return Testing::g_threadHooks.resume(handle, id, Testing::g_threadHooks.context) == 0;
			}
#endif
			return ResumeThread(reinterpret_cast<HANDLE>(handle)) != static_cast<DWORD>(-1);
		}

		bool CloseThreadHandleForQuiescence(void* handle, std::uint32_t id) noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.close != nullptr) {
				return Testing::g_threadHooks.close(handle, id, Testing::g_threadHooks.context) != 0;
			}
#endif
			return CloseHandle(reinterpret_cast<HANDLE>(handle)) != 0;
		}

		bool ReadThreadRipForQuiescence(void* handle, std::uint32_t id, std::uintptr_t& rip) noexcept
		{
#ifdef HOOKSAFETY_TESTING
			if (Testing::g_threadHooksEnabled && Testing::g_threadHooks.rip != nullptr) {
				return Testing::g_threadHooks.rip(handle, id, rip, Testing::g_threadHooks.context);
			}
#endif
			CONTEXT context{};
			context.ContextFlags = CONTEXT_CONTROL;
			if (!GetThreadContext(reinterpret_cast<HANDLE>(handle), &context)) {
				return false;
			}
			rip = static_cast<std::uintptr_t>(context.Rip);
			return true;
		}

		/**
		 * Unified thread recovery manager. Failed ResumeThread calls keep the
		 * original handle and identity in a fixed pending table and are never
		 * marked resumed/closed until Win32 confirms success. All access is under
		 * g_installMutex.
		 */
		bool RetryPendingRecoveriesInternal(Diagnostic* detail) noexcept
		{
			bool all = true;
			std::size_t writeIndex = 0;
			for (std::size_t index = 0; index < g_pendingRecoveryCount; ++index) {
				PendingThreadRecovery entry = g_pendingRecoveries[index];
				if (entry.needsResume) {
					if (!ResumeThreadForQuiescence(entry.handle, entry.id)) {
						entry.lastError = LastErrorForOperation();
						all = false;
						if (detail != nullptr) {
							detail->Append("ResumeThread retry failed; thread id=");
							detail->AppendUnsigned(entry.id);
							detail->Append(" error=");
							detail->AppendUnsigned(entry.lastError);
							detail->Append("; handle retained; ");
						}
						g_pendingRecoveries[writeIndex++] = entry;
						continue;
					}
					AdjustSuspendedCount(-1);
					entry.needsResume = false;
				}
				if (!CloseThreadHandleForQuiescence(entry.handle, entry.id)) {
					entry.lastError = LastErrorForOperation();
					all = false;
					if (detail != nullptr) {
						detail->Append("CloseHandle retry failed; thread id=");
						detail->AppendUnsigned(entry.id);
						detail->Append(" error=");
						detail->AppendUnsigned(entry.lastError);
						detail->Append("; handle retained; ");
					}
					g_pendingRecoveries[writeIndex++] = entry;
					continue;
				}
			}
			g_pendingRecoveryCount = writeIndex;
			return all && g_pendingRecoveryCount == 0;
		}

		struct ThreadEntry
		{
			void* handle = nullptr;
			std::uint32_t id = 0;
			bool suspended = false;
		};

		class ThreadQuiescenceGuard
		{
		public:
			ThreadQuiescenceGuard() = default;
			ThreadQuiescenceGuard(const ThreadQuiescenceGuard&) = delete;
			ThreadQuiescenceGuard& operator=(const ThreadQuiescenceGuard&) = delete;

			~ThreadQuiescenceGuard() noexcept
			{
				Diagnostic ignored;
				ErrorCode ignoredCode = ErrorCode::None;
				(void)Release(ignoredCode, &ignored);
			}

			bool Acquire(std::uintptr_t site, std::size_t length, ErrorCode& code, Diagnostic* detail) noexcept
			{
				code = ErrorCode::None;
				if (detail != nullptr) {
					detail->Clear();
				}
				if (active_ || count_ != 0) {
					code = ErrorCode::InvalidArgument;
					if (detail != nullptr) {
						detail->Append("thread quiescence already active");
					}
					return false;
				}
				std::array<std::uint32_t, kMaxThreads> ids{};
				std::size_t idCount = 0;
				Diagnostic local;
				if (!EnumerateOtherThreadIds(ids.data(), ids.size(), idCount, &local)) {
					code = ErrorCode::ThreadSuspendFailed;
					if (detail != nullptr) {
						*detail = local;
					}
					return false;
				}
				if (idCount > kMaxThreads || g_pendingRecoveryCount + idCount * 2 > kMaxPendingRecoveries) {
					code = ErrorCode::UnsafeInstallationRefused;
					if (detail != nullptr) {
						detail->Append("thread recovery capacity unavailable");
					}
					return false;
				}

				active_ = true;
				count_ = 0;
				auto abortAcquire = [&](ErrorCode original) -> bool {
					Diagnostic cleanup;
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = Release(releaseCode, &cleanup);
					if (detail != nullptr) {
						detail->Clear();
						detail->Append(local.text);
						if (!released) {
							detail->Append("; cleanup: ");
							detail->Append(cleanup.text);
						}
					}
					code = released ? original : ErrorCode::ThreadResumeFailed;
					return false;
				};

				for (std::size_t index = 0; index < idCount; ++index) {
					void* handle = OpenThreadForQuiescence(ids[index]);
					if (handle == nullptr) {
						local.Append("OpenThread failed for thread id=");
						local.AppendUnsigned(ids[index]);
						return abortAcquire(ErrorCode::ThreadSuspendFailed);
					}
					threads_[count_++] = ThreadEntry{ handle, ids[index], false };
				}

				for (std::size_t index = 0; index < count_; ++index) {
					ThreadEntry& thread = threads_[index];
					if (!SuspendThreadForQuiescence(thread.handle, thread.id)) {
						local.Append("SuspendThread failed for thread id=");
						local.AppendUnsigned(thread.id);
							return abortAcquire(ErrorCode::ThreadSuspendFailed);
					}
					thread.suspended = true;
					AdjustSuspendedCount(+1);
				}

				afterCount_ = 0;
				if (!EnumerateOtherThreadIds(afterIds_.data(), afterIds_.size(), afterCount_, &local)) {
					return abortAcquire(ErrorCode::UnsafeInstallationRefused);
				}
				if (afterCount_ != count_) {
					local.Append("thread set changed while quiescing");
					return abortAcquire(ErrorCode::UnsafeInstallationRefused);
				}
				for (std::size_t after = 0; after < afterCount_; ++after) {
					bool found = false;
					for (std::size_t existing = 0; existing < count_; ++existing) {
						if (threads_[existing].id == afterIds_[after]) {
							found = true;
							break;
						}
					}
					if (!found) {
						local.Append("new thread detected while quiescing");
						return abortAcquire(ErrorCode::UnsafeInstallationRefused);
					}
				}

				const std::uintptr_t rangeEnd = site + length;
				for (std::size_t index = 0; index < count_; ++index) {
					const ThreadEntry& thread = threads_[index];
					std::uintptr_t rip = 0;
					if (!ReadThreadRipForQuiescence(thread.handle, thread.id, rip)) {
						local.Append("GetThreadContext failed for thread id=");
						local.AppendUnsigned(thread.id);
						return abortAcquire(ErrorCode::ThreadContextInspectionFailed);
					}
					if (rip >= site && rip < rangeEnd) {
						local.Append("thread RIP lies inside the instruction being modified; thread id=");
						local.AppendUnsigned(thread.id);
						return abortAcquire(ErrorCode::ThreadRipInPatchRange);
					}
				}
				if (detail != nullptr) {
					detail->Clear();
				}
				return true;
			}

			/** Attempts every suspended-thread resume and every handle close exactly once per call. */
			bool Release(ErrorCode& code, Diagnostic* detail) noexcept
			{
				code = ErrorCode::None;
				if (count_ == 0) {
					active_ = false;
					return true;
				}
				bool allResumed = true;
				bool allClosed = true;
				for (std::size_t index = 0; index < count_; ++index) {
					ThreadEntry& thread = threads_[index];
					if (thread.handle == nullptr) {
						continue;
					}
					if (thread.suspended) {
						if (!ResumeThreadForQuiescence(thread.handle, thread.id)) {
							const unsigned long error = LastErrorForOperation();
							allResumed = false;
							if (detail != nullptr) {
								detail->Append("ResumeThread failed; thread id=");
								detail->AppendUnsigned(thread.id);
								detail->Append(" error=");
								detail->AppendUnsigned(error);
								detail->Append("; handle retained for retry; ");
							}
							if (AddPendingRecovery(thread.handle, thread.id, true, error)) {
								thread.handle = nullptr; // ownership transferred, still marked suspended in pending table
							} else {
								// Unreachable after pre-suspension capacity check; never close an unrestored thread handle.
								if (detail != nullptr) {
									detail->Append("pending recovery table full; handle intentionally leaked; ");
								}
								continue;
							}
							thread.suspended = false;
							AdjustSuspendedCount(-1);
						}
						if (!CloseThreadHandleForQuiescence(thread.handle, thread.id)) {
							const unsigned long error = LastErrorForOperation();
							allClosed = false;
							if (detail != nullptr) {
								detail->Append("CloseHandle failed; thread id=");
								detail->AppendUnsigned(thread.id);
								detail->Append(" error=");
								detail->AppendUnsigned(error);
								detail->Append("; handle retained for retry; ");
							}
							if (AddPendingRecovery(thread.handle, thread.id, false, error)) {
								thread.handle = nullptr;
							}
							continue;
						}
						thread.handle = nullptr;
					}
					count_ = 0;
					active_ = false;
					if (!allResumed) {
						code = ErrorCode::ThreadResumeFailed;
						return false;
					}
					if (!allClosed) {
						code = ErrorCode::ThreadResumeFailed;
						return false;
					}
					return true;
				}

			private:
				std::array<ThreadEntry, kMaxThreads> threads_{};
				std::array<std::uint32_t, kMaxThreads> afterIds_{};
				std::size_t count_ = 0;
				std::size_t afterCount_ = 0;
				bool active_ = false;
			};

			struct PageEntry
			{
				std::uintptr_t page = 0;
				DWORD oldProtect = 0;
				bool changed = false;
			};

			class PageProtectionGuard
			{
			public:
				PageProtectionGuard() = default;
				PageProtectionGuard(const PageProtectionGuard&) = delete;
				PageProtectionGuard& operator=(const PageProtectionGuard&) = delete;

				~PageProtectionGuard() noexcept
				{
					if (active_ || count_ != 0) {
						Diagnostic ignored;
						(void)Restore(&ignored);
					}
				}

				ErrorCode Enable(std::uintptr_t va, std::size_t length, Diagnostic* detail) noexcept
				{
					if (active_ || count_ != 0) {
						if (detail != nullptr) {
							detail->Append("protection guard already active");
						}
						return ErrorCode::InvalidArgument;
					}
					if (length == 0 || va > std::numeric_limits<std::uintptr_t>::max() - length) {
						if (detail != nullptr) {
							detail->Append("invalid protection range");
						}
						return ErrorCode::AddressOverflow;
					}
					SYSTEM_INFO info{};
					GetSystemInfo(&info);
					pageSize_ = info.dwPageSize;
					if (pageSize_ < 16 || (pageSize_ & (pageSize_ - 1)) != 0) {
						if (detail != nullptr) {
							detail->Append("unsupported page size");
						}
						return ErrorCode::MemoryProtectionFailed;
					}
					const std::uintptr_t end = va + length;
					const std::uintptr_t firstPage = va & ~(static_cast<std::uintptr_t>(pageSize_) - 1);
					const std::uintptr_t lastPage = (end - 1) & ~(static_cast<std::uintptr_t>(pageSize_) - 1);
					const std::size_t count = static_cast<std::size_t>((lastPage - firstPage) / pageSize_ + 1);
					if (count == 0 || count > entries_.size()) {
						if (detail != nullptr) {
							detail->Append("instruction range spans unsupported page count");
						}
						return ErrorCode::MemoryProtectionFailed;
					}

					for (std::size_t index = 0; index < count; ++index) {
						const std::uintptr_t page = firstPage + static_cast<std::uintptr_t>(index) * pageSize_;
						DWORD oldProtect = 0;
						if (!VirtualProtect(reinterpret_cast<void*>(page), pageSize_, PAGE_EXECUTE_READWRITE, &oldProtect)) {
							if (detail != nullptr) {
								detail->Append("VirtualProtect to write failed at ");
								detail->AppendHex(page);
							}
							bool cleanupOk = true;
							for (std::size_t previous = 0; previous < index; ++previous) {
								DWORD ignored = 0;
								if (!VirtualProtect(reinterpret_cast<void*>(entries_[previous].page), pageSize_,
										entries_[previous].oldProtect, &ignored)) {
									cleanupOk = false;
									if (detail != nullptr) {
										detail->Append("; protection rollback failed at ");
										detail->AppendHex(entries_[previous].page);
									}
									continue;
								}
								entries_[previous].changed = false;
							}
							if (cleanupOk) {
								count_ = 0;
								active_ = false;
								return ErrorCode::MemoryProtectionFailed;
							}
							count_ = index;
							active_ = true;
							return ErrorCode::ProtectionRestoreFailed;
						}
						entries_[index] = PageEntry{ page, oldProtect, true };
						count_ = index + 1;
					}
					active_ = true;
					return ErrorCode::None;
				}

				bool Restore(Diagnostic* detail) noexcept
				{
					if (!active_ && count_ == 0) {
						return true;
					}
					bool all = true;
					for (std::size_t index = count_; index > 0; --index) {
						PageEntry& entry = entries_[index - 1];
						if (!entry.changed) {
							continue;
						}
						const bool simulatedFailure = !HOOKSAFETY_FAULT_POINT(BeforeRestoreProtection);
						DWORD ignored = 0;
						const BOOL protectedOk = VirtualProtect(reinterpret_cast<void*>(entry.page), pageSize_, entry.oldProtect, &ignored);
						if (!protectedOk) {
							all = false;
							if (detail != nullptr) {
								detail->Append("VirtualProtect restore failed at ");
								detail->AppendHex(entry.page);
								detail->Append("; ");
							}
							continue;
						}
						MEMORY_BASIC_INFORMATION mbi{};
						const DWORD expectedBase = entry.oldProtect & 0xFF;
						if (VirtualQuery(reinterpret_cast<LPCVOID>(entry.page), &mbi, sizeof(mbi)) == 0 ||
							mbi.State != MEM_COMMIT || (mbi.Protect & 0xFF) != expectedBase) {
							all = false;
							if (detail != nullptr) {
								detail->Append("restored page protection verification failed at ");
								detail->AppendHex(entry.page);
								detail->Append("; ");
							}
							continue;
						}
						if (simulatedFailure) {
							all = false;
							if (detail != nullptr) {
								detail->Append("simulated protection restore failure at ");
								detail->AppendHex(entry.page);
								detail->Append("; ");
							}
							continue;
						}
						entry.changed = false;
					}
					if (all) {
						active_ = false;
						count_ = 0;
					}
					return all;
				}

				bool ReopenWritable(Diagnostic* detail) noexcept
				{
					if (count_ == 0) {
						return true;
					}
					bool all = true;
					for (std::size_t index = 0; index < count_; ++index) {
						DWORD current = 0;
						if (!VirtualProtect(reinterpret_cast<void*>(entries_[index].page), pageSize_, PAGE_EXECUTE_READWRITE, &current)) {
							all = false;
							if (detail != nullptr) {
								detail->Append("reopen writable failed at ");
								detail->AppendHex(entries_[index].page);
								detail->Append("; ");
							}
							continue;
						}
						entries_[index].changed = true;
					}
					if (all) {
						active_ = true;
					}
					return all;
				}

				bool Active() const noexcept { return active_; }

			private:
				std::array<PageEntry, 2> entries_{};
				std::size_t count_ = 0;
				DWORD pageSize_ = 0;
				bool active_ = false;
			};

			bool IsProcessReadable(std::uintptr_t va, std::size_t length) noexcept
			{
				if (length == 0) {
					return false;
				}
				if (va > std::numeric_limits<std::uintptr_t>::max() - length) {
					return false;
				}
				std::uintptr_t cursor = va;
				std::size_t remaining = length;
				while (remaining > 0) {
					MEMORY_BASIC_INFORMATION mbi{};
					if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) == 0) {
						return false;
					}
					if (mbi.State != MEM_COMMIT) {
						return false;
					}
					if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
						return false;
					}
					const DWORD protection = mbi.Protect & 0xFF;
					if (protection != PAGE_READONLY && protection != PAGE_READWRITE && protection != PAGE_WRITECOPY &&
						protection != PAGE_EXECUTE_READ && protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY) {
						return false;
					}
					const std::uintptr_t regionBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
					if (mbi.RegionSize > std::numeric_limits<std::uintptr_t>::max() - regionBase) {
						return false;
					}
					const std::uintptr_t regionEnd = regionBase + mbi.RegionSize;
					if (regionEnd <= cursor) {
						return false;
					}
					const std::size_t available = static_cast<std::size_t>(regionEnd - cursor);
					const std::size_t chunk = available < remaining ? available : remaining;
					cursor += chunk;
					remaining -= chunk;
				}
				return true;
			}

			bool IsProcessExecutable(std::uintptr_t va, std::size_t length) noexcept
			{
				if (length == 0) {
					return false;
				}
				if (va > std::numeric_limits<std::uintptr_t>::max() - length) {
					return false;
				}
				std::uintptr_t cursor = va;
				std::size_t remaining = length;
				while (remaining > 0) {
					MEMORY_BASIC_INFORMATION mbi{};
					if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) == 0) {
						return false;
					}
					if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
						return false;
					}
					const DWORD protection = mbi.Protect & 0xFF;
					if (protection != PAGE_EXECUTE_READ && protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY) {
						return false;
					}
					const std::uintptr_t regionBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
					if (mbi.RegionSize > std::numeric_limits<std::uintptr_t>::max() - regionBase) {
						return false;
					}
					const std::uintptr_t regionEnd = regionBase + mbi.RegionSize;
					if (regionEnd <= cursor) {
						return false;
					}
					const std::size_t available = static_cast<std::size_t>(regionEnd - cursor);
					const std::size_t chunk = available < remaining ? available : remaining;
					cursor += chunk;
					remaining -= chunk;
				}
				return true;
			}

			ValidationResult Fail(ErrorCode code, std::string message, InstructionInfo info = {}, std::vector<std::uint8_t> original = {})
			{
				ValidationResult result;
				result.ok = false;
				result.code = code;
				result.message = std::move(message);
				result.instruction = info;
				result.originalInstructionBytes = std::move(original);
				return result;
			}

			bool ReadDiskBytesNoAlloc(const ModuleImage& module, std::uintptr_t va, std::size_t length, std::uint8_t* out) noexcept
			{
				if (!module.hasFileImage || length == 0 || out == nullptr || !module.Contains(va, length)) {
					return false;
				}
				std::size_t imageOffset = static_cast<std::size_t>(va - module.base);
				std::size_t written = 0;
				while (written < length) {
					const DiskSection* found = nullptr;
					for (const DiskSection& section : module.diskSections) {
						if (section.virtualSize != 0 && imageOffset >= section.rva &&
							imageOffset - section.rva < section.virtualSize) {
							found = &section;
							break;
						}
					}
					if (found == nullptr) {
						return false;
					}
					const std::size_t delta = imageOffset - found->rva;
					const std::size_t sectionRemaining = found->virtualSize - delta;
					const std::size_t remaining = length - written;
					const std::size_t chunk = sectionRemaining < remaining ? sectionRemaining : remaining;
					for (std::size_t index = 0; index < chunk; ++index) {
						const std::size_t within = delta + index;
						if (within < found->rawSize && found->rawOffset + within < module.fileImage.size()) {
							out[written + index] = module.fileImage[found->rawOffset + within];
						} else {
							out[written + index] = 0;
						}
					}
					imageOffset += chunk;
					written += chunk;
				}
				return true;
			}

			ErrorCode CheckBoundary(const ModuleImage& module, const PatchSpec& spec, const FunctionRange& trusted)
			{
				if (trusted.size == 0 || trusted.begin > std::numeric_limits<std::uintptr_t>::max() - trusted.size) {
					return ErrorCode::FunctionRangeInvalid;
				}
				const std::uintptr_t functionEnd = trusted.End();
				if (spec.siteVA < trusted.begin || spec.siteVA >= functionEnd) {
					return ErrorCode::SiteOutsideFunction;
				}
				if (spec.instructionLength == 0 || spec.instructionLength > functionEnd - spec.siteVA) {
					return ErrorCode::InstructionCrossesFunctionBoundary;
				}
				std::uintptr_t cursor = trusted.begin;
				while (cursor < spec.siteVA) {
					const std::size_t remaining = static_cast<std::size_t>(functionEnd - cursor);
					const std::size_t available = remaining < kMaxInstructionLength ? remaining : kMaxInstructionLength;
					if (available == 0) {
						return ErrorCode::AddressNotReadable;
					}
					std::uint8_t buffer[kMaxInstructionLength]{};
					if (!ReadDiskBytesNoAlloc(module, cursor, available, buffer)) {
						return ErrorCode::AddressNotReadable;
					}
					// Decode from the on-disk baseline, never from bytes modified by another caller.
					const DecodeResult decoded = DecodeInstruction(std::span<const std::uint8_t>(buffer, available));
					if (!decoded.ok) {
						return ErrorCode::InstructionDecodeFailed;
					}
					const std::uintptr_t next = cursor + decoded.instruction.length;
					if (next <= cursor || next > spec.siteVA || next > functionEnd) {
						return ErrorCode::SiteNotInstructionBoundary;
					}
					cursor = next;
				}
				return cursor == spec.siteVA ? ErrorCode::None : ErrorCode::SiteNotInstructionBoundary;
			}

			bool RollbackOriginalBytes(std::uintptr_t site, std::size_t length, const std::uint8_t* original,
				std::size_t originalSize, Diagnostic* detail) noexcept
			{
				if (length > kMaxInstructionLength || original == nullptr || originalSize != length) {
					if (detail != nullptr) {
						detail->Append("rollback length invalid; ");
					}
					return false;
				}
				std::memcpy(reinterpret_cast<void*>(site), original, length);
				const bool flushed = FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(site), length) != 0;
				if (!flushed && detail != nullptr) {
					detail->Append("rollback FlushInstructionCache failed; ");
				}
				std::array<std::uint8_t, kMaxInstructionLength> verify{};
				std::memcpy(verify.data(), reinterpret_cast<const void*>(site), length);
				if (std::memcmp(verify.data(), original, length) != 0) {
					if (detail != nullptr) {
						detail->Append("rollback byte verification failed; ");
					}
					return false;
				}
				return flushed;
			}

			bool ReadWholeFile(const std::wstring& path, std::vector<std::uint8_t>& out, std::string& detail)
			{
				const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
					FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
				if (file == INVALID_HANDLE_VALUE) {
					detail = "cannot open module file for original-byte snapshot";
					return false;
				}
				LARGE_INTEGER fileSize{};
				if (!GetFileSizeEx(file, &fileSize) || fileSize.QuadPart <= 0 ||
					static_cast<std::uint64_t>(fileSize.QuadPart) > std::numeric_limits<std::size_t>::max()) {
					CloseHandle(file);
					detail = "invalid module file size";
					return false;
				}
				out.resize(static_cast<std::size_t>(fileSize.QuadPart));
				std::size_t offset = 0;
				while (offset < out.size()) {
					const std::size_t left = out.size() - offset;
					const DWORD request = static_cast<DWORD>(left < 1024 * 1024 ? left : 1024 * 1024);
					DWORD read = 0;
					if (!ReadFile(file, out.data() + offset, request, &read, nullptr) || read == 0) {
						CloseHandle(file);
						out.clear();
						detail = "cannot read module file";
						return false;
					}
					offset += read;
				}
				CloseHandle(file);
				return true;
			}

			bool ParseDiskSections(const std::vector<std::uint8_t>& file, std::size_t expectedImageSize,
				ModuleImage& out, ErrorCode& code, std::string& detail)
			{
				if (file.size() < sizeof(IMAGE_DOS_HEADER)) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image too small for DOS header";
					return false;
				}
				const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
				if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image invalid DOS header";
					return false;
				}
				const std::size_t ntOffset = static_cast<std::size_t>(dos->e_lfanew);
				if (ntOffset > file.size() || sizeof(IMAGE_NT_HEADERS64) > file.size() - ntOffset) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image NT header outside file";
					return false;
				}
				const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + ntOffset);
				if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image is not PE32+";
					return false;
				}
				if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image invalid section count";
					return false;
				}
				if (nt->OptionalHeader.SizeOfImage != expectedImageSize) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image SizeOfImage differs from loaded module";
					return false;
				}
				const std::size_t minOptional = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
					16 * sizeof(IMAGE_DATA_DIRECTORY);
				if (nt->FileHeader.SizeOfOptionalHeader < minOptional) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image optional header too small";
					return false;
				}
				const std::size_t sectionTableOffset = ntOffset + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
					static_cast<std::size_t>(nt->FileHeader.SizeOfOptionalHeader);
				if (sectionTableOffset > file.size()) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image section table outside file";
					return false;
				}
				const std::size_t sectionCount = nt->FileHeader.NumberOfSections;
				if (sectionCount > (file.size() - sectionTableOffset) / sizeof(IMAGE_SECTION_HEADER)) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "disk image section table truncated";
					return false;
				}
				const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(file.data() + sectionTableOffset);
				out.diskSections.clear();
				for (std::size_t index = 0; index < sectionCount; ++index) {
					const IMAGE_SECTION_HEADER& section = sections[index];
					const std::size_t rawVirtual = static_cast<std::size_t>(section.Misc.VirtualSize);
					const std::size_t rawData = static_cast<std::size_t>(section.SizeOfRawData);
					const std::size_t virtualSize = rawVirtual > rawData ? rawVirtual : rawData;
					const std::size_t rawSize = rawData;
					const std::size_t rawOffset = static_cast<std::size_t>(section.PointerToRawData);
					if (rawSize != 0 && (rawOffset > file.size() || rawSize > file.size() - rawOffset)) {
						code = ErrorCode::ModuleHeaderInvalid;
						detail = "disk image raw section outside file";
						return false;
					}
					if (section.VirtualAddress >= expectedImageSize || virtualSize == 0) {
						continue;
					}
					const std::size_t clamped = virtualSize < expectedImageSize - static_cast<std::size_t>(section.VirtualAddress)
						? virtualSize : expectedImageSize - static_cast<std::size_t>(section.VirtualAddress);
					out.diskSections.push_back(DiskSection{
						static_cast<std::size_t>(section.VirtualAddress), clamped, rawOffset, rawSize });
				}
				return true;
			}

			bool ParseTrustedFunctions(ModuleImage& image, ErrorCode& code, std::string& detail)
			{
				// Loaded module headers were validated by Capture before this call.
				const std::uintptr_t base = image.base;
				const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
				const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<std::size_t>(dos->e_lfanew));
				const IMAGE_DATA_DIRECTORY directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
				if (directory.VirtualAddress == 0 || directory.Size == 0) {
					// No exception directory: no site can prove a trusted function boundary.
					return true;
				}
				if (directory.Size % sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) != 0) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "exception directory size is not entry-aligned";
					return false;
				}
				if (directory.VirtualAddress >= image.size ||
					directory.Size > image.size - static_cast<std::size_t>(directory.VirtualAddress)) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "exception directory outside module";
					return false;
				}
				const std::uintptr_t table = base + static_cast<std::size_t>(directory.VirtualAddress);
				if (!IsProcessReadable(table, directory.Size)) {
					code = ErrorCode::ModuleHeaderInvalid;
					detail = "exception directory unreadable";
					return false;
				}
				const std::size_t count = directory.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
				const auto* entries = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(table);
				std::uintptr_t previousEnd = 0;
				image.trustedFunctions.clear();
				image.trustedFunctions.reserve(count);
				for (std::size_t index = 0; index < count; ++index) {
					const IMAGE_RUNTIME_FUNCTION_ENTRY& entry = entries[index];
					if (entry.BeginAddress == 0 && entry.EndAddress == 0) {
						continue;
					}
					if (entry.BeginAddress >= entry.EndAddress || entry.EndAddress > image.size) {
						code = ErrorCode::ModuleHeaderInvalid;
						detail = "exception directory contains invalid function range";
						return false;
					}
					const std::uintptr_t begin = base + static_cast<std::size_t>(entry.BeginAddress);
					const std::uintptr_t end = base + static_cast<std::size_t>(entry.EndAddress);
					if (previousEnd != 0 && begin < previousEnd) {
						code = ErrorCode::ModuleHeaderInvalid;
						detail = "exception directory function ranges overlap or are unsorted";
						return false;
					}
					image.trustedFunctions.push_back(FunctionRange{ begin, static_cast<std::size_t>(end - begin) });
					previousEnd = end;
				}
				return true;
			}

			ValidationResult ValidateInternal(const PatchSpec& spec, const ModuleImage& module,
				const Registration* registrations, std::size_t registrationCount)
			{
				if (spec.owner.empty() || spec.siteVA == 0 || spec.instructionLength == 0 ||
					spec.instructionLength > kMaxInstructionLength) {
					return Fail(ErrorCode::InvalidArgument, "owner/site/instruction_length invalid");
				}
				if (spec.patchOffset > spec.instructionLength) {
					return Fail(ErrorCode::PatchRangeOutsideInstruction, "patch offset beyond instruction");
				}
				if (spec.expectedBytes.empty() || spec.expectedBytes.size() != spec.replacementBytes.size()) {
					return Fail(ErrorCode::ExpectedBytesLengthMismatch, "expected/replacement length mismatch");
				}
				if (spec.expectedBytes.size() > spec.instructionLength - spec.patchOffset) {
					return Fail(ErrorCode::PatchRangeOutsideInstruction, "patch crosses instruction boundary");
				}
				if (spec.function.size == 0 || spec.function.begin == 0) {
					return Fail(ErrorCode::FunctionRangeInvalid, "empty function range");
				}
				if (spec.function.begin > std::numeric_limits<std::uintptr_t>::max() - spec.function.size) {
					return Fail(ErrorCode::AddressOverflow, "function range overflow");
				}
				const std::uintptr_t functionEnd = spec.function.begin + spec.function.size;
				if (spec.siteVA < spec.function.begin || spec.siteVA >= functionEnd) {
					return Fail(ErrorCode::SiteOutsideFunction, "site outside function range");
				}
				if (!module.Contains(spec.function.begin, spec.function.size)) {
					return Fail(ErrorCode::FunctionOutsideModule, "function outside module");
				}
				if (!module.Contains(spec.siteVA, spec.instructionLength)) {
					return Fail(ErrorCode::AddressOutsideModule, "site outside module");
				}
				if (!module.ExecutableContains(spec.siteVA, spec.instructionLength)) {
					return Fail(ErrorCode::AddressOutsideExecutableSection, "site outside executable section");
				}
				if (!module.ReadableContains(spec.siteVA, spec.instructionLength)) {
					return Fail(ErrorCode::AddressNotReadable, "site unreadable");
				}
				if (!module.ReadableContains(spec.function.begin, spec.function.size)) {
					return Fail(ErrorCode::AddressNotReadable, "function unreadable");
				}
				FunctionRange trusted{};
				if (!module.FindTrustedFunction(spec.siteVA, trusted) ||
					spec.function.begin != trusted.begin || spec.function.size != trusted.size) {
					return Fail(ErrorCode::FunctionRangeNotTrusted,
						"function range does not exactly match the module exception-directory function entry");
				}
				if (spec.siteVA > trusted.End()) {
					return Fail(ErrorCode::SiteOutsideFunction, "site outside trusted function range");
				}
				if (spec.instructionLength > trusted.End() - spec.siteVA) {
					return Fail(ErrorCode::InstructionCrossesFunctionBoundary,
						"declared instruction extends past trusted function boundary");
				}
				if (!module.hasFileImage) {
					return Fail(ErrorCode::ExternalHookVerificationUnavailable,
						"module original-byte snapshot unavailable; cannot rule out external hooks");
				}
				const FunctionByteComparison comparison = CompareFunctionBytes(module, trusted.begin, trusted.size,
					registrations, registrationCount);
				if (comparison.state == FunctionByteState::ExternalOrUnknownModification) {
					return Fail(ErrorCode::ExternalHookDetected,
						"unregistered modification at " + HexValue(comparison.mismatchVA) +
						"; does not match disk original plus verified HookSafety registrations");
				}
				if (comparison.state == FunctionByteState::RegistrySnapshotInconsistent) {
					return Fail(ErrorCode::ExternalHookVerificationUnavailable,
						"a HookSafety registration does not correspond to the disk original snapshot at " +
						HexValue(comparison.mismatchVA));
				}
				if (comparison.state == FunctionByteState::Unavailable) {
					return Fail(ErrorCode::ExternalHookVerificationUnavailable,
						"cannot compare function bytes with module original snapshot plus registered patches");
				}

				std::vector<std::uint8_t> original(spec.instructionLength);
				std::memcpy(original.data(), reinterpret_cast<const void*>(spec.siteVA), original.size());
				const DecodeResult decoded = DecodeInstruction(original);
				if (!decoded.ok) {
					return Fail(ErrorCode::InstructionDecodeFailed, decoded.message, {}, std::move(original));
				}
				const ErrorCode boundary = CheckBoundary(module, spec, trusted);
				if (boundary != ErrorCode::None) {
					return Fail(boundary, "site is not an instruction boundary from trusted function entry",
						decoded.instruction, std::move(original));
				}
				if (decoded.instruction.length != spec.instructionLength) {
					return Fail(ErrorCode::InstructionLengthMismatch,
						"decoded length does not match declared instruction length", decoded.instruction, std::move(original));
				}
				const std::span<const std::uint8_t> patchActual(original.data() + spec.patchOffset, spec.expectedBytes.size());
				if (!std::equal(spec.expectedBytes.begin(), spec.expectedBytes.end(), patchActual.begin(), patchActual.end())) {
					return Fail(ErrorCode::ExpectedBytesMismatch,
						"expected bytes differ from actual machine code", decoded.instruction, std::move(original));
				}

				if (spec.kind == PatchKind::CallRel32 || spec.kind == PatchKind::JmpRel32) {
					const bool isCall = spec.kind == PatchKind::CallRel32;
					const std::uint8_t opcode = isCall ? 0xE8 : 0xE9;
					if (spec.instructionLength != 5 || spec.patchOffset != 0 || spec.expectedBytes.size() != 5) {
						return Fail(ErrorCode::Rel32OpcodeMismatch, "rel32 patch must cover exactly one 5-byte instruction",
							decoded.instruction, std::move(original));
					}
					if (original[0] != opcode || (isCall && !decoded.instruction.callRel32) || (!isCall && !decoded.instruction.jmpRel32)) {
						return Fail(ErrorCode::Rel32OpcodeMismatch, "opcode is not the requested CALL/JMP",
							decoded.instruction, std::move(original));
					}
					if (decoded.instruction.dispOffset != 1 || decoded.instruction.dispSize != 4) {
						return Fail(ErrorCode::Rel32OpcodeMismatch, "decoded rel32 displacement location is not standard",
							decoded.instruction, std::move(original));
					}
					const std::int64_t oldTarget = static_cast<std::int64_t>(spec.siteVA) + 5 +
						static_cast<std::int64_t>(decoded.instruction.displacement);
					if (spec.expectedTargetVA == 0 || oldTarget <= 0 || static_cast<std::uintptr_t>(oldTarget) != spec.expectedTargetVA) {
						return Fail(ErrorCode::Rel32ExpectedTargetMismatch, "old rel32 target differs from expected target",
							decoded.instruction, std::move(original));
					}
					if (!module.ExecutableContains(spec.expectedTargetVA, 1) ||
						!module.IsExecutableMemory(spec.expectedTargetVA, 1)) {
						return Fail(ErrorCode::Rel32TargetOutsideModule, "old rel32 target outside executable module memory",
							decoded.instruction, std::move(original));
					}
					if (spec.replacementBytes[0] != opcode) {
						return Fail(ErrorCode::Rel32OpcodeMismatch, "replacement opcode mismatch", decoded.instruction, std::move(original));
					}
					const std::int32_t newRel = static_cast<std::int32_t>(
						static_cast<std::uint32_t>(spec.replacementBytes[1]) |
						(static_cast<std::uint32_t>(spec.replacementBytes[2]) << 8) |
						(static_cast<std::uint32_t>(spec.replacementBytes[3]) << 16) |
						(static_cast<std::uint32_t>(spec.replacementBytes[4]) << 24));
					const std::int64_t newTarget = static_cast<std::int64_t>(spec.siteVA) + 5 + static_cast<std::int64_t>(newRel);
					if (spec.replacementTargetVA == 0 || newTarget <= 0 || static_cast<std::uintptr_t>(newTarget) != spec.replacementTargetVA) {
						return Fail(ErrorCode::ReplacementTargetMismatch, "replacement rel32 target mismatch",
							decoded.instruction, std::move(original));
					}
					if (spec.allowExternalReplacementTarget) {
						if (!module.IsExecutableMemory(spec.replacementTargetVA, 1)) {
							return Fail(ErrorCode::ReplacementTargetNotExecutable, "external replacement target not executable",
								decoded.instruction, std::move(original));
						}
					} else if (!module.ExecutableContains(spec.replacementTargetVA, 1) ||
						!module.IsExecutableMemory(spec.replacementTargetVA, 1)) {
						return Fail(ErrorCode::ReplacementTargetNotExecutable, "replacement target outside executable module memory",
							decoded.instruction, std::move(original));
					}
				} else if (spec.kind == PatchKind::RipRelativeDisp32) {
					if (!decoded.instruction.ripRelative) {
						return Fail(ErrorCode::RipRelativeNotDetected, "decoder found no RIP-relative operand",
							decoded.instruction, std::move(original));
					}
					if (spec.patchOffset != decoded.instruction.dispOffset || spec.expectedBytes.size() != 4) {
						return Fail(ErrorCode::RipRelativeOffsetMismatch, "patch offset must equal RIP displacement offset",
							decoded.instruction, std::move(original));
					}
					const std::int64_t oldTarget = static_cast<std::int64_t>(spec.siteVA) +
						static_cast<std::int64_t>(decoded.instruction.length) + static_cast<std::int64_t>(decoded.instruction.displacement);
					if (spec.expectedTargetVA == 0 || oldTarget <= 0 || static_cast<std::uintptr_t>(oldTarget) != spec.expectedTargetVA) {
						return Fail(ErrorCode::RipRelativeExpectedTargetMismatch, "old RIP-relative target mismatch",
							decoded.instruction, std::move(original));
					}
					if (!module.ReadableContains(spec.expectedTargetVA, 1)) {
						return Fail(ErrorCode::RipRelativeTargetOutsideModule, "old RIP-relative target outside readable module",
							decoded.instruction, std::move(original));
					}
					const std::int32_t newDisp = static_cast<std::int32_t>(
						static_cast<std::uint32_t>(spec.replacementBytes[0]) |
						(static_cast<std::uint32_t>(spec.replacementBytes[1]) << 8) |
						(static_cast<std::uint32_t>(spec.replacementBytes[2]) << 16) |
						(static_cast<std::uint32_t>(spec.replacementBytes[3]) << 24));
					const std::int64_t newTarget = static_cast<std::int64_t>(spec.siteVA) +
						static_cast<std::int64_t>(decoded.instruction.length) + static_cast<std::int64_t>(newDisp);
					if (spec.replacementTargetVA == 0 || newTarget <= 0 || static_cast<std::uintptr_t>(newTarget) != spec.replacementTargetVA) {
						return Fail(ErrorCode::ReplacementTargetMismatch, "replacement RIP-relative target mismatch",
							decoded.instruction, std::move(original));
					}
					if (spec.allowExternalReplacementTarget) {
						if (!module.IsReadableMemory(spec.replacementTargetVA, 1)) {
							return Fail(ErrorCode::ReplacementTargetNotReadable, "external RIP target not readable",
								decoded.instruction, std::move(original));
						}
					} else if (!module.ReadableContains(spec.replacementTargetVA, 1)) {
						return Fail(ErrorCode::ReplacementTargetNotReadable, "replacement RIP target outside readable module",
							decoded.instruction, std::move(original));
					}
				} else if (spec.kind == PatchKind::BytesPatch) {
					// Byte-exact expected/replacement checks above are the complete validation.
				} else {
					return Fail(ErrorCode::InvalidArgument, "unknown patch kind", decoded.instruction, std::move(original));
				}

				ValidationResult result;
				result.ok = true;
				result.code = ErrorCode::None;
				result.message = "ok";
				result.instruction = decoded.instruction;
				result.originalInstructionBytes = std::move(original);
				return result;
			}
		}

		const char* ToString(ErrorCode code)
		{
			switch (code) {
			case ErrorCode::None: return "None";
			case ErrorCode::InvalidArgument: return "InvalidArgument";
			case ErrorCode::ModuleNotLoaded: return "ModuleNotLoaded";
			case ErrorCode::ModuleNameMismatch: return "ModuleNameMismatch";
			case ErrorCode::ModuleHeaderInvalid: return "ModuleHeaderInvalid";
			case ErrorCode::AddressOutsideModule: return "AddressOutsideModule";
			case ErrorCode::AddressOutsideExecutableSection: return "AddressOutsideExecutableSection";
			case ErrorCode::AddressNotReadable: return "AddressNotReadable";
			case ErrorCode::AddressOverflow: return "AddressOverflow";
			case ErrorCode::FunctionOutsideModule: return "FunctionOutsideModule";
			case ErrorCode::FunctionRangeInvalid: return "FunctionRangeInvalid";
			case ErrorCode::FunctionRangeNotTrusted: return "FunctionRangeNotTrusted";
			case ErrorCode::SiteOutsideFunction: return "SiteOutsideFunction";
			case ErrorCode::InstructionCrossesFunctionBoundary: return "InstructionCrossesFunctionBoundary";
			case ErrorCode::InstructionDecodeFailed: return "InstructionDecodeFailed";
			case ErrorCode::InstructionLengthMismatch: return "InstructionLengthMismatch";
			case ErrorCode::SiteNotInstructionBoundary: return "SiteNotInstructionBoundary";
			case ErrorCode::PatchRangeOutsideInstruction: return "PatchRangeOutsideInstruction";
			case ErrorCode::ExpectedBytesLengthMismatch: return "ExpectedBytesLengthMismatch";
			case ErrorCode::ExpectedBytesMismatch: return "ExpectedBytesMismatch";
			case ErrorCode::Rel32OpcodeMismatch: return "Rel32OpcodeMismatch";
			case ErrorCode::Rel32ExpectedTargetMismatch: return "Rel32ExpectedTargetMismatch";
			case ErrorCode::Rel32TargetOutsideModule: return "Rel32TargetOutsideModule";
			case ErrorCode::RipRelativeNotDetected: return "RipRelativeNotDetected";
			case ErrorCode::RipRelativeOffsetMismatch: return "RipRelativeOffsetMismatch";
			case ErrorCode::RipRelativeExpectedTargetMismatch: return "RipRelativeExpectedTargetMismatch";
			case ErrorCode::RipRelativeTargetOutsideModule: return "RipRelativeTargetOutsideModule";
			case ErrorCode::ReplacementTargetMismatch: return "ReplacementTargetMismatch";
			case ErrorCode::ReplacementTargetNotExecutable: return "ReplacementTargetNotExecutable";
			case ErrorCode::ReplacementTargetNotReadable: return "ReplacementTargetNotReadable";
			case ErrorCode::ExternalHookDetected: return "ExternalHookDetected";
			case ErrorCode::ExternalHookVerificationUnavailable: return "ExternalHookVerificationUnavailable";
			case ErrorCode::ExternalHookConflict: return "ExternalHookConflict";
			case ErrorCode::DuplicateRegistration: return "DuplicateRegistration";
			case ErrorCode::OverlappingRegistration: return "OverlappingRegistration";
			case ErrorCode::PreWriteBytesChanged: return "PreWriteBytesChanged";
			case ErrorCode::MemoryProtectionFailed: return "MemoryProtectionFailed";
			case ErrorCode::ProtectionRestoreFailed: return "ProtectionRestoreFailed";
			case ErrorCode::FlushInstructionCacheFailed: return "FlushInstructionCacheFailed";
			case ErrorCode::PostWriteVerificationFailed: return "PostWriteVerificationFailed";
			case ErrorCode::RollbackFailed: return "RollbackFailed";
			case ErrorCode::UnsafeInstallationRefused: return "UnsafeInstallationRefused";
			case ErrorCode::ThreadSuspendFailed: return "ThreadSuspendFailed";
			case ErrorCode::ThreadContextInspectionFailed: return "ThreadContextInspectionFailed";
			case ErrorCode::ThreadRipInPatchRange: return "ThreadRipInPatchRange";
			case ErrorCode::ThreadResumeFailed: return "ThreadResumeFailed";
			case ErrorCode::MemoryAllocationFailed: return "MemoryAllocationFailed";
			case ErrorCode::InternalError: return "InternalError";
			case ErrorCode::AlreadyInstalled: return "AlreadyInstalled";
			default: return "Unknown";
			}
		}

		DecodeResult DecodeInstruction(std::span<const std::uint8_t> bytes)
		{
			DecodeResult result;
			if (bytes.empty()) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "empty instruction buffer";
				return result;
			}
			if (bytes.size() > kMaxInstructionLength) {
				bytes = bytes.first(kMaxInstructionLength);
			}
			ZydisDecoder decoder{};
			if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "ZydisDecoderInit failed";
				return result;
			}
			ZydisDecodedInstruction decoded{};
			ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data(), static_cast<ZyanUSize>(bytes.size()),
					&decoded, operands))) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "Zydis rejected unsupported, invalid or truncated instruction";
				return result;
			}
			if (decoded.length == 0 || decoded.length > kMaxInstructionLength || decoded.length > bytes.size()) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "Zydis returned invalid instruction length";
				return result;
			}

			InstructionInfo info{};
			info.length = static_cast<std::size_t>(decoded.length);
			if (decoded.encoding == ZYDIS_ENCODING_LEGACY && decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
				(decoded.opcode == 0xE8 || decoded.opcode == 0xE9) && decoded.length == 5 &&
				decoded.operand_count >= 1 && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
				operands[0].imm.is_relative == ZYAN_TRUE && operands[0].imm.size == 32 &&
				decoded.raw.imm[0].is_relative == ZYAN_TRUE && decoded.raw.imm[0].size == 32 &&
				decoded.raw.imm[0].offset == 1 && decoded.raw.imm[0].offset + 4 <= decoded.length) {
				const ZyanI64 displacement = decoded.raw.imm[0].value.s;
				if (displacement >= std::numeric_limits<std::int32_t>::min() &&
					displacement <= std::numeric_limits<std::int32_t>::max()) {
					info.callRel32 = decoded.opcode == 0xE8;
					info.jmpRel32 = decoded.opcode == 0xE9;
					info.dispOffset = static_cast<std::size_t>(decoded.raw.imm[0].offset);
					info.dispSize = 4;
					info.displacement = static_cast<std::int32_t>(displacement);
				}
			}

			std::size_t ripRelativeCount = 0;
			for (std::size_t index = 0; index < decoded.operand_count && index < ZYDIS_MAX_OPERAND_COUNT; ++index) {
				const ZydisDecodedOperand& operand = operands[index];
				if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY && operand.mem.base == ZYDIS_REGISTER_RIP) {
					++ripRelativeCount;
					if (operand.mem.index != ZYDIS_REGISTER_NONE || operand.mem.disp.has_displacement != ZYAN_TRUE ||
						decoded.raw.disp.size != 32 || decoded.raw.disp.offset + 4 > decoded.length ||
						decoded.raw.disp.value < std::numeric_limits<std::int32_t>::min() ||
						decoded.raw.disp.value > std::numeric_limits<std::int32_t>::max() ||
						operand.mem.disp.value != decoded.raw.disp.value) {
						result.code = ErrorCode::InstructionDecodeFailed;
						result.message = "RIP-relative operand has unsupported base/index or displacement form";
						return result;
					}
					info.ripRelative = true;
					info.dispOffset = static_cast<std::size_t>(decoded.raw.disp.offset);
					info.dispSize = 4;
					info.displacement = static_cast<std::int32_t>(decoded.raw.disp.value);
				}
			}
			if (ripRelativeCount > 1) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "multiple RIP-relative operands are ambiguous";
				return result;
			}
			if (info.dispOffset + info.dispSize > info.length) {
				result.code = ErrorCode::InstructionDecodeFailed;
				result.message = "decoded displacement lies outside instruction";
				return result;
			}
			result.ok = true;
			result.code = ErrorCode::None;
			result.instruction = info;
			result.message = "ok";
			return result;
		}

		bool ModuleImage::Capture(std::wstring_view moduleName, ModuleImage& out, ErrorCode& code, std::string& detail)
		{
			code = ErrorCode::None;
			detail.clear();
			out = ModuleImage{};
			if (moduleName.empty()) {
				code = ErrorCode::InvalidArgument;
				detail = "empty module name";
				return false;
			}
			const std::wstring requested(moduleName);
			const HMODULE handle = GetModuleHandleW(requested.c_str());
			if (handle == nullptr) {
				code = ErrorCode::ModuleNotLoaded;
				detail = "module is not loaded";
				return false;
			}
			wchar_t pathBuffer[32768]{};
			const DWORD pathLength = GetModuleFileNameW(handle, pathBuffer, static_cast<DWORD>(std::size(pathBuffer)));
			if (pathLength == 0 || static_cast<std::size_t>(pathLength) >= std::size(pathBuffer)) {
				code = ErrorCode::ModuleNameMismatch;
				detail = "cannot resolve loaded module name";
				return false;
			}
			std::wstring_view path(pathBuffer, pathLength);
			const std::size_t slash = path.find_last_of(L"\\/");
			const std::wstring_view baseName = slash == std::wstring_view::npos ? path : path.substr(slash + 1);
			const std::wstring actual(baseName);
			if (_wcsicmp(actual.c_str(), requested.c_str()) != 0) {
				code = ErrorCode::ModuleNameMismatch;
				detail = "loaded module basename does not match expected module";
				return false;
			}

			const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(handle);
			if (!IsProcessReadable(base, sizeof(IMAGE_DOS_HEADER))) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "DOS header unreadable";
				return false;
			}
			const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
			if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "invalid DOS header";
				return false;
			}
			const std::size_t lfanew = static_cast<std::size_t>(dos->e_lfanew);
			if (lfanew > std::numeric_limits<std::size_t>::max() - sizeof(IMAGE_NT_HEADERS64) ||
				base > std::numeric_limits<std::uintptr_t>::max() - lfanew ||
				!IsProcessReadable(base + lfanew, sizeof(IMAGE_NT_HEADERS64))) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "NT header outside readable module memory";
				return false;
			}
			const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + lfanew);
			if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "invalid PE32+ header";
				return false;
			}
			if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "invalid section count";
				return false;
			}
			if (nt->OptionalHeader.SizeOfImage == 0) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "zero SizeOfImage";
				return false;
			}
			const std::size_t minOptional = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
				16 * sizeof(IMAGE_DATA_DIRECTORY);
			if (nt->FileHeader.SizeOfOptionalHeader < minOptional) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "optional header too small";
				return false;
			}
			out.base = base;
			out.size = static_cast<std::size_t>(nt->OptionalHeader.SizeOfImage);
			if (lfanew > out.size || out.size - lfanew < offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
					static_cast<std::size_t>(nt->FileHeader.SizeOfOptionalHeader)) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "section table outside module image";
				return false;
			}
			const std::size_t sectionTableOffset = lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
				static_cast<std::size_t>(nt->FileHeader.SizeOfOptionalHeader);
			const std::size_t sectionTableSize = static_cast<std::size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
			if (sectionTableOffset > out.size || sectionTableSize > out.size - sectionTableOffset ||
				base > std::numeric_limits<std::uintptr_t>::max() - sectionTableOffset ||
				!IsProcessReadable(base + sectionTableOffset, sectionTableSize)) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "section table unreadable";
				return false;
			}
			const auto* section = reinterpret_cast<const IMAGE_SECTION_HEADER*>(base + sectionTableOffset);
			for (WORD index = 0; index < nt->FileHeader.NumberOfSections; ++index, ++section) {
				const std::size_t virtualSize = static_cast<std::size_t>(section->Misc.VirtualSize);
				const std::size_t rawData = static_cast<std::size_t>(section->SizeOfRawData);
				const std::size_t rawSize = virtualSize > rawData ? virtualSize : rawData;
				if (rawSize == 0 || section->VirtualAddress >= out.size) {
					continue;
				}
				const std::size_t available = out.size - static_cast<std::size_t>(section->VirtualAddress);
				const std::size_t sectionSize = rawSize < available ? rawSize : available;
				ModuleSection item{};
				item.begin = base + static_cast<std::size_t>(section->VirtualAddress);
				item.size = sectionSize;
				item.executable = (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
				out.sections.push_back(item);
			}
			if (out.sections.empty()) {
				code = ErrorCode::ModuleHeaderInvalid;
				detail = "no mapped sections";
				out = ModuleImage{};
				return false;
			}
			if (!ParseTrustedFunctions(out, code, detail)) {
				out = ModuleImage{};
				return false;
			}

			std::vector<std::uint8_t> file;
			if (!ReadWholeFile(std::wstring(path.data(), path.size()), file, detail)) {
				code = ErrorCode::ExternalHookVerificationUnavailable;
				out = ModuleImage{};
				return false;
			}
			if (!ParseDiskSections(file, out.size, out, code, detail)) {
				out = ModuleImage{};
				return false;
			}
			out.fileImage = std::move(file);
			out.hasFileImage = true;
			return true;
		}

		bool ModuleImage::Contains(std::uintptr_t va, std::size_t length) const
		{
			if (base == 0 || size == 0 || va < base) {
				return false;
			}
			const std::uintptr_t offset = va - base;
			if (offset >= size || length > size - static_cast<std::size_t>(offset)) {
				return false;
			}
			return true;
		}

		bool ModuleImage::ExecutableContains(std::uintptr_t va, std::size_t length) const
		{
			if (!Contains(va, length)) {
				return false;
			}
			for (const auto& section : sections) {
				if (!section.executable || va < section.begin) {
					continue;
				}
				const std::uintptr_t offset = va - section.begin;
				if (offset < section.size && length <= section.size - static_cast<std::size_t>(offset)) {
					return true;
				}
			}
			return false;
		}

		bool ModuleImage::ReadableContains(std::uintptr_t va, std::size_t length) const
		{
			return Contains(va, length) && IsProcessReadable(va, length);
		}

		bool ModuleImage::IsReadableMemory(std::uintptr_t va, std::size_t length) const
		{
			return IsProcessReadable(va, length);
		}

		bool ModuleImage::IsExecutableMemory(std::uintptr_t va, std::size_t length) const
		{
			return IsProcessExecutable(va, length);
		}

		bool ModuleImage::FindTrustedFunction(std::uintptr_t siteVA, FunctionRange& out) const
		{
			auto it = std::upper_bound(trustedFunctions.begin(), trustedFunctions.end(), siteVA,
				[](std::uintptr_t value, const FunctionRange& range) { return value < range.begin; });
			if (it == trustedFunctions.begin()) {
				return false;
			}
			--it;
			if (siteVA < it->begin || it->size == 0 || it->begin > std::numeric_limits<std::uintptr_t>::max() - it->size) {
				return false;
			}
			if (siteVA >= it->End()) {
				return false;
			}
			out = *it;
			return true;
		}

		bool ModuleImage::ReadOriginalBytes(std::uintptr_t va, std::size_t length, std::vector<std::uint8_t>& out) const
		{
			if (!hasFileImage || length == 0 || !Contains(va, length)) {
				return false;
			}
			out.resize(length);
			return ReadDiskBytesNoAlloc(*this, va, length, out.data());
		}

		ModuleImage::OriginalBytesStatus ModuleImage::CompareOriginalBytes(std::uintptr_t va, std::size_t length) const
		{
			if (!hasFileImage || length == 0 || !Contains(va, length)) {
				return OriginalBytesStatus::Unavailable;
			}
			std::size_t imageOffset = static_cast<std::size_t>(va - base);
			std::uintptr_t cursor = va;
			std::size_t remaining = length;
			std::array<std::uint8_t, 4096> diskBuffer{};
			while (remaining > 0) {
				const DiskSection* found = nullptr;
				for (const DiskSection& section : diskSections) {
					if (section.virtualSize != 0 && imageOffset >= section.rva &&
						imageOffset - section.rva < section.virtualSize) {
						found = &section;
						break;
					}
				}
				if (found == nullptr) {
					return OriginalBytesStatus::Unavailable;
				}
				const std::size_t delta = imageOffset - found->rva;
				const std::size_t sectionRemaining = found->virtualSize - delta;
				const std::size_t take = remaining < sectionRemaining ? remaining : sectionRemaining;
				const std::size_t chunk = take < diskBuffer.size() ? take : diskBuffer.size();
				for (std::size_t index = 0; index < chunk; ++index) {
					const std::size_t within = delta + index;
					if (within < found->rawSize && found->rawOffset + within < fileImage.size()) {
						diskBuffer[index] = fileImage[found->rawOffset + within];
					} else {
						diskBuffer[index] = 0;
					}
				}
				if (!IsProcessReadable(cursor, chunk)) {
					return OriginalBytesStatus::Unavailable;
				}
				if (std::memcmp(reinterpret_cast<const void*>(cursor), diskBuffer.data(), chunk) != 0) {
					return OriginalBytesStatus::Modified;
				}
				cursor += chunk;
				imageOffset += chunk;
				remaining -= chunk;
			}
			return OriginalBytesStatus::Match;
		}

		FunctionByteComparison CompareFunctionBytes(const ModuleImage& module, std::uintptr_t va, std::size_t length,
			const Registration* registrations, std::size_t registrationCount) noexcept
		{
			FunctionByteComparison result{};
			if (!module.hasFileImage || length == 0 || !module.Contains(va, length) ||
				(registrations == nullptr && registrationCount != 0)) {
				result.state = FunctionByteState::Unavailable;
				return result;
			}
			if (va > std::numeric_limits<std::uintptr_t>::max() - length) {
				result.state = FunctionByteState::Unavailable;
				return result;
			}
			bool ownPatchesApplied = false;
			// First prove that every non-external registration for this function is
			// derived from the on-disk original instruction bytes, never from an
			// unknown/current-memory snapshot.
			for (std::size_t index = 0; index < registrationCount; ++index) {
				const Registration& registration = registrations[index];
				if (registration.external) {
					continue;
				}
				if (registration.function.begin != va || registration.function.size != length) {
					continue;
				}
				if (registration.instructionLength == 0 || registration.instructionLength > kMaxInstructionLength ||
					registration.patchOffset > registration.instructionLength ||
					registration.replacementBytes.size() > registration.instructionLength - registration.patchOffset ||
					registration.originalInstructionBytes.size() != registration.instructionLength ||
					registration.siteVA < va || registration.siteVA > va + length ||
					registration.instructionLength > va + length - registration.siteVA) {
					result.state = FunctionByteState::RegistrySnapshotInconsistent;
					result.mismatchVA = registration.siteVA;
					return result;
				}
				std::array<std::uint8_t, kMaxInstructionLength> diskInstruction{};
				if (!ReadDiskBytesNoAlloc(module, registration.siteVA, registration.instructionLength, diskInstruction.data()) ||
					std::memcmp(diskInstruction.data(), registration.originalInstructionBytes.data(),
						registration.instructionLength) != 0) {
					result.state = FunctionByteState::RegistrySnapshotInconsistent;
					result.mismatchVA = registration.siteVA;
					return result;
				}
				ownPatchesApplied = true;
			}

			const std::uintptr_t end = va + length;
			for (std::uintptr_t cursor = va; cursor < end;) {
				const std::size_t remaining = static_cast<std::size_t>(end - cursor);
				const std::size_t chunk = remaining < 256 ? remaining : 256;
				std::array<std::uint8_t, 256> expected{};
				if (!ReadDiskBytesNoAlloc(module, cursor, chunk, expected.data())) {
					result.state = FunctionByteState::Unavailable;
					return result;
				}
				for (std::size_t offset = 0; offset < chunk; ++offset) {
					const std::uintptr_t address = cursor + offset;
					for (std::size_t index = 0; index < registrationCount; ++index) {
						const Registration& registration = registrations[index];
						if (registration.external || registration.function.begin != va || registration.function.size != length) {
							continue;
						}
						const std::uintptr_t patchBegin = registration.siteVA + registration.patchOffset;
						if (address < patchBegin) {
							continue;
						}
						const std::uintptr_t delta = address - patchBegin;
						if (delta < registration.replacementBytes.size()) {
							expected[offset] = registration.replacementBytes[static_cast<std::size_t>(delta)];
						}
					}
					const std::uint8_t actual = *reinterpret_cast<const volatile std::uint8_t*>(address);
					if (actual != expected[offset]) {
						result.state = FunctionByteState::ExternalOrUnknownModification;
						result.mismatchVA = address;
						return result;
					}
				}
				cursor += chunk;
			}
			result.state = ownPatchesApplied ? FunctionByteState::RegisteredPatchesApplied : FunctionByteState::DiskOriginal;
			return result;
		}

		ValidationResult Validate(const PatchSpec& spec, const ModuleImage& module)
		{
			return ValidateInternal(spec, module, nullptr, 0);
		}

		ThreadRecoveryStatus PendingThreadRecoveries()
		{
			std::lock_guard<std::mutex> lock(g_installMutex);
			ThreadRecoveryStatus status{};
			status.pendingResumes = PendingResumeCountInternal();
			status.pendingHandleCloses = PendingCloseCountInternal();
			return status;
		}

		bool RetryPendingThreadRecoveries(std::string& detail)
		{
			Diagnostic diagnostic;
			{
				std::lock_guard<std::mutex> lock(g_installMutex);
				const bool done = RetryPendingRecoveriesInternal(&diagnostic);
				detail = std::string(diagnostic.text.data(), diagnostic.length);
				return done;
			}
		}

		bool Registry::SameRegistration(const Registration& existing, const PatchSpec& spec)
		{
			if (existing.external ||
				existing.owner != std::string(spec.owner) ||
				existing.kind != spec.kind ||
				existing.siteVA != spec.siteVA ||
				existing.instructionLength != spec.instructionLength ||
				existing.patchOffset != spec.patchOffset ||
				existing.function.begin != spec.function.begin ||
				existing.function.size != spec.function.size ||
				existing.expectedTargetVA != spec.expectedTargetVA ||
				existing.replacementTargetVA != spec.replacementTargetVA ||
				existing.allowExternalReplacementTarget != spec.allowExternalReplacementTarget) {
				return false;
			}
			if (existing.replacementBytes.size() != spec.replacementBytes.size() ||
				!std::equal(spec.replacementBytes.begin(), spec.replacementBytes.end(), existing.replacementBytes.begin())) {
				return false;
			}
			if (spec.patchOffset > existing.originalInstructionBytes.size() ||
				spec.expectedBytes.size() > existing.originalInstructionBytes.size() - spec.patchOffset) {
				return false;
			}
			return std::equal(spec.expectedBytes.begin(), spec.expectedBytes.end(),
				existing.originalInstructionBytes.begin() + static_cast<std::ptrdiff_t>(spec.patchOffset));
		}

		ValidationResult Registry::ValidatePatch(const PatchSpec& spec, const ModuleImage& module) const
		{
			std::lock_guard<std::mutex> lock(mutex_);
			return ValidateInternal(spec, module, registrations_.data(), registrations_.size());
		}

		InstallResult Registry::RegisterExternal(const ExternalHookDescriptor& external)
		{
			if (external.owner.empty() || external.siteVA == 0 || external.length == 0 ||
				external.siteVA > std::numeric_limits<std::uintptr_t>::max() - external.length) {
				return InstallResult{ false, false, ErrorCode::InvalidArgument, "invalid external hook descriptor", 0, 0 };
			}
			std::lock_guard<std::mutex> lock(mutex_);
			const std::uintptr_t siteEnd = external.siteVA + external.length;
			for (const auto& existing : registrations_) {
				if (existing.Begin() < siteEnd && external.siteVA < existing.End()) {
					return InstallResult{ false, false, ErrorCode::ExternalHookConflict,
						"external hook overlaps an existing registration", 0, 0 };
				}
			}
			Registration registration;
			registration.id = nextId_++;
			registration.owner = std::string(external.owner);
			registration.siteVA = external.siteVA;
			registration.instructionLength = external.length;
			registration.external = true;
			registrations_.push_back(std::move(registration));
			return InstallResult{ true, false, ErrorCode::None, "external hook registered", registrations_.back().id, 0 };
		}

		InstallResult Registry::InstallImpl(const PatchSpec& spec, const ModuleImage& module, bool idempotent)
		{
			std::lock_guard<std::mutex> installLock(g_installMutex);
			std::lock_guard<std::mutex> lock(mutex_);

			auto makeFailure = [&](ErrorCode code, const Diagnostic& diagnostic, std::uint64_t registrationId = 0) -> InstallResult {
				InstallResult result;
				result.ok = false;
				result.alreadyInstalled = false;
				result.code = code;
				result.registrationId = registrationId;
				result.pendingThreadRecoveries = g_pendingRecoveryCount;
				if (g_pendingRecoveryCount == 0) {
					result.message = std::string(diagnostic.text.data(), diagnostic.length);
				} else if (code == ErrorCode::RollbackFailed) {
					result.message = "rollback failed";
				} else if (code == ErrorCode::ThreadResumeFailed) {
					result.message = "resume failed";
				} else {
					result.message = "threads stuck";
				}
				return result;
			};
			auto makeSuccess = [&](bool already, const char* message, std::uint64_t id) -> InstallResult {
				return InstallResult{ true, already, ErrorCode::None, message, id, g_pendingRecoveryCount };
			};

			if (g_pendingRecoveryCount != 0) {
				Diagnostic diagnostic;
				diagnostic.Append("pending thread recovery must be completed before another install");
				return makeFailure(ErrorCode::ThreadResumeFailed, diagnostic);
			}
			if (spec.instructionLength == 0 ||
				spec.siteVA > std::numeric_limits<std::uintptr_t>::max() - spec.instructionLength) {
				return InstallResult{ false, false, ErrorCode::AddressOverflow, "invalid/overflowing site range", 0, 0 };
			}
			const std::uintptr_t siteEnd = spec.siteVA + spec.instructionLength;
			for (const auto& existing : registrations_) {
				if (existing.Begin() < siteEnd && spec.siteVA < existing.End()) {
					if (existing.external) {
						return InstallResult{ false, false, ErrorCode::ExternalHookConflict,
							"site/range overlaps an external hook registered with HookSafety", 0, 0 };
					}
					if (idempotent && SameRegistration(existing, spec)) {
						return makeSuccess(true, "already installed", existing.id);
					}
					if (existing.siteVA == spec.siteVA) {
						return InstallResult{ false, false, ErrorCode::DuplicateRegistration,
							"site already registered at " + HexValue(spec.siteVA), 0, 0 };
					}
					return InstallResult{ false, false, ErrorCode::OverlappingRegistration,
						"range overlaps registration " + HexValue(existing.siteVA), 0, 0 };
				}
			}

			const ValidationResult validation = ValidateInternal(spec, module, registrations_.data(), registrations_.size());
			if (!validation.ok) {
				Diagnostic diagnostic;
				diagnostic.Append(validation.message.c_str());
				return makeFailure(validation.code, diagnostic);
			}
			(void)HOOKSAFETY_FAULT_POINT(AfterValidate);

			const std::size_t length = spec.instructionLength;
			std::vector<std::uint8_t> before(length);
			std::vector<std::uint8_t> expectedAfter(length);
			std::vector<std::uint8_t> protectedBefore(length);
			std::vector<std::uint8_t> after(length);
			Registration registration;
			registration.owner = std::string(spec.owner);
			registration.kind = spec.kind;
			registration.siteVA = spec.siteVA;
			registration.instructionLength = length;
			registration.patchOffset = spec.patchOffset;
			registration.function = spec.function;
			registration.expectedTargetVA = spec.expectedTargetVA;
			registration.replacementTargetVA = spec.replacementTargetVA;
			registration.allowExternalReplacementTarget = spec.allowExternalReplacementTarget;
			registration.originalInstructionBytes.resize(length);
			registration.replacementBytes.assign(spec.replacementBytes.begin(), spec.replacementBytes.end());
			try {
				registrations_.reserve(registrations_.size() + 1);
			} catch (const std::exception&) {
				return InstallResult{ false, false, ErrorCode::MemoryAllocationFailed, "registry reservation failed", 0, 0 };
			}

			ThreadQuiescenceGuard threads;
			PageProtectionGuard pages;
			bool wrote = false;
			Diagnostic work;

			struct CleanupOutcome
			{
				bool rollbackOk = true;
				bool restored = true;
				bool threadsReleased = true;
				std::size_t pending = 0;
			};
			auto cleanupNoAlloc = [&](bool needRollback) noexcept -> CleanupOutcome {
				CleanupOutcome outcome{};
				if (needRollback && wrote) {
					if (!pages.Active()) {
						if (pages.Enable(spec.siteVA, length, &work) != ErrorCode::None) {
							outcome.rollbackOk = false;
						}
					} else if (!pages.ReopenWritable(&work)) {
						outcome.rollbackOk = false;
					}
					if (outcome.rollbackOk &&
						!RollbackOriginalBytes(spec.siteVA, length, before.data(), before.size(), &work)) {
						outcome.rollbackOk = false;
					}
				}
				if (!pages.Restore(&work)) {
					outcome.restored = false;
				}
				ErrorCode releaseCode = ErrorCode::None;
				if (!threads.Release(releaseCode, &work)) {
					outcome.threadsReleased = false;
				}
				outcome.pending = g_pendingRecoveryCount;
				return outcome;
			};

			try {
				work.Clear();
				ErrorCode threadCode = ErrorCode::None;
				if (!threads.Acquire(spec.siteVA, length, threadCode, &work)) {
					work.Append("; thread acquisition failed");
					return makeFailure(threadCode, work);
				}
				(void)HOOKSAFETY_FAULT_POINT(AfterThreadQuiescence);

				// ---- Suspended window: bounded, non-allocating operations only. ----
				std::memcpy(before.data(), reinterpret_cast<const void*>(spec.siteVA), before.size());
				if (std::memcmp(before.data(), validation.originalInstructionBytes.data(), length) != 0) {
					work.Clear();
					work.Append("bytes changed before write");
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						work.Append("; thread resume failed");
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					return makeFailure(ErrorCode::PreWriteBytesChanged, work);
				}
				const FunctionByteComparison quiesced = CompareFunctionBytes(module, spec.function.begin,
					spec.function.size, registrations_.data(), registrations_.size());
				if (quiesced.state == FunctionByteState::ExternalOrUnknownModification) {
					work.Clear();
					work.Append("unregistered modification at ");
					work.AppendHex(quiesced.mismatchVA);
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						work.Append("; thread resume failed");
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					return makeFailure(ErrorCode::ExternalHookDetected, work);
				}
				if (quiesced.state == FunctionByteState::RegistrySnapshotInconsistent ||
					quiesced.state == FunctionByteState::Unavailable) {
					work.Clear();
					work.Append("quiesced function snapshot comparison failed at ");
					work.AppendHex(quiesced.mismatchVA);
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					return makeFailure(ErrorCode::ExternalHookVerificationUnavailable, work);
				}
				std::memcpy(expectedAfter.data(), before.data(), length);
				std::memcpy(expectedAfter.data() + spec.patchOffset, spec.replacementBytes.data(), spec.replacementBytes.size());

				work.Clear();
				const ErrorCode protectionCode = pages.Enable(spec.siteVA, length, &work);
				if (protectionCode != ErrorCode::None) {
					bool restoreRetryOk = true;
					if (pages.Active()) {
						restoreRetryOk = pages.Restore(&work);
					}
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					if (!restoreRetryOk) {
						return makeFailure(ErrorCode::ProtectionRestoreFailed, work);
					}
					return makeFailure(protectionCode, work);
				}
				(void)HOOKSAFETY_FAULT_POINT(AfterProtection);

				std::memcpy(protectedBefore.data(), reinterpret_cast<const void*>(spec.siteVA), protectedBefore.size());
				if (std::memcmp(protectedBefore.data(), validation.originalInstructionBytes.data(), length) != 0) {
					work.Clear();
					work.Append("bytes changed after protection change");
					const bool restored = pages.Restore(&work);
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					if (!restored) {
						return makeFailure(ErrorCode::ProtectionRestoreFailed, work);
					}
					return makeFailure(ErrorCode::PreWriteBytesChanged, work);
				}

				std::memcpy(reinterpret_cast<void*>(spec.siteVA + spec.patchOffset),
					spec.replacementBytes.data(), spec.replacementBytes.size());
				wrote = true;
				(void)HOOKSAFETY_FAULT_POINT(AfterWrite);
				bool flushed = FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(spec.siteVA), length) != 0;
				if (!HOOKSAFETY_FAULT_POINT(AfterFlush)) {
					flushed = false;
				}
				std::memcpy(after.data(), reinterpret_cast<const void*>(spec.siteVA), after.size());
				if (!flushed || std::memcmp(after.data(), expectedAfter.data(), length) != 0) {
					work.Clear();
					work.Append("post-write failure");
					const bool rollbackBytesFlushed = RollbackOriginalBytes(spec.siteVA, length,
						before.data(), before.size(), &work);
					const bool rollbackFlushFailure = !rollbackBytesFlushed || !HOOKSAFETY_FAULT_POINT(BeforeRollbackFlush);
					const bool restored = pages.Restore(&work);
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					if (rollbackFlushFailure || !restored) {
						return makeFailure(ErrorCode::RollbackFailed, work);
					}
					if (!flushed) {
						return makeFailure(ErrorCode::FlushInstructionCacheFailed, work);
					}
					return makeFailure(ErrorCode::PostWriteVerificationFailed, work);
				}

				work.Clear();
				bool restored = pages.Restore(&work);
				if (!restored) {
					const bool reopened = pages.ReopenWritable(&work);
					bool rollbackOk = false;
					if (reopened) {
						rollbackOk = RollbackOriginalBytes(spec.siteVA, length,
							before.data(), before.size(), &work);
					} else {
						work.Append("reopen writable failed; rollback skipped; ");
					}
					// Retry protection restoration even after a partial reopen failure.
					const bool restoredAgain = pages.Restore(&work);
					rollbackOk = rollbackOk && restoredAgain;
					ErrorCode releaseCode = ErrorCode::None;
					const bool released = threads.Release(releaseCode, &work);
					if (!released) {
						return makeFailure(ErrorCode::ThreadResumeFailed, work);
					}
					if (!rollbackOk) {
						return makeFailure(ErrorCode::RollbackFailed, work);
					}
					return makeFailure(ErrorCode::ProtectionRestoreFailed, work);
				}

				ErrorCode releaseCode = ErrorCode::None;
				const bool released = threads.Release(releaseCode, &work);
				if (!released) {
					// The write and protection restore succeeded; record the applied own
					// patch even though thread recovery is incomplete, so disk+registry
					// classification remains consistent. Return ok=false and expose id.
					registration.id = nextId_++;
					std::memcpy(registration.originalInstructionBytes.data(), before.data(), length);
					std::memcpy(registration.replacementBytes.data(), spec.replacementBytes.data(), spec.replacementBytes.size());
					registrations_.push_back(std::move(registration));
					return makeFailure(ErrorCode::ThreadResumeFailed, work, registrations_.back().id);
				}
				registration.id = nextId_++;
				std::memcpy(registration.originalInstructionBytes.data(), before.data(), length);
				std::memcpy(registration.replacementBytes.data(), spec.replacementBytes.data(), spec.replacementBytes.size());
				registrations_.push_back(std::move(registration));
				return makeSuccess(false, "installed", registrations_.back().id);
			} catch (const std::exception& exception) {
				work.Clear();
				work.Append("exception during install: ");
				work.Append(exception.what());
				const CleanupOutcome outcome = cleanupNoAlloc(wrote);
				if (!outcome.threadsReleased) {
					return makeFailure(ErrorCode::ThreadResumeFailed, work);
				}
				if (!outcome.rollbackOk || !outcome.restored) {
					return makeFailure(ErrorCode::RollbackFailed, work);
				}
				return makeFailure(ErrorCode::InternalError, work);
			} catch (...) {
				work.Clear();
				work.Append("unknown exception during install");
				const CleanupOutcome outcome = cleanupNoAlloc(wrote);
				if (!outcome.threadsReleased) {
					return makeFailure(ErrorCode::ThreadResumeFailed, work);
				}
				if (!outcome.rollbackOk || !outcome.restored) {
					return makeFailure(ErrorCode::RollbackFailed, work);
				}
				return makeFailure(ErrorCode::InternalError, work);
			}
		}

		InstallResult Registry::Install(const PatchSpec& spec, const ModuleImage& module)
		{
			return InstallImpl(spec, module, false);
		}

		InstallResult Registry::InstallOnce(const PatchSpec& spec, const ModuleImage& module)
		{
			return InstallImpl(spec, module, true);
		}

		std::vector<Registration> Registry::Snapshot() const
		{
			std::lock_guard<std::mutex> lock(mutex_);
			return registrations_;
		}

		std::size_t Registry::Size() const
		{
			std::lock_guard<std::mutex> lock(mutex_);
			return registrations_.size();
		}

#ifdef HOOKSAFETY_TESTING
		namespace Testing
		{
			bool IsSuspendedWindowActive() noexcept
			{
				return g_suspendedThreadCount.load(std::memory_order_acquire) != 0;
			}
		}
#endif
}