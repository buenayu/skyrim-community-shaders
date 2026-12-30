"""Independent Python model for the fixed HookSafety rules.

This file is a *model*, not the C++ implementation and not proof that C++ is
safe. It mirrors the strict decoder, trusted-function-range checks, original
file snapshot comparison, protection/rollback flow and external-hook registry
so tests can exercise failure scenarios on this machine without compiling or
modifying a running process.

Production implementation: src/HookSafety.h / src/HookSafety.cpp
"""
from __future__ import annotations

import bisect
import enum
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


class ErrorCode(str, enum.Enum):
    NONE = "None"
    INVALID_ARGUMENT = "InvalidArgument"
    MODULE_HEADER_INVALID = "ModuleHeaderInvalid"
    ADDRESS_OUTSIDE_MODULE = "AddressOutsideModule"
    ADDRESS_OUTSIDE_EXECUTABLE_SECTION = "AddressOutsideExecutableSection"
    ADDRESS_NOT_READABLE = "AddressNotReadable"
    ADDRESS_OVERFLOW = "AddressOverflow"
    FUNCTION_OUTSIDE_MODULE = "FunctionOutsideModule"
    FUNCTION_RANGE_INVALID = "FunctionRangeInvalid"
    FUNCTION_RANGE_NOT_TRUSTED = "FunctionRangeNotTrusted"
    SITE_OUTSIDE_FUNCTION = "SiteOutsideFunction"
    INSTRUCTION_CROSSES_FUNCTION_BOUNDARY = "InstructionCrossesFunctionBoundary"
    INSTRUCTION_DECODE_FAILED = "InstructionDecodeFailed"
    INSTRUCTION_LENGTH_MISMATCH = "InstructionLengthMismatch"
    SITE_NOT_INSTRUCTION_BOUNDARY = "SiteNotInstructionBoundary"
    PATCH_RANGE_OUTSIDE_INSTRUCTION = "PatchRangeOutsideInstruction"
    EXPECTED_BYTES_LENGTH_MISMATCH = "ExpectedBytesLengthMismatch"
    EXPECTED_BYTES_MISMATCH = "ExpectedBytesMismatch"
    REL32_OPCODE_MISMATCH = "Rel32OpcodeMismatch"
    REL32_EXPECTED_TARGET_MISMATCH = "Rel32ExpectedTargetMismatch"
    REL32_TARGET_OUTSIDE_MODULE = "Rel32TargetOutsideModule"
    RIP_RELATIVE_NOT_DETECTED = "RipRelativeNotDetected"
    RIP_RELATIVE_OFFSET_MISMATCH = "RipRelativeOffsetMismatch"
    RIP_RELATIVE_EXPECTED_TARGET_MISMATCH = "RipRelativeExpectedTargetMismatch"
    RIP_RELATIVE_TARGET_OUTSIDE_MODULE = "RipRelativeTargetOutsideModule"
    REPLACEMENT_TARGET_MISMATCH = "ReplacementTargetMismatch"
    REPLACEMENT_TARGET_NOT_EXECUTABLE = "ReplacementTargetNotExecutable"
    REPLACEMENT_TARGET_NOT_READABLE = "ReplacementTargetNotReadable"
    EXTERNAL_HOOK_DETECTED = "ExternalHookDetected"
    EXTERNAL_HOOK_VERIFICATION_UNAVAILABLE = "ExternalHookVerificationUnavailable"
    EXTERNAL_HOOK_CONFLICT = "ExternalHookConflict"
    DUPLICATE_REGISTRATION = "DuplicateRegistration"
    OVERLAPPING_REGISTRATION = "OverlappingRegistration"
    PRE_WRITE_BYTES_CHANGED = "PreWriteBytesChanged"
    MEMORY_PROTECTION_FAILED = "MemoryProtectionFailed"
    PROTECTION_RESTORE_FAILED = "ProtectionRestoreFailed"
    FLUSH_INSTRUCTION_CACHE_FAILED = "FlushInstructionCacheFailed"
    POST_WRITE_VERIFICATION_FAILED = "PostWriteVerificationFailed"
    ROLLBACK_FAILED = "RollbackFailed"
    UNSAFE_INSTALLATION_REFUSED = "UnsafeInstallationRefused"
    THREAD_SUSPEND_FAILED = "ThreadSuspendFailed"
    THREAD_CONTEXT_INSPECTION_FAILED = "ThreadContextInspectionFailed"
    THREAD_RIP_IN_PATCH_RANGE = "ThreadRipInPatchRange"
    THREAD_RESUME_FAILED = "ThreadResumeFailed"
    MEMORY_ALLOCATION_FAILED = "MemoryAllocationFailed"
    INTERNAL_ERROR = "InternalError"
    ALREADY_INSTALLED = "AlreadyInstalled"


class FunctionByteState(str, enum.Enum):
    DISK_ORIGINAL = "DiskOriginal"
    REGISTERED_PATCHES_APPLIED = "RegisteredPatchesApplied"
    EXTERNAL_OR_UNKNOWN_MODIFICATION = "ExternalOrUnknownModification"
    REGISTRY_SNAPSHOT_INCONSISTENT = "RegistrySnapshotInconsistent"
    UNAVAILABLE = "Unavailable"


class PatchKind(str, enum.Enum):
    CALL_REL32 = "CallRel32"
    JMP_REL32 = "JmpRel32"
    RIP_RELATIVE_DISP32 = "RipRelativeDisp32"
    BYTES_PATCH = "BytesPatch"


@dataclass(frozen=True)
class FunctionRange:
    begin: int
    size: int

    @property
    def end(self) -> int:
        return self.begin + self.size


@dataclass(frozen=True)
class PatchSpec:
    owner: str
    kind: PatchKind
    site_va: int
    function: FunctionRange
    instruction_length: int
    patch_offset: int
    expected_bytes: bytes
    replacement_bytes: bytes
    expected_target_va: int = 0
    replacement_target_va: int = 0
    allow_external_replacement_target: bool = False


@dataclass
class InstructionInfo:
    length: int = 0
    call_rel32: bool = False
    jmp_rel32: bool = False
    rip_relative: bool = False
    disp_offset: int = 0
    disp_size: int = 0
    displacement: int = 0


class DecodeError(Exception):
    pass


@dataclass
class ValidationResult:
    ok: bool = False
    code: ErrorCode = ErrorCode.NONE
    message: str = ""
    instruction: InstructionInfo = field(default_factory=InstructionInfo)
    original_instruction_bytes: bytes = b""


@dataclass
class InstallResult:
    ok: bool = False
    already_installed: bool = False
    code: ErrorCode = ErrorCode.NONE
    message: str = ""
    registration_id: int = 0
    pending_thread_recoveries: int = 0


@dataclass
class Registration:
    registration_id: int
    owner: str
    kind: PatchKind
    site_va: int
    instruction_length: int
    patch_offset: int
    original_instruction_bytes: bytes
    replacement_bytes: bytes
    function: FunctionRange = field(default_factory=lambda: FunctionRange(0, 0))
    expected_target_va: int = 0
    replacement_target_va: int = 0
    allow_external_replacement_target: bool = False
    external: bool = False

    @property
    def begin(self) -> int:
        return self.site_va

    @property
    def end(self) -> int:
        return self.site_va + self.instruction_length


# ---------------------------------------------------------------------------
# Strict x86-64 decoder model (independent Capstone oracle, NOT the C++ Zydis path)
# ---------------------------------------------------------------------------

_MAX_INSTRUCTION_LENGTH = 15
_MD = None


def _capstone_decoder():
    global _MD
    if _MD is None:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        _MD = Cs(CS_ARCH_X86, CS_MODE_64)
        _MD.detail = True
    return _MD


def decode_instruction(data: bytes) -> InstructionInfo:
    """Model decoder using Capstone 5.0.7 as an independent x86-64 oracle.

    The C++ implementation uses vendored Zydis v4.1.1. This Python function is
    only a model/oracle for VEX/EVEX/0F38/0F3A/RIP-relative vectors; passing it
    does not prove Zydis or the C++ decoder works at runtime.
    """
    from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_INVALID
    if not data:
        raise DecodeError("empty buffer")
    if len(data) > _MAX_INSTRUCTION_LENGTH:
        data = data[:_MAX_INSTRUCTION_LENGTH]
    md = _capstone_decoder()
    instructions = list(md.disasm(data, 0x1000, count=1))
    if not instructions:
        raise DecodeError("Capstone rejected unsupported, invalid or truncated instruction")
    insn = instructions[0]
    if insn.id == 0 or insn.size <= 0 or insn.size > _MAX_INSTRUCTION_LENGTH or insn.size > len(data):
        raise DecodeError("invalid instruction length")
    info = InstructionInfo(length=insn.size)
    if insn.mnemonic in ("call", "jmp") and insn.size == 5 and insn.imm_offset == 1 and insn.imm_size == 4:
        disp = struct.unpack_from("<i", data, 1)[0]
        info.call_rel32 = insn.mnemonic == "call"
        info.jmp_rel32 = insn.mnemonic == "jmp"
        info.disp_offset = 1
        info.disp_size = 4
        info.displacement = disp
    rip_count = 0
    for operand in insn.operands:
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            rip_count += 1
            if operand.mem.index != X86_REG_INVALID:
                raise DecodeError("RIP-relative operand with index is unsupported")
            if insn.disp_size != 4 or insn.disp_offset + 4 > insn.size:
                raise DecodeError("RIP-relative displacement is not 32-bit or lies outside instruction")
            info.rip_relative = True
            info.disp_offset = insn.disp_offset
            info.disp_size = 4
            info.displacement = struct.unpack_from("<i", data, insn.disp_offset)[0]
    if rip_count > 1:
        raise DecodeError("multiple RIP-relative operands are ambiguous")
    if info.disp_offset + info.disp_size > info.length:
        raise DecodeError("decoded displacement lies outside instruction")
    return info


# ---------------------------------------------------------------------------
# PE-backed read-only image + simulated overlay memory
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Section:
    name: str
    va: int
    size: int
    raw_ptr: int
    raw_size: int
    executable: bool


@dataclass(frozen=True)
class DiskSection:
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int


class ModuleImage:
    """Read-only PE file snapshot and trusted function table; no process access."""

    def __init__(self, path: str):
        p = Path(path)
        self.path = str(p)
        self.data = p.read_bytes()
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise ValueError("not MZ")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise ValueError("not PE")
        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        if opt + opt_size > len(data) or struct.unpack_from("<H", data, opt)[0] != 0x20B:
            raise ValueError("not PE32+")
        self.image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        self.size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
        sec_off = opt + opt_size
        self.sections: list[Section] = []
        self.disk_sections: list[DiskSection] = []
        for idx in range(nsec):
            off = sec_off + idx * 40
            if off + 40 > len(data):
                raise ValueError("section table truncated")
            raw_name = data[off:off + 8].split(b"\0", 1)[0].decode("latin1")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            chars = struct.unpack_from("<I", data, off + 36)[0]
            if rsize and rptr + rsize > len(data):
                raise ValueError("raw section outside file")
            self.sections.append(Section(
                name=raw_name,
                va=self.image_base + vaddr,
                size=max(vsize, rsize),
                raw_ptr=rptr,
                raw_size=rsize,
                executable=bool(chars & 0x20000000),
            ))
            if vaddr < self.size_of_image and max(vsize, rsize) > 0:
                clamped = min(max(vsize, rsize), self.size_of_image - vaddr)
                self.disk_sections.append(DiskSection(vaddr, clamped, rptr, rsize))
        self.trusted_functions = self._parse_trusted_functions(data, opt, e_lfanew)
        self.function_begins = [f.begin for f in self.trusted_functions]

    def _rva_to_file_offset(self, rva: int) -> int | None:
        for sec in self.disk_sections:
            if sec.rva <= rva < sec.rva + sec.virtual_size:
                delta = rva - sec.rva
                if delta < sec.raw_size:
                    return sec.raw_offset + delta
                return None
        return None

    def _parse_trusted_functions(self, data: bytes, opt: int, e_lfanew: int) -> list[FunctionRange]:
        del e_lfanew
        # PE32+ data directory starts at optional header + 112.
        dd = opt + 112
        if dd + 24 > len(data):
            return []
        exc_rva, exc_size = struct.unpack_from("<II", data, dd + 3 * 8)
        if not exc_rva or not exc_size or exc_size % 12 != 0:
            return []
        if exc_rva >= self.size_of_image or exc_size > self.size_of_image - exc_rva:
            return []
        off = self._rva_to_file_offset(exc_rva)
        if off is None or off + exc_size > len(data):
            return []
        out: list[FunctionRange] = []
        prev_end = 0
        for idx in range(exc_size // 12):
            begin_rva, end_rva, _unwind = struct.unpack_from("<III", data, off + idx * 12)
            if begin_rva == 0 and end_rva == 0:
                continue
            if begin_rva >= end_rva or end_rva > self.size_of_image:
                raise ValueError("exception directory invalid function range")
            begin = self.image_base + begin_rva
            end = self.image_base + end_rva
            if prev_end and begin < prev_end:
                raise ValueError("exception directory overlapping/unsorted functions")
            out.append(FunctionRange(begin, end - begin))
            prev_end = end
        return out

    @property
    def base(self) -> int:
        return self.image_base

    @property
    def size(self) -> int:
        return self.size_of_image

    def read(self, va: int, length: int) -> bytes:
        if length < 0 or not self.contains(va, length):
            raise ValueError(f"range outside image: {va:#x}+{length:#x}")
        out = bytearray()
        cursor = va
        remaining = length
        while remaining:
            sec = next((s for s in self.sections if s.va <= cursor < s.va + s.size), None)
            if sec is None:
                raise ValueError("unmapped image page")
            delta = cursor - sec.va
            take = min(remaining, sec.size - delta)
            file_off = sec.raw_ptr + delta if delta < sec.raw_size else None
            if file_off is None:
                out.extend(b"\0" * take)
            else:
                avail = min(take, sec.raw_size - delta)
                out.extend(self.data[file_off:file_off + avail])
                if avail < take:
                    out.extend(b"\0" * (take - avail))
            cursor += take
            remaining -= take
        return bytes(out)

    def read_original_bytes(self, va: int, length: int) -> bytes:
        return self.read(va, length)

    def compare_original_bytes(self, va: int, length: int, memory) -> str:
        if length == 0 or not self.contains(va, length):
            return "unavailable"
        try:
            original = self.read_original_bytes(va, length)
            actual = memory.read(va, length)
        except (ValueError, KeyError):
            return "unavailable"
        return "match" if original == actual else "modified"

    def write(self, va: int, payload: bytes) -> None:
        raise PermissionError("read-only image")

    def contains(self, va: int, length: int) -> bool:
        if length < 0 or va < self.image_base:
            return False
        return va + length <= self.image_base + self.size_of_image

    def executable_contains(self, va: int, length: int) -> bool:
        return any(s.executable and s.va <= va and va + length <= s.va + s.size for s in self.sections)

    def readable_contains(self, va: int, length: int) -> bool:
        return self.contains(va, length)

    def is_executable_memory(self, va: int, length: int) -> bool:
        return self.executable_contains(va, length) and self.readable_contains(va, length)

    def is_readable_memory(self, va: int, length: int) -> bool:
        return self.readable_contains(va, length)

    def find_trusted_function(self, site_va: int) -> FunctionRange | None:
        idx = bisect.bisect_right(self.function_begins, site_va) - 1
        if idx < 0:
            return None
        candidate = self.trusted_functions[idx]
        if candidate.begin <= site_va < candidate.end:
            return candidate
        return None


class OverlayMemory:
    """Copy-on-write memory model with simulated protection/thread failure hooks."""

    def __init__(self, image: ModuleImage):
        self.image = image
        self._overlay: dict[int, int] = {}
        self.write_calls = 0
        self.protect_calls = 0
        self.restore_calls = 0
        self.flush_calls = 0
        self.lock = threading.Lock()
        self.before_write: Callable[[int, bytes], None] | None = None
        self.after_write_before_verify: Callable[[int, bytes], None] | None = None
        self.after_validate: Callable[[], None] | None = None
        self.after_protection: Callable[[], None] | None = None
        self.protect_fail = False
        self.restore_fail = False
        self.restore_fail_count = 0
        self.flush_fail = False
        self.rollback_flush_fail = False
        self.thread_safety_fail = False
        self.thread_rip_busy = False
        self.force_exception_after_protection = False
        self._protection_active = False

    def read(self, va: int, length: int) -> bytes:
        base = bytearray(self.image.read(va, length))
        with self.lock:
            for idx in range(length):
                addr = va + idx
                if addr in self._overlay:
                    base[idx] = self._overlay[addr]
        return bytes(base)

    def write(self, va: int, payload: bytes) -> None:
        # Callbacks run outside the overlay lock so fault-injection hooks may
        # call mutate()/read() without deadlocking the non-reentrant lock.
        if self.before_write is not None:
            self.before_write(va, payload)
        with self.lock:
            self.write_calls += 1
            for idx, byte in enumerate(payload):
                self._overlay[va + idx] = byte
        if self.after_write_before_verify is not None:
            self.after_write_before_verify(va, payload)

    def mutate(self, va: int, payload: bytes) -> None:
        with self.lock:
            for idx, byte in enumerate(payload):
                self._overlay[va + idx] = byte

    def contains(self, va: int, length: int) -> bool:
        return self.image.contains(va, length)

    def executable_contains(self, va: int, length: int) -> bool:
        return self.image.executable_contains(va, length)

    def readable_contains(self, va: int, length: int) -> bool:
        return self.image.readable_contains(va, length)

    def is_executable_memory(self, va: int, length: int) -> bool:
        return self.image.is_executable_memory(va, length)

    def is_readable_memory(self, va: int, length: int) -> bool:
        return self.image.is_readable_memory(va, length)

    def read_original_bytes(self, va: int, length: int) -> bytes:
        return self.image.read_original_bytes(va, length)

    def compare_original_bytes(self, va: int, length: int, memory) -> str:
        return self.image.compare_original_bytes(va, length, memory)

    def find_trusted_function(self, site_va: int) -> FunctionRange | None:
        return self.image.find_trusted_function(site_va)

    def restore_all(self) -> None:
        with self.lock:
            self._overlay.clear()


# ---------------------------------------------------------------------------
# Validation and registry rules (model; not C++ execution)
# ---------------------------------------------------------------------------

def _fail(code: ErrorCode, message: str, info: InstructionInfo | None = None,
          original: bytes = b"") -> ValidationResult:
    return ValidationResult(False, code, message, info or InstructionInfo(), original)


def _readable_instruction_boundary(memory, spec: PatchSpec, trusted: FunctionRange) -> ErrorCode | None:
    if trusted.size == 0:
        return ErrorCode.FUNCTION_RANGE_INVALID
    func_end = trusted.end
    if not (trusted.begin <= spec.site_va < func_end):
        return ErrorCode.SITE_OUTSIDE_FUNCTION
    if spec.instruction_length == 0 or spec.instruction_length > func_end - spec.site_va:
        return ErrorCode.INSTRUCTION_CROSSES_FUNCTION_BOUNDARY
    cursor = trusted.begin
    if cursor == spec.site_va:
        # Allowed only because trusted comes from the module exception directory.
        return None
    while cursor < spec.site_va:
        max_len = min(_MAX_INSTRUCTION_LENGTH, func_end - cursor)
        if max_len <= 0 or not memory.readable_contains(cursor, max_len):
            return ErrorCode.ADDRESS_NOT_READABLE
        try:
            info = decode_instruction(memory.read_original_bytes(cursor, max_len))
        except (ValueError, DecodeError):
            return ErrorCode.INSTRUCTION_DECODE_FAILED
        next_cursor = cursor + info.length
        if next_cursor <= cursor or next_cursor > spec.site_va or next_cursor > func_end:
            return ErrorCode.SITE_NOT_INSTRUCTION_BOUNDARY
        cursor = next_cursor
    return ErrorCode.NONE if cursor == spec.site_va else ErrorCode.SITE_NOT_INSTRUCTION_BOUNDARY


def compare_function_bytes(memory, va: int, length: int, registrations) -> tuple[FunctionByteState, int]:
    """Classify current bytes as disk original, own verified patch, or unknown modification."""
    if length <= 0 or not memory.contains(va, length):
        return FunctionByteState.UNAVAILABLE, 0
    try:
        disk = memory.read_original_bytes(va, length)
    except (ValueError, KeyError, AttributeError):
        return FunctionByteState.UNAVAILABLE, 0
    if len(disk) != length:
        return FunctionByteState.UNAVAILABLE, 0
    expected = bytearray(disk)
    own_applied = False
    for reg in registrations:
        if reg.external or reg.function != FunctionRange(va, length):
            continue
        if (reg.instruction_length <= 0 or reg.instruction_length > _MAX_INSTRUCTION_LENGTH or
                reg.patch_offset > reg.instruction_length or
                len(reg.replacement_bytes) > reg.instruction_length - reg.patch_offset or
                len(reg.original_instruction_bytes) != reg.instruction_length or
                not (va <= reg.site_va <= va + length) or
                reg.instruction_length > va + length - reg.site_va):
            return FunctionByteState.REGISTRY_SNAPSHOT_INCONSISTENT, reg.site_va
        try:
            disk_ins = memory.read_original_bytes(reg.site_va, reg.instruction_length)
        except (ValueError, KeyError):
            return FunctionByteState.REGISTRY_SNAPSHOT_INCONSISTENT, reg.site_va
        if disk_ins != reg.original_instruction_bytes:
            return FunctionByteState.REGISTRY_SNAPSHOT_INCONSISTENT, reg.site_va
        start = (reg.site_va - va) + reg.patch_offset
        expected[start:start + len(reg.replacement_bytes)] = reg.replacement_bytes
        own_applied = True
    try:
        actual = memory.read(va, length)
    except (ValueError, KeyError):
        return FunctionByteState.UNAVAILABLE, 0
    if actual != expected:
        for index, (got, want) in enumerate(zip(actual, expected)):
            if got != want:
                return FunctionByteState.EXTERNAL_OR_UNKNOWN_MODIFICATION, va + index
        return FunctionByteState.EXTERNAL_OR_UNKNOWN_MODIFICATION, va
    return (FunctionByteState.REGISTERED_PATCHES_APPLIED if own_applied
            else FunctionByteState.DISK_ORIGINAL), 0


def validate_spec(spec: PatchSpec, memory, registrations=()) -> ValidationResult:
    if not spec.owner or spec.site_va == 0 or spec.instruction_length == 0 or spec.instruction_length > 15:
        return _fail(ErrorCode.INVALID_ARGUMENT, "owner/site/instruction_length invalid")
    if spec.patch_offset > spec.instruction_length:
        return _fail(ErrorCode.PATCH_RANGE_OUTSIDE_INSTRUCTION, "patch offset beyond instruction")
    if not spec.expected_bytes or len(spec.expected_bytes) != len(spec.replacement_bytes):
        return _fail(ErrorCode.EXPECTED_BYTES_LENGTH_MISMATCH, "expected/replacement length mismatch")
    if spec.patch_offset + len(spec.expected_bytes) > spec.instruction_length:
        return _fail(ErrorCode.PATCH_RANGE_OUTSIDE_INSTRUCTION, "patch crosses instruction boundary")
    if spec.function.size == 0 or spec.function.begin == 0:
        return _fail(ErrorCode.FUNCTION_RANGE_INVALID, "empty function range")
    func_end = spec.function.begin + spec.function.size
    if func_end <= spec.function.begin:
        return _fail(ErrorCode.ADDRESS_OVERFLOW, "function range overflow")
    if not (spec.function.begin <= spec.site_va < func_end):
        return _fail(ErrorCode.SITE_OUTSIDE_FUNCTION, "site outside function range")
    if not memory.contains(spec.function.begin, spec.function.size):
        return _fail(ErrorCode.FUNCTION_OUTSIDE_MODULE, "function outside module")
    if not memory.contains(spec.site_va, spec.instruction_length):
        return _fail(ErrorCode.ADDRESS_OUTSIDE_MODULE, "site outside module")
    if not memory.executable_contains(spec.site_va, spec.instruction_length):
        return _fail(ErrorCode.ADDRESS_OUTSIDE_EXECUTABLE_SECTION, "site outside executable section")
    if not memory.readable_contains(spec.site_va, spec.instruction_length):
        return _fail(ErrorCode.ADDRESS_NOT_READABLE, "site unreadable")
    if not memory.readable_contains(spec.function.begin, spec.function.size):
        return _fail(ErrorCode.ADDRESS_NOT_READABLE, "function unreadable")

    trusted = memory.find_trusted_function(spec.site_va)
    if trusted is None or trusted.begin != spec.function.begin or trusted.size != spec.function.size:
        return _fail(ErrorCode.FUNCTION_RANGE_NOT_TRUSTED,
                     "function range does not match module exception-directory entry")
    if spec.site_va > trusted.end:
        return _fail(ErrorCode.SITE_OUTSIDE_FUNCTION, "site outside trusted function range")
    if spec.instruction_length > trusted.end - spec.site_va:
        return _fail(ErrorCode.INSTRUCTION_CROSSES_FUNCTION_BOUNDARY,
                     "instruction extends past trusted function boundary")
    byte_state, mismatch_va = compare_function_bytes(memory, trusted.begin, trusted.size, registrations)
    if byte_state == FunctionByteState.EXTERNAL_OR_UNKNOWN_MODIFICATION:
        return _fail(ErrorCode.EXTERNAL_HOOK_DETECTED,
                     f"unregistered modification at {mismatch_va:#x}; not disk original plus own registrations")
    if byte_state == FunctionByteState.REGISTRY_SNAPSHOT_INCONSISTENT:
        return _fail(ErrorCode.EXTERNAL_HOOK_VERIFICATION_UNAVAILABLE,
                     f"registration does not correspond to disk original snapshot at {mismatch_va:#x}")
    if byte_state == FunctionByteState.UNAVAILABLE:
        return _fail(ErrorCode.EXTERNAL_HOOK_VERIFICATION_UNAVAILABLE,
                     "cannot compare function bytes with original snapshot plus registered patches")

    original = memory.read(spec.site_va, spec.instruction_length)
    try:
        decoded = decode_instruction(original)
    except DecodeError as exc:
        return _fail(ErrorCode.INSTRUCTION_DECODE_FAILED, str(exc), original=original)

    boundary_err = _readable_instruction_boundary(memory, spec, trusted)
    if boundary_err not in (None, ErrorCode.NONE):
        return _fail(boundary_err, "site is not an instruction boundary from trusted function entry",
                     decoded, original)
    if decoded.length != spec.instruction_length:
        return _fail(ErrorCode.INSTRUCTION_LENGTH_MISMATCH,
                     f"decoded length {decoded.length} != declared {spec.instruction_length}",
                     decoded, original)

    patch_bytes = original[spec.patch_offset:spec.patch_offset + len(spec.expected_bytes)]
    if patch_bytes != spec.expected_bytes:
        return _fail(ErrorCode.EXPECTED_BYTES_MISMATCH,
                     f"expected bytes {spec.expected_bytes.hex()} != actual {patch_bytes.hex()}",
                     decoded, original)

    kind = spec.kind
    if kind in (PatchKind.CALL_REL32, PatchKind.JMP_REL32):
        is_call = kind == PatchKind.CALL_REL32
        opcode = 0xE8 if is_call else 0xE9
        if spec.instruction_length != 5 or spec.patch_offset != 0 or len(spec.expected_bytes) != 5:
            return _fail(ErrorCode.REL32_OPCODE_MISMATCH, "rel32 patch must cover exactly one 5-byte instruction", decoded, original)
        if original[0] != opcode or (is_call and not decoded.call_rel32) or ((not is_call) and not decoded.jmp_rel32):
            return _fail(ErrorCode.REL32_OPCODE_MISMATCH, "opcode is not the requested CALL/JMP", decoded, original)
        old_target = spec.site_va + 5 + struct.unpack_from("<i", original, 1)[0]
        if spec.expected_target_va == 0 or old_target != spec.expected_target_va:
            return _fail(ErrorCode.REL32_EXPECTED_TARGET_MISMATCH,
                         f"old target {old_target:#x} != expected {spec.expected_target_va:#x}", decoded, original)
        if not memory.is_executable_memory(old_target, 1):
            return _fail(ErrorCode.REL32_TARGET_OUTSIDE_MODULE, f"old target {old_target:#x} outside executable memory", decoded, original)
        if spec.replacement_bytes[0] != opcode:
            return _fail(ErrorCode.REL32_OPCODE_MISMATCH, "replacement opcode mismatch", decoded, original)
        new_target = spec.site_va + 5 + struct.unpack_from("<i", spec.replacement_bytes, 1)[0]
        if spec.replacement_target_va == 0 or new_target != spec.replacement_target_va:
            return _fail(ErrorCode.REPLACEMENT_TARGET_MISMATCH,
                         f"replacement target {new_target:#x} != expected {spec.replacement_target_va:#x}", decoded, original)
        if spec.allow_external_replacement_target:
            if not memory.is_executable_memory(new_target, 1):
                return _fail(ErrorCode.REPLACEMENT_TARGET_NOT_EXECUTABLE, "external replacement target not executable", decoded, original)
        elif not memory.is_executable_memory(new_target, 1):
            return _fail(ErrorCode.REPLACEMENT_TARGET_NOT_EXECUTABLE, "replacement target outside executable module memory", decoded, original)
    elif kind == PatchKind.RIP_RELATIVE_DISP32:
        if not decoded.rip_relative:
            return _fail(ErrorCode.RIP_RELATIVE_NOT_DETECTED, "decoder found no RIP-relative operand", decoded, original)
        if spec.patch_offset != decoded.disp_offset or len(spec.expected_bytes) != 4:
            return _fail(ErrorCode.RIP_RELATIVE_OFFSET_MISMATCH, "patch offset must equal RIP displacement offset", decoded, original)
        old_disp = struct.unpack_from("<i", original, decoded.disp_offset)[0]
        old_target = spec.site_va + decoded.length + old_disp
        if spec.expected_target_va == 0 or old_target != spec.expected_target_va:
            return _fail(ErrorCode.RIP_RELATIVE_EXPECTED_TARGET_MISMATCH,
                         f"old RIP target {old_target:#x} != expected {spec.expected_target_va:#x}", decoded, original)
        if not memory.readable_contains(old_target, 1):
            return _fail(ErrorCode.RIP_RELATIVE_TARGET_OUTSIDE_MODULE, f"old RIP target {old_target:#x} outside readable module", decoded, original)
        new_disp = struct.unpack_from("<i", spec.replacement_bytes, 0)[0]
        new_target = spec.site_va + decoded.length + new_disp
        if spec.replacement_target_va == 0 or new_target != spec.replacement_target_va:
            return _fail(ErrorCode.REPLACEMENT_TARGET_MISMATCH,
                         f"replacement RIP target {new_target:#x} != expected {spec.replacement_target_va:#x}", decoded, original)
        if spec.allow_external_replacement_target:
            if not memory.is_readable_memory(new_target, 1):
                return _fail(ErrorCode.REPLACEMENT_TARGET_NOT_READABLE, "external RIP target not readable", decoded, original)
        elif not memory.readable_contains(new_target, 1):
            return _fail(ErrorCode.REPLACEMENT_TARGET_NOT_READABLE, "RIP target outside readable module", decoded, original)
    elif kind == PatchKind.BYTES_PATCH:
        pass
    else:
        return _fail(ErrorCode.INVALID_ARGUMENT, "unknown patch kind")

    return ValidationResult(True, ErrorCode.NONE, "ok", decoded, original)


class Registry:
    def __init__(self):
        self._mutex = threading.Lock()
        self._registrations: list[Registration] = []
        self._next_id = 1

    def validate(self, spec: PatchSpec, memory) -> ValidationResult:
        with self._mutex:
            return validate_spec(spec, memory, self._registrations)

    def snapshot(self) -> list[Registration]:
        with self._mutex:
            return list(self._registrations)

    def size(self) -> int:
        with self._mutex:
            return len(self._registrations)

    def register_external(self, owner: str, site_va: int, length: int) -> InstallResult:
        if not owner or site_va == 0 or length <= 0:
            return InstallResult(False, False, ErrorCode.INVALID_ARGUMENT, "invalid external hook descriptor")
        with self._mutex:
            site_end = site_va + length
            for existing in self._registrations:
                if existing.begin < site_end and site_va < existing.end:
                    return InstallResult(False, False, ErrorCode.EXTERNAL_HOOK_CONFLICT,
                                         "external hook overlaps existing registration")
            reg = Registration(
                registration_id=self._next_id, owner=owner, kind=PatchKind.BYTES_PATCH,
                site_va=site_va, instruction_length=length, patch_offset=0,
                original_instruction_bytes=b"", replacement_bytes=b"", external=True,
            )
            self._next_id += 1
            self._registrations.append(reg)
            return InstallResult(True, False, ErrorCode.NONE, "external hook registered", reg.registration_id)

    @staticmethod
    def _same(existing: Registration, spec: PatchSpec) -> bool:
        if (existing.external or existing.owner != spec.owner or existing.kind != spec.kind or
                existing.site_va != spec.site_va or
                existing.instruction_length != spec.instruction_length or
                existing.patch_offset != spec.patch_offset or
                existing.function != spec.function or
                existing.expected_target_va != spec.expected_target_va or
                existing.replacement_target_va != spec.replacement_target_va or
                existing.allow_external_replacement_target != spec.allow_external_replacement_target or
                existing.replacement_bytes != spec.replacement_bytes):
            return False
        end = spec.patch_offset + len(spec.expected_bytes)
        if spec.patch_offset < 0 or end > len(existing.original_instruction_bytes):
            return False
        return existing.original_instruction_bytes[spec.patch_offset:end] == spec.expected_bytes

    def _install_impl(self, spec: PatchSpec, memory: OverlayMemory, idempotent: bool) -> InstallResult:
        with self._mutex:
            if spec.instruction_length <= 0:
                return InstallResult(False, False, ErrorCode.ADDRESS_OVERFLOW, "invalid site range")
            site_end = spec.site_va + spec.instruction_length
            for existing in self._registrations:
                if existing.begin < site_end and spec.site_va < existing.end:
                    if existing.external:
                        return InstallResult(False, False, ErrorCode.EXTERNAL_HOOK_CONFLICT,
                                             "site/range overlaps registered external hook")
                    if idempotent and self._same(existing, spec):
                        return InstallResult(True, True, ErrorCode.NONE, "already installed", existing.registration_id)
                    if existing.site_va == spec.site_va:
                        return InstallResult(False, False, ErrorCode.DUPLICATE_REGISTRATION,
                                             f"site already registered at {spec.site_va:#x}")
                    return InstallResult(False, False, ErrorCode.OVERLAPPING_REGISTRATION,
                                         f"range overlaps existing registration {existing.registration_id}")
            validation = validate_spec(spec, memory, self._registrations)
            if not validation.ok:
                return InstallResult(False, False, validation.code, validation.message)
            if memory.after_validate is not None:
                memory.after_validate()

            # Simulated thread-quiescence guard: refuses when it cannot prove safety.
            if memory.thread_safety_fail:
                return InstallResult(False, False, ErrorCode.UNSAFE_INSTALLATION_REFUSED,
                                     "simulated thread quiescence failure")
            if memory.thread_rip_busy:
                return InstallResult(False, False, ErrorCode.THREAD_RIP_IN_PATCH_RANGE,
                                     "simulated thread RIP inside patch range")

            current = memory.read(spec.site_va, spec.instruction_length)
            if current != validation.original_instruction_bytes:
                return InstallResult(False, False, ErrorCode.PRE_WRITE_BYTES_CHANGED,
                                     "bytes changed between validation and quiesced write")
            q_state, q_mismatch = compare_function_bytes(
                memory, spec.function.begin, spec.function.size, self._registrations)
            if q_state not in (FunctionByteState.DISK_ORIGINAL, FunctionByteState.REGISTERED_PATCHES_APPLIED):
                if q_state == FunctionByteState.EXTERNAL_OR_UNKNOWN_MODIFICATION:
                    return InstallResult(False, False, ErrorCode.EXTERNAL_HOOK_DETECTED,
                                         f"quiesced comparison: unregistered modification at {q_mismatch:#x}")
                return InstallResult(False, False, ErrorCode.EXTERNAL_HOOK_VERIFICATION_UNAVAILABLE,
                                     "quiesced snapshot comparison unavailable/inconsistent")
            try:
                patched = bytearray(current)
                patched[spec.patch_offset:spec.patch_offset + len(spec.replacement_bytes)] = spec.replacement_bytes
                patched = bytes(patched)
            except Exception as exc:  # pragma: no cover
                return InstallResult(False, False, ErrorCode.MEMORY_ALLOCATION_FAILED, str(exc))

            memory.protect_calls += 1
            if memory.protect_fail:
                return InstallResult(False, False, ErrorCode.MEMORY_PROTECTION_FAILED,
                                     "simulated VirtualProtect failure")
            memory._protection_active = True
            if memory.after_protection is not None:
                memory.after_protection()
            if memory.force_exception_after_protection:
                memory.restore_calls += 1
                restored = not self._consume_restore_failure(memory)
                memory._protection_active = not restored
                if not restored:
                    return InstallResult(False, False, ErrorCode.ROLLBACK_FAILED,
                                         "exception during install; protection restore failed")
                return InstallResult(False, False, ErrorCode.INTERNAL_ERROR,
                                     "exception during install; cleaned up")
            protected_before = memory.read(spec.site_va, spec.instruction_length)
            if protected_before != validation.original_instruction_bytes:
                memory.restore_calls += 1
                restored = not self._consume_restore_failure(memory)
                memory._protection_active = not restored
                if not restored:
                    return InstallResult(False, False, ErrorCode.PROTECTION_RESTORE_FAILED,
                                         "bytes changed after protection change; restore failed")
                return InstallResult(False, False, ErrorCode.PRE_WRITE_BYTES_CHANGED,
                                     "bytes changed after protection change; not written")

            memory.write(spec.site_va + spec.patch_offset, spec.replacement_bytes)
            memory.flush_calls += 1
            flushed = not memory.flush_fail
            after = memory.read(spec.site_va, spec.instruction_length)
            if not flushed or after != patched:
                # Roll back full instruction bytes.
                memory.write(spec.site_va, validation.original_instruction_bytes)
                memory.flush_calls += 1
                rollback_flush_ok = not memory.rollback_flush_fail
                verify = memory.read(spec.site_va, spec.instruction_length)
                memory.restore_calls += 1
                restored = not self._consume_restore_failure(memory)
                memory._protection_active = not restored
                if not rollback_flush_ok or verify != validation.original_instruction_bytes or not restored:
                    return InstallResult(False, False, ErrorCode.ROLLBACK_FAILED,
                                         "post-write failure and rollback incomplete")
                if not flushed:
                    return InstallResult(False, False, ErrorCode.FLUSH_INSTRUCTION_CACHE_FAILED,
                                         "FlushInstructionCache failed; original bytes restored")
                return InstallResult(False, False, ErrorCode.POST_WRITE_VERIFICATION_FAILED,
                                     "post-write bytes differ; original bytes restored")

            memory.restore_calls += 1
            restored = not self._consume_restore_failure(memory)
            if not restored:
                # Simulated reopen-writable + rollback + restore retry.
                memory._protection_active = True
                memory.write(spec.site_va, validation.original_instruction_bytes)
                memory.flush_calls += 1
                rollback_flush_ok = not memory.rollback_flush_fail
                memory.restore_calls += 1
                retry_restored = not self._consume_restore_failure(memory)
                verify = memory.read(spec.site_va, spec.instruction_length)
                if not rollback_flush_ok or verify != validation.original_instruction_bytes or not retry_restored:
                    memory._protection_active = True
                    return InstallResult(False, False, ErrorCode.ROLLBACK_FAILED,
                                         "protection restore failed and rollback incomplete")
                memory._protection_active = False
                return InstallResult(False, False, ErrorCode.PROTECTION_RESTORE_FAILED,
                                     "page protection restore failed; original bytes restored and protection retried")
            memory._protection_active = False

            reg = Registration(
                registration_id=self._next_id,
                owner=spec.owner,
                kind=spec.kind,
                site_va=spec.site_va,
                instruction_length=spec.instruction_length,
                patch_offset=spec.patch_offset,
                original_instruction_bytes=validation.original_instruction_bytes,
                replacement_bytes=bytes(spec.replacement_bytes),
                function=spec.function,
                expected_target_va=spec.expected_target_va,
                replacement_target_va=spec.replacement_target_va,
                allow_external_replacement_target=spec.allow_external_replacement_target,
            )
            self._next_id += 1
            self._registrations.append(reg)
            return InstallResult(True, False, ErrorCode.NONE, "installed", reg.registration_id)

    @staticmethod
    def _consume_restore_failure(memory: OverlayMemory) -> bool:
        if memory.restore_fail_count > 0:
            memory.restore_fail_count -= 1
            return True
        return memory.restore_fail

    def install(self, spec: PatchSpec, memory: OverlayMemory) -> InstallResult:
        return self._install_impl(spec, memory, idempotent=False)

    def install_once(self, spec: PatchSpec, memory: OverlayMemory) -> InstallResult:
        return self._install_impl(spec, memory, idempotent=True)

# ---------------------------------------------------------------------------
# Python-only models for thread recovery and suspended-window allocation checks
# (not C++ execution and not proof of Win32 ResumeThread/CloseHandle behavior)
# ---------------------------------------------------------------------------

@dataclass
class ThreadRecoveryModel:
    """Model of the unified pending recovery table.

    fail_resume and fail_close are injected thread ids; retry() attempts each
    pending entry at most once per call and never marks a thread resumed on
    ResumeThread failure.
    """
    live_threads: list[int] = field(default_factory=list)
    suspended: list[int] = field(default_factory=list)
    pending_resume: dict[int, int] = field(default_factory=dict)
    pending_close: dict[int, int] = field(default_factory=dict)
    fail_resume: set[int] = field(default_factory=set)
    fail_close: set[int] = field(default_factory=set)

    def suspend_all(self) -> None:
        self.suspended = list(self.live_threads)

    def resume_all(self) -> ErrorCode:
        for tid in list(self.suspended):
            if tid in self.fail_resume:
                self.pending_resume[tid] = tid  # handle stays retained
                continue
            self.suspended.remove(tid)
            if tid in self.fail_close:
                self.pending_close[tid] = tid
            if tid in self.fail_resume:
                self.pending_resume.pop(tid, None)
        return ErrorCode.THREAD_RESUME_FAILED if (self.pending_resume or self.pending_close) else ErrorCode.NONE

    def retry_once(self) -> bool:
        for tid in list(self.pending_resume):
            if tid in self.fail_resume:
                continue
            self.pending_resume.pop(tid)
            if tid in self.suspended:
                self.suspended.remove(tid)
            if tid in self.fail_close:
                self.pending_close[tid] = tid
        for tid in list(self.pending_close):
            if tid in self.fail_close:
                continue
            self.pending_close.pop(tid)
        return not self.pending_resume and not self.pending_close

    @property
    def pending_total(self) -> int:
        return len(self.pending_resume) + len(self.pending_close)


@dataclass
class SuspendedAllocationProbe:
    """Model-only probe: records forbidden allocations inside a simulated window."""
    active: bool = False
    forbidden_allocations: int = 0

    def enter(self) -> None:
        self.active = True

    def exit(self) -> None:
        self.active = False

    def allocate(self, _size: int) -> None:
        if self.active:
            self.forbidden_allocations += 1
