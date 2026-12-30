#!/usr/bin/env python3
"""HookSafety acceptance tests against the real Skyrim SE 1.7.104.0 EXE.

Run:
  python tests/hook_safety/test_hook_safety.py

Reads only:
  - C:\\Skyrim AE\\SkyrimSE.exe
  - Address Library 1.7.104.0 (via SKSE-Address-Tools, for fixture validation)

No compile, no game launch, no MO2/config write, no real process memory write.
These are Python-model tests only. They do not execute src/HookSafety.cpp.
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hook_safety_model as H  # noqa: E402

DEFAULT_EXE = Path(r"C:\Skyrim AE\SkyrimSE.exe")
DEFAULT_ADDRLIB = Path(
    r"C:\MO2 AE\mods\Address Library All in One (1.7.104.0) v13 32444 13 2026-08-27T15-29Z Ae46W7Fw2\SKSE\Plugins\versionlib-1-7-104-0.bin"
)
DEFAULT_TOOLS = Path(r"C:\Users\hzdl\AppData\Local\Temp\cs0816-audit\SKSE-Address-Tools")


@dataclass(frozen=True)
class SiteFixture:
    name: str
    function_id: int
    rva: int
    expected_bytes: bytes
    kind: H.PatchKind
    instruction_length: int
    patch_offset: int
    expected_target_va: int = 0
    replacement_bytes: bytes | None = None
    replacement_target_va: int = 0


FIXTURES = {
    "15383_call": SiteFixture(
        "ID15383 +0x4FD", 15383, 0x20A15D, bytes.fromhex("E8 2E 36 31 01"),
        H.PatchKind.CALL_REL32, 5, 0, 0x14151D790,
        bytes.fromhex("E8 2E 36 31 01"), 0x14151D790,
    ),
    "107300_bytes": SiteFixture(
        "ID107300 +0x71", 107300, 0x15495C1, bytes.fromhex("41 83 E7 01"),
        H.PatchKind.BYTES_PATCH, 4, 0,
        replacement_bytes=bytes.fromhex("41 83 E7 00"),
    ),
    "107300_call": SiteFixture(
        "ID107300 +0xB30", 107300, 0x154A080, bytes.fromhex("E8 0B 1B 00 00"),
        H.PatchKind.CALL_REL32, 5, 0, 0x14154BB90,
        bytes.fromhex("E8 0B 1B 00 00"), 0x14154BB90,
    ),
    "36559_30a_call": SiteFixture(
        "ID36559 +0x30A", 36559, 0x65716A, bytes.fromhex("E8 C1 12 EE 00"),
        H.PatchKind.CALL_REL32, 5, 0, 0x141538430,
        bytes.fromhex("E8 C1 12 EE 00"), 0x141538430,
    ),
    "36559_3bf_call": SiteFixture(
        "ID36559 +0x3BF", 36559, 0x65721F, bytes.fromhex("E8 0C 34 EE 00"),
        H.PatchKind.CALL_REL32, 5, 0, 0x14153A630,
        bytes.fromhex("E8 0C 34 EE 00"), 0x14153A630,
    ),
    "107642_call": SiteFixture(
        "ID107642 +0x28F", 107642, 0x15601CF, bytes.fromhex("E8 6C 01 00 00"),
        H.PatchKind.CALL_REL32, 5, 0, 0x141560340,
        bytes.fromhex("E8 6C 01 00 00"), 0x141560340,
    ),
    "77245_steam_call": SiteFixture(
        "ID77245 Steam +0x133", 77245, 0x1009E63, bytes.fromhex("E8 F8 44 01 00"),
        H.PatchKind.CALL_REL32, 5, 0, 0x14101E360,
        bytes.fromhex("E8 F8 44 01 00"), 0x14101E360,
    ),
    "107642_rip": SiteFixture(
        "ID107642 +0x6D (RIP-relative)", 107642, 0x155FFAD, bytes.fromhex("E9 FC B6 00"),
        H.PatchKind.RIP_RELATIVE_DISP32, 6, 2, 0x1420CFC9C,
        bytes.fromhex("ED FC B6 00"), 0x1420CFCA0,
        # replacement bytes above are the 4-byte displacement only
    ),
    "107144_jmp": SiteFixture(
        "ID107144 entry", 107144, 0x153A630, bytes.fromhex("E9 FB 43 ED FE"),
        H.PatchKind.JMP_REL32, 5, 0, 0x14040EA30,
        bytes.fromhex("E9 FB 43 ED FE"), 0x14040EA30,
    ),
}

OLD_WRONG_SITES = [
    ("ID15383 old +0x4F5", 15383, 0x20A155, "48 85 C0 74 0D"),
    ("ID107300 old +0xB0E", 107300, 0x154A05E, "7C 24 30 4C 8B"),
    ("ID36559 old +0x3A1", 36559, 0x657201, "74 05 40 B7 01"),
    ("ID36559 old ShadowMaps +0x2EC", 36559, 0x65714C, "50 F2 CD 02 E8"),
    ("ID36559 old RenderWorld +0x841", 36559, 0x6576A1, "BF 88 A7 01 F3"),
    ("ID36559 old FirstPerson +0x954", 36559, 0x6577B4, "01 83 0D 44 00"),
    ("ID36559 old RenderDepth +0x395", 36559, 0x6571F5, "00 48 8B 08 00"),
]


class SyntheticMemory:
    """Small synthetic image with a trusted function range for JMP/decoder tests."""

    def __init__(self, base: int, data: bytes, functions: list[H.FunctionRange] | None = None):
        self.base = base
        self.data = bytearray(data)
        self.original = bytes(data)
        self.trusted_functions = functions or [H.FunctionRange(base, len(data))]
        self.write_calls = 0

    def contains(self, va: int, length: int) -> bool:
        return va >= self.base and length >= 0 and va + length <= self.base + len(self.data)

    def executable_contains(self, va: int, length: int) -> bool:
        return self.contains(va, length)

    def readable_contains(self, va: int, length: int) -> bool:
        return self.contains(va, length)

    def is_executable_memory(self, va: int, length: int) -> bool:
        return self.contains(va, length)

    def is_readable_memory(self, va: int, length: int) -> bool:
        return self.contains(va, length)

    def read(self, va: int, length: int) -> bytes:
        if not self.contains(va, length):
            raise ValueError("out of synthetic range")
        off = va - self.base
        return bytes(self.data[off:off + length])

    def read_original_bytes(self, va: int, length: int) -> bytes:
        if not self.contains(va, length):
            raise ValueError("out of synthetic range")
        off = va - self.base
        return self.original[off:off + length]

    def compare_original_bytes(self, va: int, length: int, memory) -> str:
        if not self.contains(va, length):
            return "unavailable"
        off = va - self.base
        try:
            actual = memory.read(va, length)
        except ValueError:
            return "unavailable"
        return "match" if self.original[off:off + length] == actual else "modified"

    def find_trusted_function(self, site_va: int) -> H.FunctionRange | None:
        for func in self.trusted_functions:
            if func.begin <= site_va < func.end:
                return func
        return None

    def write(self, va: int, payload: bytes) -> None:
        if not self.contains(va, len(payload)):
            raise ValueError("out of synthetic range")
        self.write_calls += 1
        off = va - self.base
        self.data[off:off + len(payload)] = payload


class TestSuite:
    def __init__(self, exe: Path, addrlib_path: Path, tools: Path):
        self.image = H.ModuleImage(str(exe))
        self.base = self.image.base
        if str(tools) not in sys.path:
            sys.path.insert(0, str(tools))
        from skse_addrtools import addrlib  # type: ignore
        self.addrlib = addrlib.load(str(addrlib_path))
        self.results: list[tuple[str, bool, str]] = []
        self.fixture_ranges: dict[str, tuple[H.FunctionRange, int]] = {}
        for key, fx in FIXTURES.items():
            containing_rva, ids = self.addrlib.containing(fx.rva)
            if fx.function_id not in ids:
                raise RuntimeError(f"{fx.name}: containing ids {ids} do not include {fx.function_id}")
            fsize = self.addrlib.size(fx.function_id)
            site_va = self.base + fx.rva
            trusted = self.image.find_trusted_function(site_va)
            if trusted is not None:
                self.fixture_ranges[key] = (trusted, site_va)
            else:
                # ID107144 has no .pdata entry; retained as an explicit untrusted case.
                self.fixture_ranges[key] = (H.FunctionRange(self.base + containing_rva, fsize), site_va)

    def check(self, name: str, func) -> None:
        try:
            reason = func()
            self.results.append((name, True, reason or "ok"))
        except AssertionError as exc:
            self.results.append((name, False, f"assert: {exc}"))
        except Exception as exc:  # test error counts as FAIL, not skip
            self.results.append((name, False, f"{type(exc).__name__}: {exc}"))

    def spec(self, key: str, **overrides) -> H.PatchSpec:
        fx = FIXTURES[key]
        func, site_va = self.fixture_ranges[key]
        kwargs = dict(
            owner=fx.name,
            kind=fx.kind,
            site_va=site_va,
            function=func,
            instruction_length=fx.instruction_length,
            patch_offset=fx.patch_offset,
            expected_bytes=fx.expected_bytes,
            replacement_bytes=fx.replacement_bytes if fx.replacement_bytes is not None else fx.expected_bytes,
            expected_target_va=fx.expected_target_va,
            replacement_target_va=fx.replacement_target_va,
        )
        kwargs.update(overrides)
        return H.PatchSpec(**kwargs)

    def expect_reject(self, spec: H.PatchSpec, memory=None, allowed: tuple[H.ErrorCode, ...] | None = None):
        memory = memory or self.image
        val = H.validate_spec(spec, memory)
        assert not val.ok, f"unexpected PASS ({val.code})"
        if allowed is not None:
            assert val.code in allowed, f"code {val.code.value} not in {[c.value for c in allowed]}: {val.message}"
        return val

    # -- identity/range tests ---------------------------------------------

    def test_module_and_exe_identity(self):
        assert self.base == 0x140000000, f"unexpected image base {self.base:#x}"
        assert len(self.image.sections) > 0
        assert len(self.image.trusted_functions) > 1000
        assert self.image.executable_contains(self.base + 0x20A15D, 1)
        text = next(s for s in self.image.sections if s.name == ".text")
        return (
            f"base={self.base:#x}, sections={len(self.image.sections)}, "
            f"trusted_functions={len(self.image.trusted_functions)}, .text={text.va:#x}+{text.size:#x}"
        )

    def test_module_range_rejects_outside(self):
        good_range, site = self.fixture_ranges["15383_call"]
        val = self.expect_reject(self.spec("15383_call", site_va=0x12345678,
                                           function=H.FunctionRange(0x12345000, 0x1000)),
                                 allowed=(H.ErrorCode.FUNCTION_OUTSIDE_MODULE,))
        assert val.code == H.ErrorCode.FUNCTION_OUTSIDE_MODULE
        val2 = self.expect_reject(self.spec("15383_call", site_va=site + 0x100000000,
                                            function=H.FunctionRange(good_range.begin, good_range.size)),
                                  allowed=(H.ErrorCode.SITE_OUTSIDE_FUNCTION, H.ErrorCode.ADDRESS_OUTSIDE_MODULE))
        return f"outside module rejected: {val.code.value}; bad site rejected: {val2.code.value}"

    def test_module_range_rejects_non_executable(self):
        ro = next(s for s in self.image.sections if not s.executable and s.size >= 0x100)
        spec = H.PatchSpec(
            owner="rdata-non-exec", kind=H.PatchKind.BYTES_PATCH,
            site_va=ro.va, function=H.FunctionRange(ro.va, 0x100),
            instruction_length=1, patch_offset=0, expected_bytes=b"\x00", replacement_bytes=b"\x00",
        )
        val = self.expect_reject(spec, allowed=(H.ErrorCode.ADDRESS_OUTSIDE_EXECUTABLE_SECTION,))
        return f"non-exec section rejected: {val.code.value}"

    # -- real machine-code samples ----------------------------------------

    def test_actual_call_samples(self):
        keys = ["15383_call", "107300_call", "36559_30a_call", "36559_3bf_call", "107642_call", "77245_steam_call"]
        for key in keys:
            fx = FIXTURES[key]
            func, site = self.fixture_ranges[key]
            assert func == self.image.find_trusted_function(site), f"{fx.name}: fixture range is not trusted pdata range"
            actual = self.image.read(site, len(fx.expected_bytes))
            assert actual == fx.expected_bytes, f"{fx.name}: EXE bytes {actual.hex()} != {fx.expected_bytes.hex()}"
            val = H.validate_spec(self.spec(key), self.image)
            assert val.ok, f"{fx.name}: rejected {val.code}: {val.message}"
            assert val.instruction.call_rel32 and val.instruction.length == 5
        return f"{len(keys)} actual CALL sites accepted with trusted pdata ranges"

    def test_actual_jmp_decoding_and_untrusted_entry_rejected(self):
        fx = FIXTURES["107144_jmp"]
        func, site = self.fixture_ranges["107144_jmp"]
        assert self.image.read(site, 5) == fx.expected_bytes
        decoded = H.decode_instruction(fx.expected_bytes)
        assert decoded.jmp_rel32 and decoded.length == 5 and decoded.disp_offset == 1
        val = self.expect_reject(self.spec("107144_jmp"), allowed=(H.ErrorCode.FUNCTION_RANGE_NOT_TRUSTED,))
        assert self.image.find_trusted_function(site) is None
        # Synthetic trusted range proves the JmpRel32 validation path itself.
        base = 0x100000
        target = base + 0x40
        code = bytearray(b"\x90" * 0x80)
        code[0:5] = b"\xE9" + struct.pack("<i", target - (base + 5))
        code[0x40:0x45] = b"\x8B\xC0\x90\x90\xC3"
        memory = SyntheticMemory(base, bytes(code), [H.FunctionRange(base, 0x20)])
        spec = H.PatchSpec(
            owner="synthetic-jmp", kind=H.PatchKind.JMP_REL32, site_va=base,
            function=H.FunctionRange(base, 0x20), instruction_length=5, patch_offset=0,
            expected_bytes=bytes(code[0:5]), replacement_bytes=bytes(code[0:5]),
            expected_target_va=target, replacement_target_va=target,
        )
        val2 = H.validate_spec(spec, memory)
        assert val2.ok and val2.instruction.jmp_rel32, f"{val2.code}: {val2.message}"
        return "ID107144 E9 decoded; missing .pdata entry rejected; synthetic JmpRel32 accepted"

    def test_actual_rip_relative_sample(self):
        fx = FIXTURES["107642_rip"]
        func, site = self.fixture_ranges["107642_rip"]
        assert self.image.read(site, 6) == bytes.fromhex("8B 05 E9 FC B6 00")
        val = H.validate_spec(self.spec("107642_rip"), self.image)
        assert val.ok, f"{val.code}: {val.message}"
        assert val.instruction.rip_relative and val.instruction.disp_offset == 2 and val.instruction.length == 6
        return "ID107642 +0x6D RIP disp32 accepted and replacement target +4 checked"

    def test_actual_bytes_patch(self):
        fx = FIXTURES["107300_bytes"]
        func, site = self.fixture_ranges["107300_bytes"]
        assert self.image.read(site, 4) == fx.expected_bytes
        val = H.validate_spec(self.spec("107300_bytes"), self.image)
        assert val.ok, f"{val.code}: {val.message}"
        assert val.instruction.length == 4
        return "ID107300 +0x71 4-byte instruction boundary accepted"

    def test_old_wrong_sites_rejected(self):
        codes = []
        for label, fid, rva, hexbytes in OLD_WRONG_SITES:
            func_rva, ids = self.addrlib.containing(rva)
            assert fid in ids, f"{label}: containing ids {ids}"
            fsize = self.addrlib.size(fid)
            site = self.base + rva
            raw = bytes.fromhex(hexbytes)
            spec = H.PatchSpec(
                owner=label, kind=H.PatchKind.CALL_REL32,
                site_va=site, function=H.FunctionRange(self.base + func_rva, fsize),
                instruction_length=5 if len(raw) >= 5 else len(raw), patch_offset=0,
                expected_bytes=raw, replacement_bytes=raw,
                expected_target_va=0x141000000, replacement_target_va=0x141000000,
            )
            val = self.expect_reject(spec)
            codes.append(val.code.value)
        return "all old offsets rejected (including untrusted old ranges): " + ",".join(codes)

    def test_wrong_opcode_or_target_rejected(self):
        bad_kind = self.expect_reject(self.spec("15383_call", kind=H.PatchKind.JMP_REL32),
                                      allowed=(H.ErrorCode.REL32_OPCODE_MISMATCH,))
        bad_target = self.expect_reject(self.spec("15383_call", expected_target_va=0x14151D791),
                                        allowed=(H.ErrorCode.REL32_EXPECTED_TARGET_MISMATCH,))
        bad_rep_target = self.expect_reject(
            self.spec("15383_call", replacement_target_va=0x14151D790 + 0x20000000),
            allowed=(H.ErrorCode.REPLACEMENT_TARGET_MISMATCH,),
        )
        return f"rejected: kind={bad_kind.code.value}, expected={bad_target.code.value}, replacement={bad_rep_target.code.value}"

    def test_invalid_boundary_rejected(self):
        fx = FIXTURES["107300_bytes"]
        func, site = self.fixture_ranges["107300_bytes"]
        inside_site = site - 1
        actual = self.image.read(inside_site, 4)
        spec = H.PatchSpec(
            owner="inside-instruction", kind=H.PatchKind.BYTES_PATCH,
            site_va=inside_site, function=func, instruction_length=4, patch_offset=0,
            expected_bytes=actual, replacement_bytes=actual,
        )
        val = self.expect_reject(spec, allowed=(H.ErrorCode.SITE_NOT_INSTRUCTION_BOUNDARY,
                                                 H.ErrorCode.EXPECTED_BYTES_MISMATCH,
                                                 H.ErrorCode.INSTRUCTION_DECODE_FAILED))
        return f"offset inside previous instruction rejected: {val.code.value}"

    def test_invalid_length_and_coverage_rejected(self):
        bad_len = self.expect_reject(self.spec("15383_call", instruction_length=6),
                                     allowed=(H.ErrorCode.INSTRUCTION_LENGTH_MISMATCH,))
        six = b"\x00" * 6
        bad_cover = self.expect_reject(self.spec("15383_call", expected_bytes=six, replacement_bytes=six),
                                       allowed=(H.ErrorCode.PATCH_RANGE_OUTSIDE_INSTRUCTION,
                                                H.ErrorCode.EXPECTED_BYTES_LENGTH_MISMATCH,
                                                H.ErrorCode.EXPECTED_BYTES_MISMATCH))
        bad_patch = self.expect_reject(
            self.spec("107300_bytes", patch_offset=2, expected_bytes=b"\x01\x00\x00", replacement_bytes=b"\x01\x00\x00"),
            allowed=(H.ErrorCode.PATCH_RANGE_OUTSIDE_INSTRUCTION, H.ErrorCode.EXPECTED_BYTES_MISMATCH),
        )
        return f"rejected: len={bad_len.code.value}, cover={bad_cover.code.value}, patch={bad_patch.code.value}"

    def test_wrong_machine_code_rejected(self):
        wrong = bytearray(FIXTURES["15383_call"].expected_bytes)
        wrong[0] = 0xE9
        val = self.expect_reject(self.spec("15383_call", expected_bytes=bytes(wrong), replacement_bytes=bytes(wrong)),
                                 allowed=(H.ErrorCode.EXPECTED_BYTES_MISMATCH, H.ErrorCode.REL32_OPCODE_MISMATCH))
        return f"wrong machine code rejected: {val.code.value}"

    # -- P0 boundary/decoder tests ----------------------------------------

    def test_trusted_function_range_bypass_rejected(self):
        func, site = self.fixture_ranges["15383_call"]
        bypass = self.spec("15383_call", function=H.FunctionRange(site, func.end - site))
        val = self.expect_reject(bypass, allowed=(H.ErrorCode.FUNCTION_RANGE_NOT_TRUSTED,))
        untrusted = self.spec("15383_call", function=H.FunctionRange(func.begin + 1, func.size - 1))
        val2 = self.expect_reject(untrusted, allowed=(H.ErrorCode.FUNCTION_RANGE_NOT_TRUSTED,))
        return f"function.begin==site bypass rejected: {val.code.value}; altered range rejected: {val2.code.value}"

    def test_instruction_crosses_trusted_function_end_rejected(self):
        func, _site = self.fixture_ranges["107642_call"]
        # Pick the last byte of the trusted .pdata function; a 4-byte declared
        # instruction cannot fit there and must be rejected before decoding.
        last = func.end - 1
        actual = self.image.read(last, 1) + b"\x00\x00\x00"
        spec = H.PatchSpec(
            owner="cross-end", kind=H.PatchKind.BYTES_PATCH, site_va=last,
            function=func, instruction_length=4, patch_offset=0,
            expected_bytes=actual, replacement_bytes=actual,
        )
        val = self.expect_reject(spec, allowed=(H.ErrorCode.INSTRUCTION_CROSSES_FUNCTION_BOUNDARY,))
        return f"instruction crossing trusted function end rejected: {val.code.value}"

    def test_strict_decoder_rejects_illegal_and_unknown_encodings(self):
        illegal = {
            "0x06": b"\x06",
            "0x60": b"\x60",
            "0x82": b"\x82\x00",
            "0x9A": b"\x9A\x00\x00\x00\x00\x00\x00",
            "0xCE": b"\xCE",
            "0xD4": b"\xD4\x00",
            "0xEA": b"\xEA\x00\x00\x00\x00\x00\x00\x00",
            "0F04": b"\x0F\x04",
            "0F0A": b"\x0F\x0A",
            "0F0C": b"\x0F\x0C",
            "0F39": b"\x0F\x39\x00",
            "prefix-only": b"\x66\x2E",
            "REX-only": b"\x48",
        }
        rejected = []
        for name, raw in illegal.items():
            try:
                H.decode_instruction(raw)
            except H.DecodeError:
                rejected.append(name)
            else:
                raise AssertionError(f"illegal/unknown encoding accepted: {name} {raw.hex()}")
        # Legal real encodings must still decode.
        assert H.decode_instruction(b"\xE8\x00\x00\x00\x00").call_rel32
        assert H.decode_instruction(b"\x8B\x05\x00\x00\x00\x00").rip_relative
        return f"strict decoder rejected {len(rejected)} illegal/unknown encodings"

    def test_unknown_instruction_at_site_rejected(self):
        # Synthetic memory with 0F 04 at the site and a trusted range must be
        # rejected as InstructionDecodeFailed, not length-inferred as ModRM.
        base = 0x200000
        raw = b"\x0F\x04" + b"\x90" * 14
        memory = SyntheticMemory(base, raw, [H.FunctionRange(base, len(raw))])
        spec = H.PatchSpec(
            owner="unknown-site", kind=H.PatchKind.BYTES_PATCH, site_va=base,
            function=H.FunctionRange(base, len(raw)), instruction_length=2, patch_offset=0,
            expected_bytes=raw[:2], replacement_bytes=raw[:2],
        )
        val = self.expect_reject(spec, memory=memory, allowed=(H.ErrorCode.INSTRUCTION_DECODE_FAILED,))
        return f"unknown instruction rejected at site: {val.code.value}"

    # -- write/protection/rollback tests ----------------------------------

    def test_validation_failure_refuses_write(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        bad = self.spec("15383_call", expected_bytes=b"\x00" * 5, replacement_bytes=b"\x00" * 5)
        res = registry.install(bad, overlay)
        assert not res.ok and res.code == H.ErrorCode.EXPECTED_BYTES_MISMATCH, f"{res.code}: {res.message}"
        assert overlay.write_calls == 0 and overlay.protect_calls == 0
        assert registry.size() == 0
        return f"invalid install rejected before protection/write: {res.code.value}"

    def test_install_and_byte_verification(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        spec = self.spec("107300_bytes")
        res = registry.install(spec, overlay)
        assert res.ok and not res.already_installed, f"{res.code}: {res.message}"
        assert overlay.write_calls == 1 and overlay.protect_calls == 1 and overlay.restore_calls == 1
        assert overlay.flush_calls == 1 and not overlay._protection_active
        site = self.fixture_ranges["107300_bytes"][1]
        assert overlay.read(site, 4) == b"\x41\x83\xE7\x00"
        assert registry.size() == 1
        res2 = registry.install(spec, overlay)
        assert not res2.ok and res2.code == H.ErrorCode.DUPLICATE_REGISTRATION
        assert overlay.write_calls == 1
        spec2 = self.spec("15383_call")
        res3 = registry.install(spec2, overlay)
        assert res3.ok and overlay.write_calls == 2 and registry.size() == 2
        return "valid patch wrote once, protection restored, duplicate rejected, byte post-check exact"

    def test_post_write_corruption_rolls_back(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        site = self.fixture_ranges["107300_bytes"][1]
        original = overlay.read(site, 4)
        called = False

        def corrupt_once(va: int, payload: bytes) -> None:
            nonlocal called
            if not called and va == site and payload == b"\x41\x83\xE7\x00":
                called = True
                overlay.mutate(site + 3, b"\xFF")

        overlay.after_write_before_verify = corrupt_once
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.POST_WRITE_VERIFICATION_FAILED, f"{res.code}: {res.message}"
        assert overlay.read(site, 4) == original, "rollback did not restore original bytes"
        assert overlay.restore_calls == 1 and not overlay._protection_active
        assert registry.size() == 0
        return f"post-write mismatch rejected, original restored, writes={overlay.write_calls}"

    def test_rollback_flush_failure_reported(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        site = self.fixture_ranges["107300_bytes"][1]
        original = overlay.read(site, 4)
        called = False

        def corrupt_once(va: int, payload: bytes) -> None:
            nonlocal called
            if not called and va == site and payload == b"\x41\x83\xE7\x00":
                called = True
                overlay.mutate(site + 3, b"\xFF")

        overlay.after_write_before_verify = corrupt_once
        overlay.rollback_flush_fail = True
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.ROLLBACK_FAILED, f"{res.code}: {res.message}"
        assert overlay.read(site, 4) == original
        assert overlay.restore_calls == 1 and not overlay._protection_active
        return f"rollback FlushInstructionCache failure reported: {res.code.value}"

    def test_pre_write_bytes_changed_paths(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        site = self.fixture_ranges["107300_bytes"][1]
        original = overlay.read(site, 4)
        overlay.after_validate = lambda: overlay.mutate(site + 3, b"\x00")
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.PRE_WRITE_BYTES_CHANGED, f"{res.code}: {res.message}"
        assert overlay.write_calls == 0 and overlay.protect_calls == 0
        # The injected concurrent mutation stays visible (we must not "repair" it).
        assert overlay.read(site, 4) == b"\x41\x83\xE7\x00"

        overlay2 = H.OverlayMemory(self.image)
        registry2 = H.Registry()
        overlay2.after_protection = lambda: overlay2.mutate(site + 3, b"\x00")
        res2 = registry2.install(self.spec("107300_bytes"), overlay2)
        assert not res2.ok and res2.code == H.ErrorCode.PRE_WRITE_BYTES_CHANGED, f"{res2.code}: {res2.message}"
        assert overlay2.write_calls == 0 and overlay2.protect_calls == 1 and overlay2.restore_calls == 1
        assert overlay2.read(site, 4) == b"\x41\x83\xE7\x00" and not overlay2._protection_active
        return "PreWriteBytesChanged before protect and after protect both restore cleanly"

    def test_protection_restore_failure_reported_and_cleaned(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        site = self.fixture_ranges["107300_bytes"][1]
        original = overlay.read(site, 4)
        overlay.restore_fail_count = 1  # first restore fails; reopen+retry succeeds
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.PROTECTION_RESTORE_FAILED, f"{res.code}: {res.message}"
        assert overlay.read(site, 4) == original, "rollback after restore failure did not restore bytes"
        assert overlay.restore_calls == 2 and not overlay._protection_active
        assert registry.size() == 0

        overlay2 = H.OverlayMemory(self.image)
        registry2 = H.Registry()
        overlay2.restore_fail = True
        res2 = registry2.install(self.spec("107300_bytes"), overlay2)
        assert not res2.ok and res2.code == H.ErrorCode.ROLLBACK_FAILED, f"{res2.code}: {res2.message}"
        assert registry2.size() == 0
        return "restore failure reported; one-shot failure retried/cleaned; persistent failure -> RollbackFailed"

    def test_exception_exit_restores_protection(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        site = self.fixture_ranges["107300_bytes"][1]
        original = overlay.read(site, 4)
        overlay.force_exception_after_protection = True
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.INTERNAL_ERROR, f"{res.code}: {res.message}"
        assert overlay.read(site, 4) == original
        assert overlay.restore_calls == 1 and not overlay._protection_active
        assert overlay.write_calls == 0 and registry.size() == 0
        return "simulated exception after protection change restored protection without write"

    def test_external_hook_detection_and_registration(self):
        overlay = H.OverlayMemory(self.image)
        site = self.fixture_ranges["107300_bytes"][1]
        overlay.mutate(site + 3, b"\x00")
        val = self.expect_reject(self.spec("107300_bytes"), memory=overlay,
                                 allowed=(H.ErrorCode.EXTERNAL_HOOK_DETECTED,))
        registry = H.Registry()
        reg = registry.register_external("existing-inline-hook", site, 4)
        assert reg.ok
        overl = H.OverlayMemory(self.image)
        res = registry.install(self.spec("107300_bytes"), overl)
        assert not res.ok and res.code == H.ErrorCode.EXTERNAL_HOOK_CONFLICT, f"{res.code}: {res.message}"
        assert overl.write_calls == 0 and overl.protect_calls == 0
        return f"original-snapshot diff rejected ({val.code.value}); external registration conflict rejected"

    def test_thread_quiescence_refusal(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        overlay.thread_safety_fail = True
        res = registry.install(self.spec("107300_bytes"), overlay)
        assert not res.ok and res.code == H.ErrorCode.UNSAFE_INSTALLATION_REFUSED, f"{res.code}: {res.message}"
        assert overlay.write_calls == 0 and overlay.protect_calls == 0
        overlay2 = H.OverlayMemory(self.image)
        overlay2.thread_rip_busy = True
        res2 = registry.install(self.spec("107300_bytes"), overlay2)
        assert not res2.ok and res2.code == H.ErrorCode.THREAD_RIP_IN_PATCH_RANGE, f"{res2.code}: {res2.message}"
        assert overlay2.write_calls == 0
        return "unsafe thread quiescence and busy RIP both refused before protection/write"

    # -- registry semantics/threads ---------------------------------------

    def test_overlap_and_adjacent_registry_rules(self):
        registry = H.Registry()
        site = self.fixture_ranges["15383_call"][1]
        valid = self.spec("15383_call")
        registry._registrations.append(H.Registration(  # noqa: SLF001
            registration_id=99, owner="preexisting-overlap", kind=H.PatchKind.BYTES_PATCH,
            site_va=site + 1, instruction_length=3, patch_offset=0,
            original_instruction_bytes=b"\x00\x00\x00", replacement_bytes=b"\x00\x00\x00",
            function=H.FunctionRange(0, 0),
        ))
        registry._next_id = 100  # noqa: SLF001
        overlap = registry.install(valid, H.OverlayMemory(self.image))
        assert not overlap.ok and overlap.code == H.ErrorCode.OVERLAPPING_REGISTRATION, f"{overlap.code}: {overlap.message}"
        registry2 = H.Registry()
        registry2._registrations.append(H.Registration(  # noqa: SLF001
            registration_id=1, owner="preexisting-adjacent", kind=H.PatchKind.BYTES_PATCH,
            site_va=site - 4, instruction_length=4, patch_offset=0,
            original_instruction_bytes=b"\x00\x00\x00\x00", replacement_bytes=b"\x00\x00\x00\x00",
            function=H.FunctionRange(0, 0),
        ))
        registry2._next_id = 2  # noqa: SLF001
        overlay = H.OverlayMemory(self.image)
        adjacent = registry2.install(valid, overlay)
        assert adjacent.ok and registry2.size() == 2 and overlay.write_calls == 1, f"{adjacent.code}: {adjacent.message}"
        return f"overlap rejected ({overlap.code.value}); adjacent accepted"

    def test_same_registration_compares_all_fields(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        spec = self.spec("107300_bytes")
        first = registry.install_once(spec, overlay)
        assert first.ok and not first.already_installed
        again = registry.install_once(spec, overlay)
        assert again.ok and again.already_installed and overlay.write_calls == 1
        variants = [
            self.spec("107300_bytes", allow_external_replacement_target=True),
            self.spec("107300_bytes", replacement_target_va=0x1234),
            self.spec("107300_bytes", expected_target_va=0x5678),
            self.spec("107300_bytes", function=H.FunctionRange(spec.function.begin, spec.function.size - 1)),
        ]
        for variant in variants:
            res = registry.install_once(variant, overlay)
            assert not res.ok and res.code == H.ErrorCode.DUPLICATE_REGISTRATION, f"variant accepted: {variant}"
        assert overlay.write_calls == 1
        return "InstallOnce only idempotent when all uniqueness fields match; variants rejected"

    def test_install_once_thread_safe(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        spec = self.spec("107300_bytes")
        barrier = threading.Barrier(8)
        results: list[H.InstallResult] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            res = registry.install_once(spec, overlay)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == 8 and all(r.ok for r in results), f"not all ok: {[r.code.value for r in results]}"
        assert overlay.write_calls == 1, f"expected one write, got {overlay.write_calls}"
        assert registry.size() == 1
        already = sum(1 for r in results if r.already_installed)
        assert already == 7, f"expected 7 already_installed, got {already}"
        return f"8 model threads: 1 install + {already} idempotent no-ops, write_calls=1"

    def test_thread_safe_distinct_installs(self):
        overlay = H.OverlayMemory(self.image)
        registry = H.Registry()
        keys = ["107300_bytes", "15383_call", "77245_steam_call", "107642_call"]
        specs = [self.spec(k) for k in keys]
        results: list[H.InstallResult] = []
        lock = threading.Lock()
        barrier = threading.Barrier(len(specs))

        def worker(spec: H.PatchSpec) -> None:
            barrier.wait()
            res = registry.install(spec, overlay)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker, args=(s,)) for s in specs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == len(specs) and all(r.ok for r in results), [r.code.value for r in results]
        assert overlay.write_calls == len(specs) and registry.size() == len(specs)
        return f"{len(specs)} distinct model-thread installs accepted, size={registry.size()}"

    # -- phase-6 model tests (Python model only, NOT C++/Zydis runtime) ----

    def test_resume_failure_keeps_thread_pending_model(self):
        m = H.ThreadRecoveryModel(live_threads=[11])
        m.fail_resume = {11}
        m.suspend_all()
        assert m.resume_all() == H.ErrorCode.THREAD_RESUME_FAILED
        assert 11 in m.pending_resume and 11 in m.suspended
        assert m.pending_total == 1
        # Failure retry remains pending; success clears it and never double-resumes.
        assert m.retry_once() is False and m.pending_total == 1
        m.fail_resume.clear()
        assert m.retry_once() is True
        assert m.pending_total == 0 and 11 not in m.suspended
        assert m.retry_once() is True  # idempotent empty recovery
        return "ResumeThread failure retained handle/id and was not marked resumed (Python model)"

    def test_multi_thread_partial_resume_failure_model(self):
        m = H.ThreadRecoveryModel(live_threads=[1, 2, 3, 4])
        m.fail_resume = {2, 4}
        m.fail_close = {3}
        m.suspend_all()
        assert m.resume_all() == H.ErrorCode.THREAD_RESUME_FAILED
        assert set(m.pending_resume) == {2, 4}
        assert set(m.pending_close) == {3}
        assert set(m.suspended) == {2, 4}
        m.fail_resume = {4}
        m.fail_close.clear()
        assert m.retry_once() is False
        assert set(m.pending_resume) == {4} and not m.pending_close
        assert set(m.suspended) == {4}
        m.fail_resume.clear()
        assert m.retry_once() is True
        assert m.pending_total == 0 and not m.suspended
        return "partial resume failure retained only failed threads; close failure stayed pending (Python model)"

    def test_exception_path_restores_all_threads_model(self):
        m = H.ThreadRecoveryModel(live_threads=[5, 6, 7])
        m.suspend_all()
        caught = False
        try:
            raise RuntimeError("simulated write exception")
        except RuntimeError:
            caught = True
        finally:
            code = m.resume_all()
        assert caught and code == H.ErrorCode.NONE
        assert not m.suspended and m.pending_total == 0
        return "exception path resumed all simulated suspended threads (Python model)"

    def test_suspended_window_allocation_probe_model(self):
        probe = H.SuspendedAllocationProbe()
        probe.enter()
        # The modeled suspended-window path performs only bounded non-allocating operations.
        total = 0
        for value in (1, 2, 3, 4):
            total += value
        probe.exit()
        probe.allocate(16)  # allocation after window exit is allowed
        assert probe.forbidden_allocations == 0 and total == 10
        probe.enter()
        probe.allocate(8)
        probe.exit()
        assert probe.forbidden_allocations == 1
        return "allocation probe model reports 0 in-window allocations; scope is model-only"

    def test_same_function_second_nonoverlapping_hook_model(self):
        memory = H.OverlayMemory(self.image)
        registry = H.Registry()
        first = self.spec("36559_30a_call")
        second = self.spec("36559_3bf_call")
        assert first.function == second.function
        # Make the first replacement change bytes, targeting another executable location.
        new_target = second.expected_target_va
        rel = new_target - (first.site_va + 5)
        replacement = b"\xE8" + struct.pack("<i", rel)
        first = H.PatchSpec(first.owner, first.kind, first.site_va, first.function, 5, 0,
                            first.expected_bytes, replacement, first.expected_target_va, new_target)
        r1 = registry.install(first, memory)
        assert r1.ok, f"first install failed: {r1.code} {r1.message}"
        state, _ = H.compare_function_bytes(memory, first.function.begin, first.function.size, registry.snapshot())
        assert state == H.FunctionByteState.REGISTERED_PATCHES_APPLIED
        r2 = registry.install(second, memory)
        assert r2.ok, f"second same-function install failed: {r2.code} {r2.message}"
        assert registry.size() == 2 and memory.write_calls == 2
        state2, mismatch2 = H.compare_function_bytes(memory, first.function.begin, first.function.size, registry.snapshot())
        assert state2 == H.FunctionByteState.REGISTERED_PATCHES_APPLIED and mismatch2 == 0
        return "two non-overlapping hooks in one trusted function accepted; disk+own patch classification (Python model)"

    def test_same_function_overlapping_hook_rejected_model(self):
        memory = H.OverlayMemory(self.image)
        registry = H.Registry()
        first = self.spec("36559_30a_call")
        assert registry.install(first, memory).ok
        overlap = H.PatchSpec("overlap", H.PatchKind.BYTES_PATCH, first.site_va + 2, first.function,
                              3, 0, b"\x00\x00\x00", b"\x00\x00\x00")
        r = registry.install(overlap, memory)
        assert not r.ok and r.code == H.ErrorCode.OVERLAPPING_REGISTRATION
        dup = registry.install(first, memory)
        assert not dup.ok and dup.code == H.ErrorCode.DUPLICATE_REGISTRATION
        return f"overlapping same-function registration rejected: {r.code.value}; duplicate: {dup.code.value}"

    def test_registered_patch_plus_external_modification_rejected_model(self):
        memory = H.OverlayMemory(self.image)
        registry = H.Registry()
        first = self.spec("36559_30a_call")
        assert registry.install(first, memory).ok
        # Modify a non-patch byte elsewhere in the same function.
        ext_va = first.function.begin + 0x100
        original_byte = memory.read(ext_va, 1)[0]
        memory.mutate(ext_va, bytes([original_byte ^ 0xFF]))
        second = self.spec("36559_3bf_call")
        r = registry.install(second, memory)
        assert not r.ok and r.code == H.ErrorCode.EXTERNAL_HOOK_DETECTED
        assert f"{ext_va:#x}" in r.message, r.message
        # Also an external change to the registered patch byte itself must be refused.
        memory.mutate(ext_va, bytes([original_byte]))
        patched_va = first.site_va
        cur = memory.read(patched_va, 1)[0]
        memory.mutate(patched_va, bytes([cur ^ 0xFF]))
        state, mismatch = H.compare_function_bytes(memory, first.function.begin, first.function.size, registry.snapshot())
        assert state == H.FunctionByteState.EXTERNAL_OR_UNKNOWN_MODIFICATION and mismatch == patched_va
        r2 = registry.install(second, memory)
        assert not r2.ok and r2.code == H.ErrorCode.EXTERNAL_HOOK_DETECTED
        return "own verified patch plus external modification rejected with concrete address (Python model)"

    def test_decoder_supports_vex_evex_0f38_0f3a_rip_model(self):
        vectors = {
            "VEX2 vzeroupper": (bytes.fromhex("C5 F8 77"), 3, False),
            "VEX3 vbroadcastss": (bytes.fromhex("C4 E2 7D 18 00"), 5, False),
            "EVEX vaddps": (bytes.fromhex("62 F1 7C 48 58 C0"), 6, False),
            "0F38 pshufb": (bytes.fromhex("66 0F 38 00 C1"), 5, False),
            "0F3A palignr": (bytes.fromhex("66 0F 3A 0F C1 08"), 6, False),
            "VEX RIP-relative": (bytes.fromhex("C5 F8 28 05 00 00 00 00"), 8, True),
            "EVEX RIP-relative": (bytes.fromhex("62 F1 7C 48 58 05 00 00 00 00"), 10, True),
        }
        summary = []
        for name, (raw, expected_len, expect_rip) in vectors.items():
            info = H.decode_instruction(raw)
            assert info.length == expected_len, f"{name}: {info.length} != {expected_len}"
            assert info.rip_relative == expect_rip, f"{name}: rip={info.rip_relative}"
            if expect_rip:
                assert info.disp_size == 4 and info.disp_offset + 4 == expected_len
                assert info.displacement == 0
            summary.append(f"{name}={info.length}")
        return "Capstone model oracle decoded " + ", ".join(summary) + " (NOT Zydis/C++ runtime)"

    def test_illegal_and_incomplete_instructions_rejected_model(self):
        bad = {
            "empty": b"", "prefix-only": b"\x66\x2E", "rex-only": b"\x48",
            "0F-only": b"\x0F", "0F38-map-only": b"\x0F\x38", "0F3A-map-only": b"\x0F\x3A",
            "0F38-no-modrm": b"\x0F\x38\x00", "CALL-truncated": b"\xE8\x00",
            "0F04-invalid": b"\x0F\x04", "VEX2-truncated": b"\xC5",
            "EVEX-truncated": b"\x62\xF1\x7C\x48\x58",
            "RIP-disp-truncated": b"\x8B\x05\x00\x00",
        }
        rejected = []
        for name, raw in bad.items():
            try:
                H.decode_instruction(raw)
            except H.DecodeError:
                rejected.append(name)
            else:
                raise AssertionError(f"illegal/incomplete accepted: {name} {raw.hex()}")
        return f"Capstone model oracle rejected {len(rejected)} illegal/incomplete vectors (NOT Zydis/C++ runtime)"

    def run(self) -> int:
        tests = [
            ("module_and_exe_identity", self.test_module_and_exe_identity),
            ("module_range_rejects_outside", self.test_module_range_rejects_outside),
            ("module_range_rejects_non_executable", self.test_module_range_rejects_non_executable),
            ("actual_call_samples", self.test_actual_call_samples),
            ("actual_jmp_decoding_and_untrusted_entry_rejected", self.test_actual_jmp_decoding_and_untrusted_entry_rejected),
            ("actual_rip_relative_sample", self.test_actual_rip_relative_sample),
            ("actual_bytes_patch", self.test_actual_bytes_patch),
            ("old_wrong_sites_rejected", self.test_old_wrong_sites_rejected),
            ("wrong_opcode_or_target_rejected", self.test_wrong_opcode_or_target_rejected),
            ("invalid_boundary_rejected", self.test_invalid_boundary_rejected),
            ("invalid_length_and_coverage_rejected", self.test_invalid_length_and_coverage_rejected),
            ("wrong_machine_code_rejected", self.test_wrong_machine_code_rejected),
            ("trusted_function_range_bypass_rejected", self.test_trusted_function_range_bypass_rejected),
            ("instruction_crosses_trusted_function_end_rejected", self.test_instruction_crosses_trusted_function_end_rejected),
            ("strict_decoder_rejects_illegal_and_unknown_encodings", self.test_strict_decoder_rejects_illegal_and_unknown_encodings),
            ("unknown_instruction_at_site_rejected", self.test_unknown_instruction_at_site_rejected),
            ("validation_failure_refuses_write", self.test_validation_failure_refuses_write),
            ("install_and_byte_verification", self.test_install_and_byte_verification),
            ("post_write_corruption_rolls_back", self.test_post_write_corruption_rolls_back),
            ("rollback_flush_failure_reported", self.test_rollback_flush_failure_reported),
            ("pre_write_bytes_changed_paths", self.test_pre_write_bytes_changed_paths),
            ("protection_restore_failure_reported_and_cleaned", self.test_protection_restore_failure_reported_and_cleaned),
            ("exception_exit_restores_protection", self.test_exception_exit_restores_protection),
            ("external_hook_detection_and_registration", self.test_external_hook_detection_and_registration),
            ("thread_quiescence_refusal", self.test_thread_quiescence_refusal),
            ("overlap_and_adjacent_registry_rules", self.test_overlap_and_adjacent_registry_rules),
            ("same_registration_compares_all_fields", self.test_same_registration_compares_all_fields),
            ("install_once_thread_safe", self.test_install_once_thread_safe),
            ("thread_safe_distinct_installs", self.test_thread_safe_distinct_installs),
            ("resume_failure_keeps_thread_pending_model", self.test_resume_failure_keeps_thread_pending_model),
            ("multi_thread_partial_resume_failure_model", self.test_multi_thread_partial_resume_failure_model),
            ("exception_path_restores_all_threads_model", self.test_exception_path_restores_all_threads_model),
            ("suspended_window_allocation_probe_model", self.test_suspended_window_allocation_probe_model),
            ("same_function_second_nonoverlapping_hook_model", self.test_same_function_second_nonoverlapping_hook_model),
            ("same_function_overlapping_hook_rejected_model", self.test_same_function_overlapping_hook_rejected_model),
            ("registered_patch_plus_external_modification_rejected_model", self.test_registered_patch_plus_external_modification_rejected_model),
            ("decoder_supports_vex_evex_0f38_0f3a_rip_model", self.test_decoder_supports_vex_evex_0f38_0f3a_rip_model),
            ("illegal_and_incomplete_instructions_rejected_model", self.test_illegal_and_incomplete_instructions_rejected_model),
        ]
        for name, func in tests:
            self.check(name, func)
        passed = sum(1 for _, ok, _ in self.results if ok)
        failed = len(self.results) - passed
        print("HookSafety Python-model tests (real SkyrimSE.exe machine-code snapshot)")
        print(f"EXE: {self.image.sections[0].name if self.image.sections else '?'}; base={self.base:#x}; "
              f"sections={len(self.image.sections)}; trusted_functions={len(self.image.trusted_functions)}")
        for name, ok, reason in self.results:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}: {reason}")
        print(f"SUMMARY: {passed} PASS / {failed} FAIL / {len(self.results)} TOTAL")
        return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", default=os.environ.get("SKYRIMSE_EXE", str(DEFAULT_EXE)))
    parser.add_argument("--addrlib", default=os.environ.get("SKYRIM_ADDRLIB", str(DEFAULT_ADDRLIB)))
    parser.add_argument("--tools", default=os.environ.get("SKSE_ADDRESS_TOOLS", str(DEFAULT_TOOLS)))
    args = parser.parse_args()
    return TestSuite(Path(args.exe), Path(args.addrlib), Path(args.tools)).run()


if __name__ == "__main__":
    raise SystemExit(main())
