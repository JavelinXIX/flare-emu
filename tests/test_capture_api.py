import types

import pytest

import flare_emu
import unicorn
import unicorn.x86_const


class FakeUnicorn(object):
    def __init__(self, start=0x2000, data=b"decoded"):
        self.start = start
        self.data = data
        self.stopped = False

    def mem_regions(self):
        # Unicorn reports an inclusive end address.
        return [(self.start, self.start + len(self.data) - 1, 7)]

    def mem_read(self, address, size):
        offset = address - self.start
        if offset < 0 or offset + size > len(self.data):
            raise RuntimeError("unmapped read")
        return self.data[offset:offset + size]

    def emu_stop(self):
        self.stopped = True


def make_helper(addresses):
    helper = flare_emu.EmuHelper.__new__(flare_emu.EmuHelper)
    helper.uc = FakeUnicorn()
    helper.enteredBlock = False

    def emulate_range(self, start_addr, instructionHook=None, hookData=None, count=0, **kwargs):
        user_data = dict(hookData or {})
        for address in addresses[:count]:
            instructionHook(self.uc, address, 1, user_data)
            if self.uc.stopped:
                break
        self.hookData = user_data
        return self.uc

    helper.emulateRange = types.MethodType(emulate_range, helper)
    return helper


def test_emulate_range_to_target_captures_and_stops():
    helper = make_helper([0x1000, 0x1001, 0x1002])

    result = helper.emulateRangeToTarget(
        0x1000,
        0x1002,
        {"stage": (0x2000, len(b"decoded"))},
        count=10,
    )

    assert result == {
        "targetReached": True,
        "stopAddress": 0x1002,
        "instructionLimit": 10,
        "instructionsExecuted": 3,
        "terminationReason": "target_reached",
        "captures": {"stage": b"decoded"},
        "captureAddresses": {"stage": 0x2000},
    }
    assert helper.uc.stopped is True


def test_emulate_range_to_target_reports_instruction_limit():
    helper = make_helper([0x1000, 0x1001, 0x1002])

    result = helper.emulateRangeToTarget(
        0x1000,
        0x2000,
        {"stage": (0x2000, 1)},
        count=2,
    )

    assert result["targetReached"] is False
    assert result["instructionsExecuted"] == 2
    assert result["terminationReason"] == "instruction_limit"
    assert result["captures"] == {}


def test_capture_address_can_be_resolved_from_register_at_target():
    helper = make_helper([0x1000])
    helper.regs = {"eax": 1}
    helper.getRegVal = lambda name: 0x1ff0 if name == "eax" else 0

    result = helper.emulateRangeToTarget(
        0x1000,
        0x1000,
        captureRegisters={"stage": ("eax", 0x10, len(b"decoded"))},
        count=1,
    )

    assert result["captures"]["stage"] == b"decoded"
    assert result["captureAddresses"]["stage"] == 0x2000


def test_capture_must_be_fully_mapped():
    helper = make_helper([0x1000])

    with pytest.raises(RuntimeError, match="not fully mapped"):
        helper.emulateRangeToTarget(
            0x1000,
            0x1000,
            {"stage": (0x2000, len(b"decoded") + 1)},
            count=1,
        )


@pytest.mark.parametrize("count", [0, -1, flare_emu.MAX_CAPTURE_INSTRUCTIONS + 1])
def test_capture_requires_bounded_instruction_count(count):
    helper = make_helper([])

    with pytest.raises(ValueError, match="count"):
        helper.emulateRangeToTarget(
            0x1000,
            0x1001,
            {"stage": (0x2000, 1)},
            count=count,
        )


def test_last_byte_of_unicorn_region_is_valid():
    helper = make_helper([])
    last_byte = 0x2000 + len(b"decoded") - 1

    assert helper.isValidEmuPtr(last_byte) is True
    assert helper.getEmuMemRegion(last_byte) == (0x2000, 0x2000 + len(b"decoded"))


@pytest.mark.parametrize("bits", [32, 64])
def test_windows_environment_supports_peb_walks(bits):
    helper = flare_emu.EmuHelper.__new__(flare_emu.EmuHelper)
    helper.arch = unicorn.UC_ARCH_X86
    helper.mode = unicorn.UC_MODE_32 if bits == 32 else unicorn.UC_MODE_64
    helper.uc = unicorn.Uc(helper.arch, helper.mode)
    helper.uc.mem_map(0x400000, 0x10000)
    helper.baseAddr = 0x400000
    helper.filetype = "PE"
    helper.size_pointer = 4 if bits == 32 else 8
    helper.pack_fmt = "<I" if bits == 32 else "<Q"
    helper.pageMask = 0xfffff000 if bits == 32 else 0xfffffffffffff000
    helper.allocMap = {}
    helper.apiHooks = {"VirtualAlloc": object(), "CreateThread": object()}
    helper.logger = type("Logger", (), {"debug": lambda *args: None})()
    helper.analysisHelper = type(
        "Analysis", (), {"getMaximumAddr": lambda self: 0x410000}
    )()

    environment = helper.setupWindowsEnvironment()

    if bits == 32:
        # mov eax, dword ptr fs:[0x30]; hlt
        helper.uc.mem_write(0x400000, b"\x64\xa1\x30\x00\x00\x00\xf4")
        helper.uc.emu_start(0x400000, 0x400007)
        assert helper.uc.reg_read(unicorn.x86_const.UC_X86_REG_EAX) == environment["peb"]
    else:
        assert (helper.uc.reg_read(unicorn.x86_const.UC_X86_REG_GS_BASE)
                == environment["teb"])
    peb_offset = 0x30 if bits == 32 else 0x60
    assert helper.getEmuPtr(environment["teb"] + peb_offset) == environment["peb"]
    kernel = environment["modules"]["kernel32.dll"]
    assert helper.getEmuBytes(kernel, 2) == b"MZ"
    assert "VirtualAlloc" in environment["exports"]["kernel32.dll"]
