# pyOCD debugger
# Copyright (c) 2026 NXP
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import zlib
from unittest import mock

import pytest

from pyocd.core.exceptions import FlashProgramFailure, TargetError, TransferError
from pyocd.core.target import Target
from pyocd.core.memory_map import FlashRegion
from pyocd.core.session import Session
from pyocd.coresight.cortex_m import CortexM
from pyocd.coresight.cortex_m_v8m import CortexM_v8M
from pyocd.flash.flash import Flash
from pyocd.target.builtin import target_MIMX95 as imx95
from pyocd.utility.cmdline import convert_session_options

@pytest.fixture
def flash():
    f = imx95.Mx25umFlash(mock.Mock(), imx95.FLASH_ALGO_MX25UM)
    f.init = mock.Mock()
    with mock.patch.object(Flash, 'cleanup') as super_cleanup:
        f.super_cleanup = super_cleanup
        yield f


class TestFlexSpiCleanup:
    @pytest.mark.parametrize("operation, restored", [
        (Flash.Operation.ERASE, True),
        (Flash.Operation.PROGRAM, True),
        (Flash.Operation.VERIFY, False),
        (None, False),
    ])
    def test_read_setup_restored(self, flash, operation, restored):
        flash._active_operation = operation
        flash.cleanup()
        assert flash.init.call_args_list == ([mock.call(Flash.Operation.VERIFY)] if restored else [])
        flash.super_cleanup.assert_called_once()

    def test_cleanup_runs_when_restore_fails(self, flash):
        flash._active_operation = Flash.Operation.PROGRAM
        flash.init.side_effect = TransferError()
        with pytest.raises(TransferError):
            flash.cleanup()
        flash.super_cleanup.assert_called_once()


@pytest.fixture
def core():
    regs = {CortexM.DEMCR: 0, 0x28020800: 0x20040000, 0x28020804: 0x28021235}
    c = imx95.CM7Core.__new__(imx95.CM7Core)
    c._app_vtor = mock.Mock(return_value=0x28020800)
    c.read32 = mock.Mock(side_effect=lambda a: regs.get(a, 0))
    c.write32 = mock.Mock(side_effect=regs.__setitem__)
    c.write_memory_block32 = mock.Mock(side_effect=lambda a, ws: regs.update(
            {a + 4 * i: w for i, w in enumerate(ws)}))
    c.write_core_registers_raw = mock.Mock()
    c.halt = mock.Mock()
    c.resume = mock.Mock()
    c.has_fpu = True
    c._session = mock.Mock()
    c._session.options.get.return_value = False
    c._session.target.keep_halted = False
    c._session.target.connect_dhcsr = None
    c.memory_map = imx95.MIMX95_CM7_MX25UM.memoryMap
    c.regs = regs
    return c


def written_core_registers(core):
    (names, values), = [c.args for c in core.write_core_registers_raw.call_args_list]
    return dict(zip(names, values))


class TestCm7Restart:
    def test_emulated_reset_starts_app(self, core):
        core._perform_emulated_reset()
        core.halt.assert_called_once()
        assert core.regs[CortexM.DEMCR] == 0
        assert core.regs[imx95.MPU_CTRL] == 0
        assert core.regs[CortexM.VTOR] == 0x28020800
        assert core.regs[0xE000ED28] == core.regs[0xE000ED2C] == 0xFFFFFFFF  # CFSR, HFSR: write-one-to-clear
        assert core.regs[CortexM.FPCCR] == imx95.CM7_FPCCR_RESET
        regs = written_core_registers(core)
        assert (regs['msp'], regs['pc'], regs['xpsr']) == (0x20040000, 0x28021234, 0x01000000)
        core.resume.assert_called_once()
        assert core.session.target.keep_halted is False

    def test_restart_writes_msp_pc_vtor_only_from_the_app_table(self, core):
        # The generic emulated reset starts from the boot memory (the boot container at 0x28000000).
        core.regs[0x28000000], core.regs[0x28000004] = 0x96F3B83D, 0
        core._perform_emulated_reset()
        assert [c.args for c in core.write32.call_args_list if c.args[0] == CortexM.VTOR] == []
        vtors = [c.args[1][1] for c in core.write_memory_block32.call_args_list if c.args[0] == CortexM.ICSR]
        assert vtors == [0x28020800]
        assert core.read32.call_args_list.count(mock.call(0x28000000)) == 0

    @pytest.mark.parametrize("where", ["write_core_registers_raw", "write_memory_block32", "write32"])
    def test_cut_short_restart_keeps_the_core_halted(self, core, where):
        getattr(core, where).side_effect = KeyboardInterrupt()
        with pytest.raises(KeyboardInterrupt):
            core._perform_emulated_reset()
        assert core.session.target.keep_halted is True
        core.resume.assert_not_called()

    @pytest.mark.parametrize("table", [
        (0xFFFFFFFF, 0xFFFFFFFF),  # erased NOR
        (0x96F3B83D, 0x00000000),  # MCUboot image header instead of the vector table
        (0x20040000, 0x28021234),  # reset vector without the Thumb bit
        (0x40000000, 0x28021235),  # SP outside RAM
        (0x20040000, 0xE0001235),  # reset vector outside the memory map
    ])
    def test_bad_vector_table_fails_before_restart(self, core, table):
        core.regs[0x28020800], core.regs[0x28020804] = table
        with pytest.raises(TargetError, match="no CM7 vector table at 0x28020800"):
            core._perform_emulated_reset()
        core.halt.assert_not_called()
        core.write32.assert_not_called()
        core.write_memory_block32.assert_not_called()
        core.write_core_registers_raw.assert_not_called()

    def test_bad_vector_table_on_reset_and_halt_is_never_used(self, core, caplog):
        # A flash of an erased NOR, or with a wrong vtor: restart (caches, MPU, NVIC, eDMA) without
        # loading MSP, PC or VTOR from the rejected table, and keep the core halted.
        core.regs[CortexM.DEMCR] = CortexM.DEMCR_VC_CORERESET
        core.regs[CortexM.VTOR] = 0x28020800
        core.regs[0x28020800] = core.regs[0x28020804] = 0xFFFFFFFF
        core.read_core_registers_raw = mock.Mock(return_value=[0x2000F000, 0x2000A001])
        core._perform_emulated_reset()
        assert "no CM7 vector table at 0x28020800" in caplog.text and "left halted" in caplog.text
        regs = written_core_registers(core)
        assert (regs['msp'], regs['pc']) == (0x2000F000, 0x2000A000)  # unchanged
        assert core.regs[CortexM.VTOR] == 0x28020800 and core.regs[imx95.MPU_CTRL] == 0
        core.resume.assert_not_called()
        assert core.session.target.keep_halted is True

    @pytest.mark.parametrize("target, vtor, sp, pc", [
        (imx95.MIMX95_CM7, 0x28020800, 0x20080000, 0x28021235),  # XIP app on the target without flash
        (imx95.MIMX95_CM7, 0x0, 0x2000B9C8, 0x00002E05),  # boot loader in ITCM
    ])
    def test_good_vector_tables(self, core, target, vtor, sp, pc):
        core.memory_map = target.memoryMap
        core._app_vtor.return_value = vtor
        core.regs[vtor], core.regs[vtor + 4] = sp, pc
        core._perform_emulated_reset()
        regs = written_core_registers(core)
        assert (regs['msp'], regs['pc']) == (sp, pc & ~1)
        assert core.regs[CortexM.VTOR] == vtor

    def test_emulated_reset_and_halt_stays_halted(self, core):
        core.regs[CortexM.DEMCR] = CortexM.DEMCR_VC_CORERESET
        core._perform_emulated_reset()
        assert core.regs[CortexM.DEMCR] == CortexM.DEMCR_VC_CORERESET
        core.resume.assert_not_called()
        assert core.session.target.keep_halted is False

    @pytest.mark.parametrize("reset_type, actual", [
        (Target.ResetType.DEFAULT, Target.ResetType.EMULATED),
        (Target.ResetType.EMULATED, Target.ResetType.EMULATED),
        (Target.ResetType.SYSTEM, Target.ResetType.EMULATED),
        (Target.ResetType.CORE, Target.ResetType.EMULATED),
        (Target.ResetType.HARDWARE, Target.ResetType.EMULATED),
        (Target.ResetType.VECTRESET, Target.ResetType.EMULATED),
        (Target.ResetType.SYSRESETREQ, Target.ResetType.SYSRESETREQ),
    ])
    def test_reset_type_mapping(self, core, reset_type, actual, caplog):
        core._supported_reset_types = set(Target.ResetType)
        with caplog.at_level("INFO"):
            assert core._get_actual_reset_type(reset_type) is actual
            # The second lookup of the same reset (reset_and_halt calls reset) does not log again.
            assert core._get_actual_reset_type(actual) is actual
        remapped = reset_type not in (Target.ResetType.DEFAULT, actual)
        assert [r.levelname for r in caplog.records] == (["INFO"] if remapped else [])

    @pytest.mark.parametrize("reset_type", [Target.ResetType.SYSRESETREQ, None])
    def test_reset_and_halt_refuses_sysresetreq(self, core, reset_type):
        core._supported_reset_types = set(Target.ResetType)
        core._session.options.get.side_effect = lambda name: "sysresetreq" if name == 'reset_type' else None
        with mock.patch.object(CortexM, 'reset_and_halt') as base:
            with pytest.raises(TargetError, match="sysresetreq"):
                core.reset_and_halt(reset_type)
        base.assert_not_called()
        core.write32.assert_not_called()

    @pytest.mark.parametrize("at_connect, run_token, halted, resumed", [
        (0x01050000, 0, True, True),  # running at connect, halted by the connect: runs again
        (CortexM.S_HALT | CortexM.C_HALT | CortexM.C_DEBUGEN, 0, True, False),  # halted when found
        (0x01050000, 1, True, False),  # halted later in the session, after a run
        (0x01050000, 0, False, False),  # attach mode: still running
        (None, 0, True, False),  # DHCSR unreadable at connect
    ])
    def test_refused_reset_and_halt_leaves_the_core_as_found(self, core, at_connect, run_token, halted, resumed):
        core._supported_reset_types = set(Target.ResetType)
        core._run_token = run_token
        core.is_halted = mock.Mock(return_value=halted)
        core._session.target.connect_dhcsr = at_connect
        with pytest.raises(TargetError, match="sysresetreq"):
            core.reset_and_halt(Target.ResetType.SYSRESETREQ)
        assert core.resume.called is resumed
        core.write32.assert_not_called()

    @pytest.mark.parametrize("reset_type", [None, Target.ResetType.EMULATED, Target.ResetType.CORE])
    def test_reset_and_halt_passes_the_core_restart(self, core, reset_type):
        core._supported_reset_types = set(Target.ResetType)
        core._session.options.get.side_effect = lambda name: "default" if name == 'reset_type' else None
        core.default_reset_type = Target.ResetType.EMULATED
        with mock.patch.object(CortexM, 'reset_and_halt') as base:
            core.reset_and_halt(reset_type)
        base.assert_called_once_with(Target.ResetType.EMULATED)


class TestCm33Reset:
    @pytest.mark.parametrize("reset_type, actual", [
        (Target.ResetType.DEFAULT, Target.ResetType.DEFAULT),
        (Target.ResetType.SYSTEM, Target.ResetType.SYSTEM),
        (Target.ResetType.SYSRESETREQ, Target.ResetType.SYSRESETREQ),
        (Target.ResetType.HARDWARE, Target.ResetType.HARDWARE),
        (Target.ResetType.CORE, Target.ResetType.SYSRESETREQ),
        (Target.ResetType.VECTRESET, Target.ResetType.SYSRESETREQ),
        (Target.ResetType.EMULATED, Target.ResetType.SYSRESETREQ),
    ])
    def test_reset_type_mapping(self, reset_type, actual, caplog):
        c = imx95.CM33Core.__new__(imx95.CM33Core)
        c._supported_reset_types = set(Target.ResetType) - {Target.ResetType.VECTRESET}  # as on v8-M
        with caplog.at_level("INFO"):
            assert c._get_actual_reset_type(reset_type) is actual
        assert [r.levelname for r in caplog.records] == (["INFO"] if actual is not reset_type else [])

    @pytest.mark.parametrize("reset_type", [None, Target.ResetType.SYSRESETREQ])
    def test_core_refuses_reset_and_halt(self, reset_type):
        # Commander "reset -h" and gdb "monitor reset halt": every CM33 reset is a SoC reset.
        c = imx95.CM33Core.__new__(imx95.CM33Core)
        c.write32 = mock.Mock()
        with pytest.raises(TargetError, match="not supported on the i.MX95 CM33"):
            c.reset_and_halt(reset_type)
        c.write32.assert_not_called()

    @pytest.mark.parametrize("reset_type, halted", [
        (None, True),  # flash preparation and the load pre-reset
        (Target.ResetType.DEFAULT, False),  # "pyocd reset --halt"
        (Target.ResetType.HARDWARE, False),
    ])
    def test_target_halts_only_without_a_reset_type(self, reset_type, halted):
        t = imx95.MIMX95_CM33.__new__(imx95.MIMX95_CM33)
        t.halt = mock.Mock()
        core = imx95.CM33Core.__new__(imx95.CM33Core)
        with mock.patch.object(imx95.MIMX95_CM33, 'selected_core_or_raise', core):
            if halted:
                t.reset_and_halt(reset_type)
            else:
                with pytest.raises(TargetError, match="not supported on the i.MX95 CM33"):
                    t.reset_and_halt(reset_type)
        assert t.halt.called is halted

    def test_cm33_is_a_v8m_core(self):
        t = imx95.MIMX95_CM33.__new__(imx95.MIMX95_CM33)
        t._session = mock.Mock()
        t.memory_map = t.memoryMap
        t.dp = mock.Mock()
        t.dp.aps = {3: mock.Mock()}
        t.add_core = mock.Mock()
        with mock.patch.object(imx95.CM33Core, 'init'):
            t.create_cores()
        core = t.add_core.call_args.args[0]
        assert isinstance(core, CortexM_v8M) and isinstance(core, imx95.CM33Core)


class TestCm7AppVtor:
    @pytest.mark.parametrize("option, regs, vtor", [
        ("0x28020800", {}, 0x28020800),
        (0x28020800, {}, 0x28020800),  # from a YAML config
        (0, {CortexM.VTOR: 0x28020800, 0x28020804: 0x28021235}, 0),
        (None, {CortexM.VTOR: 0x28020800, 0x28020804: 0x28021235}, 0x28020800),
        (None, {CortexM.VTOR: 0x28020800, CortexM.DHCSR: CortexM.S_LOCKUP}, imx95.FLEXSPI_BASE),
        (None, {CortexM.VTOR: 0x28020840 + 4}, imx95.FLEXSPI_BASE),  # misaligned
    ])
    def test_app_vtor(self, option, regs, vtor):
        c = imx95.CM7Core.__new__(imx95.CM7Core)
        c._session = mock.Mock()
        c._session.options.get.return_value = option
        c.memory_map = imx95.MIMX95_CM7_MX25UM.memoryMap
        c.read32 = lambda a: regs.get(a, 0)
        assert c._app_vtor() == vtor

    def test_fallback_is_the_boot_memory(self):
        # The plain CM7 target has no flash region; it boots from ITCM.
        c = imx95.CM7Core.__new__(imx95.CM7Core)
        c._session = mock.Mock()
        c._session.options.get.return_value = None
        c.memory_map = imx95.MIMX95_CM7.memoryMap
        c.read32 = lambda a: CortexM.S_LOCKUP if a == CortexM.DHCSR else 0
        assert c._app_vtor() == 0

    @pytest.mark.parametrize("name", ["imx95.vtor", "vtor"])
    def test_vtor_option_names(self, name):
        # "-O <name>=..." on the command line and a session option both select the app table.
        options = convert_session_options([name + "=0x28020800"])
        assert options == {name: "0x28020800"}
        c = imx95.CM7Core.__new__(imx95.CM7Core)
        c.memory_map = imx95.MIMX95_CM7.memoryMap  # no flash region: the FlexSPI window is still accepted
        c._session = Session(None, options=options)
        assert c._app_vtor() == 0x28020800
        c._session = Session(None, options={name: 0x28020800})  # an int from a YAML config
        assert c._app_vtor() == 0x28020800

    @pytest.mark.parametrize("args", [
        ["imx95.vtor=0x28020800", "vtor=0x28000000"],
        ["vtor=0x28000000", "imx95.vtor=0x28020800"],
    ])
    def test_specific_vtor_name_wins(self, args):
        c = imx95.CM7Core.__new__(imx95.CM7Core)
        c.memory_map = imx95.MIMX95_CM7_MX25UM.memoryMap
        c._session = Session(None, options=convert_session_options(args))
        assert c._app_vtor() == 0x28020800

    @pytest.mark.parametrize("value", ["banana", "0x28020800 -vv", "0x28020801", "0x28020840", "-1", "-0x80",
                                       "0x100000000", "0x128020800", "0x30000000", "0x2BFFFFFC"])
    def test_vtor_that_is_not_an_aligned_cm7_address_is_an_error(self, value):
        options = convert_session_options(["imx95.vtor=" + value])
        c = imx95.CM7Core.__new__(imx95.CM7Core)
        c.memory_map = imx95.MIMX95_CM7.memoryMap
        c._session = Session(None, options=options)
        with pytest.raises(TargetError, match="invalid imx95.vtor value"):
            c._app_vtor()


@pytest.mark.parametrize("flash_class, cm33_caches_off", [
    (imx95.Mx25umFlash, False),
    (imx95.Mx25umFlashCm33, True),
])
def test_prepare_target_writes(flash_class, cm33_caches_off):
    f = flash_class.__new__(flash_class)
    f.target = mock.Mock()
    with mock.patch.object(imx95.AccessPort, 'create') as create:
        f.prepare_target()
    assert f.target.mock_calls[0] == mock.call.reset_and_halt()
    assert f.target.keep_halted is True  # until the restart after programming
    writes = [c.args for c in f.target.ap3.write32.call_args_list]
    caches = [(0x44400000, 0), (0x44400800, 0), (imx95.MPU_CTRL, 0)] if cm33_caches_off else []
    assert writes == list(imx95.XSPI1_PAD_WRITES) + [(0x44452A80, 0x203)] + caches
    # The CM33 flash halts the CM7 through its MEM-AP (AP2); the CM7 flash leaves it to the core.
    cm7_halts = [c.args for c in create.return_value.write32.call_args_list]
    assert cm7_halts == ([(CortexM.DHCSR, CortexM.DBGKEY | CortexM.C_DEBUGEN | CortexM.C_HALT)]
                         if cm33_caches_off else [])


def test_cm33_algo_call_refreshes_wdog2():
    f = imx95.Mx25umFlashCm33.__new__(imx95.Mx25umFlashCm33)
    f.target = mock.Mock()
    with mock.patch.object(Flash, '_call_function') as call:
        f._call_function(0x20000045, 1, 2)
    f.target.ap3.write32.assert_called_once_with(imx95.WDOG2_CNT, imx95.WDOG_REFRESH_KEY)
    call.assert_called_once_with(0x20000045, 1, 2)


def cm7_target(ap2_read32):
    t = imx95.MIMX95_CM7_MX25UM.__new__(imx95.MIMX95_CM7_MX25UM)
    t.ap2 = mock.Mock()
    t.ap2.read32.side_effect = ap2_read32
    t.dp = mock.Mock()
    return t


class TestCm7Connect:
    def test_connect_dhcsr_keeps_reset_flag(self):
        t = cm7_target(lambda a: CortexM.S_RESET_ST | CortexM.C_DEBUGEN)
        assert t._read_connect_dhcsr() & CortexM.S_RESET_ST

    def test_connect_dhcsr_fault(self):
        t = cm7_target(mock.Mock(side_effect=TransferError("fault")))
        assert t._read_connect_dhcsr() is None
        t.dp.clear_sticky_err.assert_called_once()

    def test_wait_out_of_reset(self):
        reads = iter([TransferError("fault"), CortexM.S_RESET_ST, CortexM.S_RESET_ST, 0])
        def read32(addr):
            r = next(reads)
            if isinstance(r, Exception):
                raise r
            return r
        t = cm7_target(read32)
        with mock.patch.object(imx95.time, 'sleep'):
            assert t._wait_m7_out_of_reset() is False
        assert next(reads, None) is None  # stopped at the first read without S_RESET_ST
        t.dp.clear_sticky_err.assert_called_once()

    def test_wait_started_until_cpu_wait_released_and_ap2_answers(self):
        # AP3 faults early in the boot, then the CM7 sits in CPU wait, then AP2 answers WAIT once.
        t = cm7_target(None)
        t.ap3 = mock.Mock()
        t.ap3.read32.side_effect = [TransferError("fault"), imx95.M7_CFG_WAIT, imx95.M7_CFG_WAIT, 0, 0]
        t.dp.read_ap.side_effect = [TransferError("WAIT ACK"), 0x84770001]
        with mock.patch.object(imx95.time, 'sleep'):
            t._wait_m7_started()
        assert t.ap3.read32.call_args_list == [mock.call(imx95.M7_CFG)] * 5
        assert t.dp.read_ap.call_count == 2  # AP2 is not touched while the CM7 is in CPU wait
        t.ap2.write32.assert_not_called()

    def test_wait_started_times_out(self):
        t = cm7_target(None)
        t.ap3 = mock.Mock()
        t.ap3.read32.return_value = imx95.M7_CFG_WAIT
        with mock.patch.object(imx95.time, 'sleep'), \
                mock.patch.object(imx95.time, 'monotonic', side_effect=[0, 1, imx95.M7_RESET_TIMEOUT + 1]):
            with pytest.raises(TargetError, match="has not started the CM7"):
                t._wait_m7_started()
        t.dp.read_ap.assert_not_called()

    def test_wait_stops_on_lockup(self):
        t = cm7_target(lambda a: CortexM.S_RESET_ST | CortexM.S_LOCKUP)
        assert t._wait_m7_out_of_reset() is True
        assert t.ap2.read32.call_count == 1


@pytest.mark.parametrize("mode, refused", [
    ("pre-reset", True), ("under-reset", True), ("halt", False), ("attach", False)])
def test_cm7_refuses_connect_modes_that_reset_the_soc(mode, refused):
    t = cm7_target(None)
    t._session = mock.Mock()
    t._session.options.get.side_effect = lambda name: mode if name == 'connect_mode' else None
    with mock.patch.object(imx95.CoreSightTarget, 'pre_connect') as base:
        if refused:
            with pytest.raises(TargetError, match="resets the whole SoC"):
                t.pre_connect()
        else:
            t.pre_connect()
    assert base.called is not refused
    assert t.dp.mock_calls == []  # no probe reset


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


LOCKED = CortexM.S_RESET_ST | CortexM.S_LOCKUP


class TestCm7Lockup:
    @pytest.mark.parametrize("dhcsr_at, persists", [
        # Lockup-reset loop of a broken boot image: lockup after each reset, period about 35 ms.
        (lambda t: LOCKED if int(t * 1000) % 35 < 15 else CortexM.S_RESET_ST, True),
        # An application crash: one lockup, then the System Manager reset boots the image again.
        (lambda t: LOCKED if t < 0.05 else 0, False),
        # Crash again 0.5 s after each reset (boot image and application take longer than that).
        (lambda t: LOCKED if t % 0.5 < 0.02 else 0, False),
        # Locked up but never reset: a single crash, not a boot image that fails after every reset.
        (lambda t: CortexM.S_LOCKUP, False),
    ])
    def test_lockup_must_persist(self, dhcsr_at, persists):
        clock = FakeClock()
        t = cm7_target(lambda addr: dhcsr_at(clock.now))
        with mock.patch.object(imx95, 'time', clock):
            assert t._m7_lockup_persists() is persists
        assert clock.now <= imx95.M7_LOCKUP_WINDOWS * imx95.M7_LOCKUP_WINDOW + 0.02
        t.ap2.write32.assert_not_called()

    def test_lockup_read_faults_do_not_count(self):
        clock = FakeClock()
        t = cm7_target(mock.Mock(side_effect=TransferError("in reset")))
        with mock.patch.object(imx95, 'time', clock):
            assert t._m7_lockup_persists() is False

    @pytest.mark.parametrize("connect_mode", ["halt", "attach"])
    @pytest.mark.parametrize("persists", [True, False])
    def test_nothing_written_to_a_core_that_keeps_locking_up(self, connect_mode, persists):
        t = cm7_target(lambda addr: 0)
        t._session = mock.Mock()
        t._session.options.get.side_effect = lambda name: connect_mode if name == 'connect_mode' else None
        t.ap3 = mock.Mock()
        t.ap3.read32.return_value = 0
        t._discoverer = mock.Mock()
        t.dp.aps = {2: t.ap2}
        t._wait_m7_started = mock.Mock()
        t._read_connect_dhcsr = mock.Mock(return_value=LOCKED)
        t._wait_m7_out_of_reset = mock.Mock(return_value=True)
        t._m7_lockup_persists = mock.Mock(return_value=persists)
        with mock.patch.object(imx95.AccessPort, 'create', return_value=t.ap3):
            if persists:
                with pytest.raises(TargetError, match="pyocd reset -t mimx95_cm33 -m hw"):
                    t.power_up_m7mix()
            else:
                t.power_up_m7mix()
        assert t.ap2.write32.called is not persists  # not even the GPC write
        t.ap2.write_memory_block32.assert_not_called()

    @pytest.mark.parametrize("at_connect, keep_halted", [
        (CortexM.S_HALT | CortexM.C_HALT | CortexM.C_DEBUGEN, True),  # left halted by an interrupted flash
        (0x01050000, False),  # running; only this connect halts it
        (None, False),  # DHCSR unreadable at connect
    ])
    def test_core_found_halted_stays_halted(self, at_connect, keep_halted):
        t = cm7_target(lambda addr: 0)
        t._session = mock.Mock()
        t.ap3 = mock.Mock()
        t._discoverer = mock.Mock()
        t.dp.aps = {2: t.ap2}
        t._wait_m7_started = mock.Mock()
        t._read_connect_dhcsr = mock.Mock(return_value=at_connect)
        t._wait_m7_out_of_reset = mock.Mock(return_value=False)
        with mock.patch.object(imx95.AccessPort, 'create', return_value=t.ap3):
            t.power_up_m7mix()
        assert t.keep_halted is keep_halted

    def test_core_that_stays_in_reset_is_an_error(self):
        clock = FakeClock()
        t = cm7_target(lambda addr: CortexM.S_RESET_ST)
        with mock.patch.object(imx95, 'time', clock):
            with pytest.raises(TargetError, match="did not come out of reset"):
                t._wait_m7_out_of_reset()
        t.ap2.write32.assert_not_called()


class TestCm7Disconnect:
    @pytest.mark.parametrize("dhcsr", [CortexM.S_RESET_ST, CortexM.S_LOCKUP, LOCKED])
    def test_nothing_written_to_a_core_in_reset_or_lockup(self, core, dhcsr):
        core.regs[CortexM.DHCSR] = dhcsr
        with mock.patch.object(CortexM, 'disconnect') as base:
            core.disconnect()
        base.assert_not_called()
        core.write32.assert_not_called()

    def test_resume_is_the_last_write(self, core):
        core.regs[CortexM.DHCSR] = CortexM.S_HALT | CortexM.C_HALT | CortexM.C_DEBUGEN
        core.regs[CortexM.DEMCR] = CortexM.DEMCR_TRCENA | CortexM.DEMCR_VC_HARDERR
        core.stop_debug_core_hook = mock.Mock(return_value=None)
        core.clear_debug_cause_bits = mock.Mock()
        core.flush = mock.Mock()
        with mock.patch.object(CortexM, 'disconnect') as base:
            core.disconnect()
        base.assert_called_once_with(False)  # breakpoints and watchpoints removed, core not resumed
        # DBGKEY alone clears C_DEBUGEN and C_HALT: the resume and the end of debug in one write.
        assert core.write32.call_args_list == [mock.call(CortexM.DEMCR, 0),
                                               mock.call(CortexM.DHCSR, CortexM.DBGKEY)]
        core.flush.assert_called_once()

    @pytest.mark.parametrize("keep_halted, state, operation, resume", [
        (False, Target.State.HALTED, None, True),
        (True, Target.State.HALTED, None, False),
        (True, Target.State.RUNNING, None, True),  # resumed by a debugger since, gdb "continue" after "load"
        (True, Target.State.RUNNING, Flash.Operation.PROGRAM, False),  # algo still running after an interrupt
        (True, AssertionError(), None, False),  # probe unusable after an interrupt in a transfer
    ])
    def test_target_keeps_an_unfinished_restart_halted(self, keep_halted, state, operation, resume):
        t = imx95.MIMX95_CM7_MX25UM.__new__(imx95.MIMX95_CM7_MX25UM)
        t._session = mock.Mock()
        t._session.context_state.current_flash_algo = mock.Mock(_active_operation=operation) if operation else None
        t.keep_halted = keep_halted
        t.get_state = mock.Mock(side_effect=[state])
        with mock.patch.object(imx95.CoreSightTarget, 'disconnect') as base:
            t.disconnect()
        base.assert_called_once_with(resume)

    def test_no_resume_writes_nothing_more(self, core):
        with mock.patch.object(CortexM, 'disconnect') as base:
            core.disconnect(False)
        base.assert_called_once_with(False)
        core.read32.assert_not_called()
        core.write32.assert_not_called()


def test_cm33_uses_only_its_own_ap():
    t = imx95.MIMX95_CM33.__new__(imx95.MIMX95_CM33)
    t.dp = mock.Mock(valid_aps=None)
    t.find_aps()
    assert t.dp.valid_aps == [3]
    assert not t.dp.read_ap.called


def test_ap2_is_the_core_ap():
    # Discovery creates AP2 again after power_up_m7mix; the target must use the core's AP object,
    # the one whose CSW cache the DP updates.
    t = imx95.MIMX95_CM7_MX25UM.__new__(imx95.MIMX95_CM7_MX25UM)
    t._session = mock.Mock()
    t.ap2 = mock.Mock(name="ap2 from power_up_m7mix")
    t.memory_map = t.memoryMap
    t.dp = mock.Mock()
    t.dp.aps = {2: mock.Mock(name="ap2 from discovery")}
    t.add_core = mock.Mock()
    with mock.patch.object(imx95, 'CM7Core'):
        t.create_cores()
    assert t.ap2 is t.dp.aps[2]

class TestCm7DmaStop:
    def test_stop_clears_erq_waits_and_clears_status(self, core):
        run, idle, done = 0x42010000, 0x42018000, 0x44010000
        core.regs.update({run: imx95.EDMA_CH_CSR_ERQ | imx95.EDMA_CH_CSR_ACTIVE | 0x4, idle: 0,
                done: imx95.EDMA_CH_CSR_DONE})
        writes = []
        def write32(addr, value):
            writes.append((addr, value))
            if addr == run:  # hardware: clearing ERQ lets the channel finish
                value &= ~imx95.EDMA_CH_CSR_ACTIVE
            value &= ~imx95.EDMA_CH_CSR_DONE  # write-one-to-clear
            core.regs[addr] = value
        core.write32 = mock.Mock(side_effect=write32)
        core._stop_dma([run, idle, done])
        addr, value = writes[0]  # ERQ cleared, other bits kept, DONE not written
        assert addr == run and value & 0x4 and not value & (imx95.EDMA_CH_CSR_ERQ | imx95.EDMA_CH_CSR_DONE)
        assert core.regs[run] == 0x4 and core.regs[done] == 0
        assert (done, imx95.EDMA_CH_CSR_DONE) in writes
        assert all((ch + imx95.EDMA_CH_INT, imx95.EDMA_CH_INT_INT) in writes for ch in (run, idle, done))

    def test_restart_stops_dma_when_enabled(self, core):
        core._session.options.get.side_effect = lambda name: name == "imx95.stop_dma"
        core._session.target.m7_dma_channels.return_value = [0x42010000]
        core._stop_dma = mock.Mock()
        core._perform_emulated_reset()
        core._stop_dma.assert_called_once_with([0x42010000])

    def test_owned_channels_are_the_readable_pages(self):
        owned = {imx95.EDMA2_CH0 + n * imx95.EDMA2_CH_STEP for n in range(30, 60)}
        owned |= {imx95.EDMA3_CH0 + n * imx95.EDMA3_CH_STEP for n in range(32)}
        def read32(addr):
            if addr not in owned:
                raise TransferError("TRDC denied")
            return 0
        t = cm7_target(read32)
        t._dma_channels = None
        assert set(t.m7_dma_channels()) == owned
        assert t.ap2.read32.call_count == 32 + 32  # one read per eDMA2 pair, one per eDMA3 channel
        t.m7_dma_channels()
        assert t.ap2.read32.call_count == 64  # found once per session


@pytest.mark.parametrize("algo", [imx95.FLASH_ALGO_MX25UM])
def test_algo_has_no_chip_erase(algo):
    assert 'pc_eraseAll' not in algo
    assert not Flash(mock.Mock(), algo).is_erase_all_supported
class TestCm7FlashAlgoLayout:
    algo = imx95.FLASH_ALGO_MX25UM

    def test_buffers_analyzer_and_algo_do_not_overlap(self):
        size = self.algo['page_size']
        spans = [(self.algo['load_address'], self.algo['begin_stack']),  # code and stack
                 (self.algo['analyzer_address'], self.algo['analyzer_address'] + 0x600)]
        spans += [(b, b + size) for b in self.algo['page_buffers']]
        spans.sort()
        assert all(a_end <= b_start for (_, a_end), (b_start, _) in zip(spans, spans[1:]))

    @pytest.mark.parametrize("target", [imx95.MIMX95_CM7_MX25UM, imx95.MIMX95_CM33_MX25UM])
    def test_region_page_size_matches_algo(self, target):
        region = target.memoryMap.get_first_matching_region(name="flexspi")
        assert region.algo is self.algo
        assert (region.start, region.length) == (self.algo['flash_start'], self.algo['flash_size'])  # 64 MiB NOR
        assert region.page_size == self.algo['page_size']
        assert region.page_size % region.sector_size == 0 and region.page_size % 0x100 == 0

    def test_analyzer_entries_fit_for_whole_window(self):
        f = Flash(mock.Mock(), self.algo)
        size = self.algo['page_size']
        pages = [(0x28000000, size), (0x28020000, size), (0x2C000000 - size, size)]
        f.target.read_memory_block32.side_effect = lambda addr, n: [0] * n
        f._call_function_and_wait = mock.Mock(return_value=0)
        f.compute_crcs(pages)
        entries = f.target.write_memory_block32.call_args_list[-1].args[1]
        assert [((e >> 16) << (e & 0xFFFF), 1 << (e & 0xFFFF)) for e in entries] == pages
        assert all(e < (1 << 32) for e in entries)


class FakeAlgoFlash:
    """Mx25umFlash on a fake core: records algo calls by name and page buffer loads."""

    def __init__(self, algo=imx95.FLASH_ALGO_MX25UM, target=imx95.MIMX95_CM7_MX25UM, page_size=None):
        self.events = []
        t = mock.Mock()
        t.session.options.get.return_value = None
        t.write_memory_block8.side_effect = lambda addr, data: self.events.append(('load', addr, len(data)))
        t.read_memory_block8.side_effect = lambda addr, n: [0xFF] * n
        # CRC analyzer results: every page reads as erased.
        t.read_memory_block32.side_effect = lambda addr, n: [zlib.crc32(b'\xff' * self.flash.region.page_size)] * n
        self.flash = f = imx95.Mx25umFlash(t, algo)
        f.region = target.memoryMap.get_first_matching_region(name="flexspi")
        if page_size:
            f.region = FlashRegion(start=f.region.start, length=f.region.length, blocksize=f.region.blocksize,
                                   page_size=page_size, algo=algo, flash_class=imx95.Mx25umFlash)
        f.prepare_target = mock.Mock()
        names = {algo[k]: k[3:] for k in algo if k.startswith('pc_')}
        names[algo['analyzer_address']] = 'analyzer'

        def call(pc, r0=None, r1=None, r2=None, r3=None, init=False):
            name = names[pc]
            self.events.append(('init', r2) if name == 'init' else (name, r0) if r0 is not None else (name,))
        f._call_function = call
        f._call_function_and_wait = lambda *a, **k: call(*a, **{x: y for x, y in k.items() if x != 'timeout'}) or 0
        f.wait_for_completion = lambda timeout=None: self.events.append(('wait',)) or 0

    def write(self, addr, data, smart_flash=False):
        fb = self.flash.get_flash_builder()
        fb.add_data(addr, data)
        fb.erase(smart_flash=smart_flash)
        fb.program(smart_flash=smart_flash)
        return self.events


def test_read_setup_restored_after_each_pass():
    events = FakeAlgoFlash().write(0x28020000, bytes(0x4000))
    inits = [e for e in events if e[0] == 'init']
    programs = [i for i, e in enumerate(events) if e[0] == 'program_page']
    assert inits[-1] == ('init', Flash.Operation.VERIFY)
    assert events.index(('init', Flash.Operation.VERIFY), programs[-1]) > programs[-1]


@pytest.mark.parametrize("error", [FlashProgramFailure("program failed"), KeyboardInterrupt()])
def test_failed_program_says_the_image_is_incomplete(error, caplog):
    fake = FakeAlgoFlash()
    fake.flash.wait_for_completion = mock.Mock(side_effect=[0, error])
    with pytest.raises(type(error)):
        fake.write(0x28020000, bytes(0x8000))
    assert "programming did not complete (%r): the image in flash is incomplete" % error in caplog.text
    # No cleanup goes to the probe: after an interrupt it may not work.
    assert ('init', Flash.Operation.VERIFY) not in fake.events
    assert fake.flash.target.halt.call_count == 1  # by the algo init only


@pytest.mark.parametrize("page_size", [None, 0x100])
def test_erase_overlaps_download_and_precedes_program(page_size):
    fake = FakeAlgoFlash(page_size=page_size)
    base, size = 0x28020000, 0x9000  # ends inside a page and a sector
    events = fake.write(base, bytes(range(256)) * (size // 256))
    page, bufs = fake.flash.region.page_size, fake.flash.page_buffers
    unit = max(page, 0x1000)
    end = base + -(-size // unit) * unit
    first_erase = next(i for i, e in enumerate(events) if e[0] == 'erase_sector')
    assert events[first_erase - 1] == ('init', Flash.Operation.PROGRAM)
    assert ('init', Flash.Operation.ERASE) not in events
    assert [e[1] for e in events if e[0] == 'erase_sector'] == list(range(base, end, 0x1000))
    erased, programmed, loaded = set(), [], dict.fromkeys(bufs, 0)
    for i, e in enumerate(events):
        if e[0] == 'erase_sector':
            assert events[i + 1][0] == 'load' and events[i + 2] == ('wait',)  # download while erasing
            erased.add(e[1])
        elif e[0] == 'load':
            loaded[max(b for b in bufs if b <= e[1])] += e[2]
        elif e[0] == 'program_page':
            assert e[1] & ~0xFFF in erased
            full = [b for b in bufs if loaded[b] >= page]
            assert full  # the whole page is in a buffer before the program starts
            loaded[full[0]] = 0
            programmed.append(e[1])
    assert programmed == list(range(base, end, page))
    # The read setup is restored after the last program.
    assert events[-4:] == [('wait',), ('unInit', Flash.Operation.PROGRAM),
                           ('init', Flash.Operation.VERIFY), ('unInit', Flash.Operation.VERIFY)]


def test_smart_flash_skips_unchanged_pages():
    # The fake flash reads 0xFF: the first page matches and is neither erased nor programmed.
    events = FakeAlgoFlash().write(0x28020000, b'\xff' * 0x4000 + b'\x00' * 0x4000, smart_flash=True)
    assert [e[1] for e in events if e[0] == 'erase_sector'] == list(range(0x28024000, 0x28028000, 0x1000))
    assert [e[1] for e in events if e[0] == 'program_page'] == [0x28024000]
