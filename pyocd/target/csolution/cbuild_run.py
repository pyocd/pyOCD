# pyOCD debugger
# Copyright (c) 2025-2026 Arm Limited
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

from __future__ import annotations

import logging
import yaml
import os

from pathlib import Path
from copy import deepcopy
from dataclasses import dataclass
from typing import (cast, Optional, Set, Dict, List, Tuple, Any, Literal, TYPE_CHECKING)

from ..pack.flash_algo import PackFlashAlgo
from ..pack.cmsis_pack import get_cmsis_pack_root
from ...flash.flash_dsq import FlashDebugSequence
from .. import (normalise_target_type_name, TARGET)
from ...coresight.coresight_target import CoreSightTarget
from ...coresight.ap import (APAddressBase, APv1Address, APv2Address)
from ...core import exceptions
from ...core.core_target import CoreProductNameSource
from ...core.target import Target
from ...core.memory_map import (MemoryMap, MemoryType, MEMORY_TYPE_CLASS_MAP)
from ...coresight.cortex_m import CortexM
from ...probe.debug_probe import DebugProbe
from ...debug.svd.loader import SVDFile
from ...utility.cmdline import convert_reset_type
from ...debug.sequences.scope import Scope
from ...debug.sequences.delegates import DebugSequenceDelegate, TraceSetup
from ...debug.sequences.functions import DebugSequenceCommonFunctions
from ...debug.sequences.sequences import (Block, DebugSequence, DebugSequenceExecutionContext, DebugSequenceMessageError)
from ...debug.sequences.default_sequences import (DefaultDebugSequences, _YAMLSequenceParser)

if TYPE_CHECKING:
    from ...core.session import Session
    from ...core.core_target import CoreTarget
    from ...utility.sequencer import CallSequence
    from ...commands.execution_context import CommandSet
    from ...debug.sequences.sequences import FlashSequenceParams

LOG = logging.getLogger(__name__)

class CbuildRunError(exceptions.Error):
    """Custom exception for errors encountered during processing of .cbuild-run.yml"""
    pass

@dataclass
class ProcessorInfo:
    """@brief Descriptor for a processor defined in a DFP."""
    ## The Pname attribute, or Dcore if not Pname was provided.
    name: str = "Unknown"
    ## PE unit number within an MPCore. For single cores this will be 0.
    unit: int = 0
    ## Total number of cores in an MPCore.
    total_units: int = 1
    ## Address of AP through which the PE can be accessed.
    ap_address: APAddressBase = APv1Address(-1)
    ## Base address of the PE's memory mapped debug registers. Not used and 0 for M-profile.
    address: int = 0
    ## SVD file path relative to the pack.
    svd_path: Optional[str] = None
    ## Default reset sequence name.
    default_reset_sequence: str = "ResetSystem"
    ## Generated processor type from system-resources, not the debug topology pname.
    dcore: Optional[str] = None


class CbuildRunTargetMethods:
    """@brief Namespace of static methods to dynamically configure CoreSight targets.

    These methods are used to generate and initialize runtime targets from a .cbuild-run.yml file,
    including memory mapping, core reset configuration, and processor name updates.
    """
    @staticmethod
    def _cbuild_target_init(self, session: "Session") -> None:
        """@brief Initializes a target dynamically based on a parsed .cbuild-run.yml description.

        Sets memory maps, SVD files, and debug sequence delegates.
        """
        super(self.__class__, self).__init__(session, self._cbuild_device.memory_map)
        self.vendor = self._cbuild_device.vendor
        self.part_number = self._cbuild_device.target
        if session.command not in ('load', 'erase', 'reset'):
            # SVD file is not required for load/erase/reset commands
            _svd = self._cbuild_device.svd
            self._svd_location = SVDFile(filename=_svd) if _svd else None
        self.debug_sequence_delegate = CbuildRunDebugSequenceDelegate(self, self._cbuild_device)

    @staticmethod
    def _cbuild_target_create_init_sequence(_self) -> CallSequence:
        """@brief Creates an initialization call sequence for runtime-configured targets.

        Extends the standard discovery sequence to configure processor names
        and reset behavior after core discovery.
        """
        seq = super(_self.__class__, _self).create_init_sequence()
        seq.wrap_task('discovery',
            lambda seq: seq.insert_after('create_cores',
                            ('update_processor_name', _self.update_processor_name),
                            ('configure_core_reset', _self.configure_core_reset)
                            )
            )
        return seq

    @staticmethod
    def _cbuild_target_update_processor_name(_self) -> None:
        """@brief Updates processor names post-discovery based on Access Port (AP) addresses.

        Maps discovered cores to known processors to ensure consistent naming.
        """
        ap_to_proc = {proc.ap_address: proc for proc in _self._cbuild_device.processors_map.values()}
        info_logging_enabled = LOG.isEnabledFor(logging.INFO)

        for core in _self.cores.values():
            if core.node_name in ('Unknown', None):
                core.node_name = core.name

            proc = ap_to_proc.get(core.ap.address)
            if proc is not None and 'Unknown' in proc.name:
                # Remove old processor entry with 'Unknown' name
                _self._cbuild_device.processors_map.pop(proc.name, None)
                # Update processor name
                proc.name = core.name
                # Insert new processor entry with correct name
                _self._cbuild_device.processors_map[core.name] = proc

            if info_logging_enabled:
                core_info = f"core {core.core_number}: {core.name} r{core.cpu_revision}p{core.cpu_patch}"
                if core.node_name != core.name:
                    core_info += f", pname: {core.node_name}"
                LOG.info(core_info)

    @staticmethod
    def _cbuild_target_configure_core_reset(_self) -> None:
        """@brief Configures default reset types for each core, based on .cbuild-run.yml."""
        reset_configuration = _self._cbuild_device.debugger.get('reset', [])
        if not reset_configuration:
            # No reset configuration provided.
            return None

        for core in _self.cores.values():
            if any('pname' in r for r in reset_configuration):
                reset = next((r['type'] for r in reset_configuration if r.get('pname') == core.node_name), None)
            else:
                reset = next((r['type'] for r in reset_configuration), None)
            if reset is not None:
                reset_type = convert_reset_type(reset)
                if reset_type is not None:
                    core.default_reset_type = reset_type
        return None

    @staticmethod
    def _cbuild_target_add_core(_self, core: CoreTarget) -> None:
        """@brief Override to set node name of added core to its pname."""
        proc = _self._cbuild_device.processors_ap_map.get(cast(CortexM, core).ap.address)
        if proc is not None:
            core.node_name = proc.name
            matches = [p for p in _self._cbuild_device.processors_map.values()
                        if p.ap_address == cast(CortexM, core).ap.address]
            if len(matches) == 1:
                source = CoreProductNameSource('cbuild-run', _self._cbuild_device._cbuild_run_path,
                        _self._cbuild_device.part_number, _self._cbuild_device._data.get('device-pack'))
                core.set_product_name(matches[0].dcore, source)
            CoreSightTarget.add_core(_self, core)
        else:
            LOG.info("Skipping core not described in debug topology")

    @staticmethod
    def _cbuild_target_get_output(_self, load: str = "image") -> Dict[str, Tuple[str, Optional[int], Optional[str]]]:
        FILE_TYPE: Dict[str, Set[str]] = {
            "image": {'elf', 'hex', 'bin'},
            "symbol": {'elf'}
        }

        output = {}
        supported_files = FILE_TYPE.get(load)
        if supported_files is None:
            return output

        for f in _self._cbuild_device.output:
            if load not in f.get('load', '') or f.get('type') not in supported_files:
                continue

            filename = f['file']
            file_type = f['type']
            load_offset = f.get('load-offset')
            pname = f.get('pname')
            output[filename] = (file_type, load_offset, pname)

            if LOG.isEnabledFor(logging.DEBUG):
                log_message = filename
                if load_offset is not None:
                    log_message += f" @ {load_offset:#010x}"
                if pname is not None:
                    log_message += f" ({pname})"
                LOG.debug("%s file: %s", load.capitalize(), log_message)

        return output

    @staticmethod
    def _cbuild_target_add_target_command_groups(_self, command_set: CommandSet):
        """@brief Add pack related commands to the command set."""
        command_set.add_command_group('pack-target')

class CbuildRun:
    """@brief Parser for the .cbuild-run.yml file (CSolution Run and Debug Management)."""
    def __init__(self, yml_path: str) -> None:
        """@brief Reads a .cbuild-run.yml file and validates its content."""
        self._data: Dict[str, Any] = {}
        self._cbuild_name: str = ""
        self._device: Optional[str] = None
        self._vendor: Optional[str] = None
        self._vars: Optional[Dict[str, str]] = None
        self._sequences: Optional[List[dict]] = None
        self._debugger: Optional[Dict[str, Any]] = None
        self._trace_config: Optional[TraceConfig] = None
        self._debug_topology: Optional[Dict[str, Any]] = None
        self._memory_map: Optional[MemoryMap] = None
        self._programming: Optional[List[dict]] = None
        self._flashinfo: Optional[List[dict]] = None
        self._valid_dps: List[int] = []
        self._apids: Dict[int, APAddressBase] = {}
        self._uses_apv2: bool = False
        self._built_apid_map: bool = False
        self._processors_map: Dict[str, ProcessorInfo] = {}
        self._processors_ap_map: Dict[APAddressBase, ProcessorInfo] = {}
        self._sorted_processors: List[ProcessorInfo] = []
        self._use_default_memory_map: bool = True
        self._system_resources: Optional[Dict[str, list]] = None
        self._system_descriptions: Optional[List[dict]] = None

        try:
            # Convert to Path object early and resolve to absolute path
            yml_file_path = Path(yml_path).resolve()
            self._cbuild_run_path = str(yml_file_path)
            self._base_path = yml_file_path.parent  # Store base path for later use
            LOG.debug("cbuild-run base path: '%s'", self._base_path)

            with yml_file_path.open('r') as yml_file:
                yml_data = yaml.safe_load(yml_file)
            if 'cbuild-run' in yml_data:
                self._data = yml_data['cbuild-run']
                self._cbuild_name = yml_file_path.stem.split('.cbuild-run')[0]
                # Ensure CMSIS_PACK_ROOT is set
                self._cmsis_pack_root()
            else:
                raise CbuildRunError(f"Invalid header in .cbuild-run.yml file '{yml_file_path}'")
        except OSError as err:
            if yml_path == "":
                raise CbuildRunError("Cannot access .cbuild-run.yml file: no path provided")
            else:
                raise CbuildRunError(f"Cannot access .cbuild-run.yml file '{yml_path}': {err.strerror}") from err

    def _cmsis_pack_root(self) -> None:
        """@brief Export the default CMSIS-Pack root if the variable is unset."""
        if 'CMSIS_PACK_ROOT' in os.environ:
            return

        try:
            cmsis_pack_root = get_cmsis_pack_root()
        except ValueError as err:
            raise CbuildRunError(str(err)) from err

        os.environ['CMSIS_PACK_ROOT'] = str(cmsis_pack_root)
        LOG.debug("CMSIS_PACK_ROOT set to: '%s'", os.environ['CMSIS_PACK_ROOT'])

    def _check_path(self, file_path: Path, required: bool = False) -> Path:
        """@brief Checks if the required files are accessible and verifies pack installation if needed."""

        def _normalize_path(path: str) -> Path:
            # Expand environment variables first, then check if absolute
            path = Path(os.path.expandvars(path)).expanduser()
            if not path.is_absolute():
                path = self._base_path / path
            path = path.resolve()
            return path

        def _is_under(parent: Path, child: Path) -> bool:
            # Can be replaced with child.is_relative_to(parent) in Python 3.9+
            try:
                child.relative_to(parent)
                return True
            except ValueError:
                return False

        file_path = _normalize_path(str(file_path))
        # If the file exists, we don't need to do any further checks
        if file_path.is_file():
            return file_path

        # Select appropriate logging level and error message based on whether the file is required
        if required:
            log = LOG.error
            err = f"File '{file_path}' is required but not found"
        else:
            log = LOG.warning
            err = f"File '{file_path}' not found"

        required_packs = (
            (self._data.get('device-pack'), self._data.get('device-pack-path')),
            (self._data.get('board-pack'), self._data.get('board-pack-path'))
        )
        # Verify pack installation only if the file is located within a required pack.
        for pack, pack_path in required_packs:
            if pack is None or pack_path is None:
                continue
            pack_path = _normalize_path(str(pack_path))
            if _is_under(pack_path, file_path):
                if not pack_path.exists():
                    log("Pack '%s' is required but not installed. "
                        "Install with: cpackget add %s", pack, pack)
                else:
                    log("Installed pack '%s' is corrupted or incomplete. "
                        "Reinstall with: cpackget add -F %s", pack, pack)
                # We've found the relevant pack, no need to check further
                break

        raise CbuildRunError(err)

    @property
    def target(self) -> str:
        """@brief Target identifier string.

        Read `device` field from .cbuild-run.yml file, without 'vendor'.
        """
        if self._device is None:
            device = self._data.get('device', '')
            self._device = device.split('::')[1] if '::' in device else device
        return self._device

    @property
    def part_number(self) -> str:
        return self.target

    @property
    def vendor(self) -> str:
        """@brief Vendor identifier string.

        Read 'vendor' part of `device` field from .cbuild-run.yml file.
        """
        if self._vendor is None:
            device = self._data.get('device', '')
            self._vendor = device.split('::')[0] if '::' in device else ''
            LOG.debug("Vendor: %s", self._vendor)
        return self._vendor

    @property
    def families(self) -> List[str]:
        """@brief List of target device families.

        Currently unsupported in cbuild-run. Returns an empty list.
        """
        return []

    @property
    def memory_map(self) -> MemoryMap:
        """@brief Returns the parsed memory map for the device.

        Memory regions are constructed by merging default maps with user-defined regions,
        and flash algorithms are applied where appropriate.
        """
        if self._memory_map is None:
            self._build_memory_map()
        return self._memory_map

    @property
    def proj_path(self) -> str:
        """@brief Path to the project directory, including trailing slash."""
        return str(Path(self.proj_path_name).parent)

    @property
    def proj_path_name(self) -> str:
        """@brief Csolution file path."""
        solution = self._data.get('solution')
        if solution is not None:
            # Expand environment variables first, then resolve relative to base_path
            proj_path = Path(os.path.expandvars(solution)).expanduser()
            if not proj_path.is_absolute():
                proj_path = self._base_path / proj_path
            proj_path = proj_path.resolve()
            # Return the solution file name
            return str(proj_path)
        else:
            return ''

    @property
    def pack_path(self) -> str:
        # Returns device-pack-path if specified, otherwise an empty string.
        return self._data.get('device-pack-path', '')

    @property
    def solution_set(self) -> str:
        """@brief Combined name of the <solution>+<target-type>@<target-set>."""
        target_set = self._data.get('target-set')
        if target_set in (None, '<default>'):
            return self._cbuild_name
        return f"{self._cbuild_name}@{target_set}"

    @property
    def svd(self) -> Optional[str]:
        """@brief Path to the SVD file for the target device."""
        #TODO handle multicore devices
        try:
            for desc in self.system_descriptions:
                if desc['type'] == 'svd':
                    svd_path = self._check_path(Path(desc['file']))
                    LOG.debug("SVD path: %s", svd_path)
                    return str(svd_path)
        except CbuildRunError as err:
            LOG.warning("SVD file error: %s", err)
        except (KeyError, IndexError):
            LOG.warning("Could not locate SVD in cbuild-run system-descriptions.")
        return None

    @property
    def output(self) -> List[dict]:
        """@brief List of output files generated by the build process, with metadata."""
        _output = self._data.get('output', [])
        for f in _output:
            file = Path(os.path.expandvars(f['file'])).expanduser()
            if not file.is_absolute():
                file = self._base_path / file
            f['file'] = str(file.resolve())
        return _output

    @property
    def debug_sequences(self) -> List[dict]:
        """@brief Debug sequences node."""
        if self._sequences is None:
            self._sequences = self._data.get('debug-sequences', [])
            LOG.debug("Read %d debug sequences", len(self._sequences))
        return self._sequences

    @property
    def debug_vars(self) -> Dict[str, str]:
        """@brief Debug variables."""
        if self._vars is None:
            self._vars = self._data.get('debug-vars', {})
            LOG.debug("Read debug variables")
        return self._vars

    @property
    def trace_setup(self) -> TraceSetup:
        """@brief Debug sequence configuration."""
        conf = self._data.get('debug-sequences-conf') or {}
        value = conf.get('trace-setup', TraceSetup.LEGACY.value)
        try:
            return TraceSetup(value)
        except ValueError:
            LOG.warning("Invalid trace-setup value '%s' in debug-sequences-conf; using '%s'", value, TraceSetup.LEGACY.value)
            return TraceSetup.LEGACY

    @property
    def valid_dps(self) -> List[int]:
        """@brief List of valid debug ports."""
        if not self._valid_dps:
            self._build_aps_map()
        return self._valid_dps

    @property
    def uses_apid(self) -> bool:
        """@brief Accessport V2 apid is used."""
        if not self._built_apid_map:
            self._build_aps_map()
        return self._uses_apv2

    @property
    def apid_map(self) -> Dict[int, APAddressBase]:
        """@brief Map of apid and AP address objects."""
        if not self._built_apid_map:
            self._build_aps_map()
        return self._apids

    @property
    def processors_map(self) -> Dict[str, ProcessorInfo]:
        """@brief Map of processor names and processor info objects."""
        if not self._processors_map:
            self._build_aps_map()
        return self._processors_map

    @property
    def processors_ap_map(self) -> Dict[APAddressBase, ProcessorInfo]:
        """@brief Map of AP address objects and processor info objects."""
        if not self._processors_ap_map:
            self._processors_ap_map = {
                proc.ap_address: proc
                for proc in self.processors_map.values()
            }
        return self._processors_ap_map

    @property
    def sorted_processors(self) -> List[ProcessorInfo]:
        """@brief List of processors sorted by AP address."""
        if not self._sorted_processors:
            self._sorted_processors = sorted(self.processors_ap_map.values(), key=lambda p: p.ap_address.address)
        return self._sorted_processors

    @property
    def programming(self) -> List[dict]:
        """@brief Programming section of cbuild-run."""
        if self._programming is None:
            self._programming = self._data.get('programming', [])
            LOG.debug("Read %d programming algorithms", len(self._programming))
        return self._programming

    @property
    def flashinfo(self) -> List[dict]:
        """@brief Flash info section of cbuild-run."""
        if self._flashinfo is None:
            self._flashinfo = self._data.get('flash-info', [])
            LOG.debug("Read %d flash info entries", len(self._flashinfo))
        return self._flashinfo

    @property
    def debugger(self) -> Dict[str, Any]:
        """@brief Debugger section of cbuild-run."""
        if self._debugger is None:
            _debugger = self._data.get('debugger') or {}
            LOG.debug("Read debugger configuration: %s", _debugger)
            if 'stdio' in _debugger and 'telnet' in _debugger:
                LOG.warning("Both 'stdio' and 'telnet' sections found in debugger configuration. "
                            "Using 'stdio' section and ignoring 'telnet'.")
            self._debugger = _debugger
        return self._debugger

    @property
    def debugger_clock(self) -> Optional[int]:
        """@brief Debugger clock frequency in Hz."""
        _debugger_clock = self.debugger.get('clock')
        if _debugger_clock is not None:
            LOG.debug("Debugger clock frequency: %s Hz", _debugger_clock)
        return _debugger_clock

    @property
    def debugger_protocol(self) -> Optional[str]:
        """@brief Debugger protocol."""
        _debugger_protocol = self.debugger.get('protocol')
        if _debugger_protocol is not None:
            LOG.debug("Debugger protocol: %s", _debugger_protocol)
        return _debugger_protocol

    @property
    def system_resources(self) -> Dict[str, list]:
        """@brief System Resources section of cbuild-run."""
        if self._system_resources is None:
            self._system_resources = self._data.get('system-resources', {})
            LOG.debug("Read system resources")
        return self._system_resources

    @property
    def system_descriptions(self) -> List[dict]:
        """@brief System Descriptions section of cbuild-run."""
        if self._system_descriptions is None:
            self._system_descriptions = self._data.get('system-descriptions', [])
            LOG.debug("Read system description files")
        return self._system_descriptions

    @property
    def debug_topology(self) -> Dict[str, Any]:
        """@brief Debug Topology section of cbuild-run."""
        if self._debug_topology is None:
            self._debug_topology = self._data.get('debug-topology', {})
            LOG.debug("Read debug topology")
        return self._debug_topology

    @property
    def swj_enable(self) -> bool:
        """@brief SWJ (Serial Wire JTAG) enable flag from debug topology."""
        return self.debug_topology.get('swj', True)

    @property
    def dormant(self) -> bool:
        """@brief Dormant mode enable flag from debug topology."""
        return self.debug_topology.get('dormant', False)

    @property
    def primary_core(self) -> Optional[int]:
        """@brief Primary core number from debugger settings."""
        start_pname = self.debugger.get('start-pname')
        if start_pname is not None:
            return next((i for i, proc_info in enumerate(self.sorted_processors)
                        if proc_info.name == start_pname), None)
        return None

    @property
    def pre_load_halt(self) -> bool:
        """@brief Pre-load halt flag from debugger settings."""
        return self.debugger.get('load-setup', {}).get('halt', True)

    @property
    def pre_reset(self) -> Optional[str]:
        """@brief Pre-reset type from debugger settings."""
        reset = self.debugger.get('load-setup', {}).get('pre-reset')
        reset = 'off' if reset is False else reset # PyYAML: value 'off' maps to boolean False
        if reset not in {'off', 'hardware', 'system', 'core', None}:
            LOG.warning("Invalid pre-reset type '%s' in cbuild-run, defaulting to 'reset_type'", reset)
            reset = None
        return reset

    @property
    def post_reset(self) -> Optional[str]:
        """@brief Post-reset type from debugger settings."""
        reset = self.debugger.get('load-setup', {}).get('post-reset', 'hardware')
        reset = 'off' if reset is False else reset # PyYAML: value 'off' maps to boolean False
        if reset not in {'off', 'hardware', 'system', 'core'}:
            LOG.warning("Invalid post-reset type '%s' in cbuild-run, defaulting to 'hardware'", reset)
            reset = 'hardware'
        # Check if ResetHardware is supported for the target, if not default to pin reset
        if reset == 'hardware' and not any(elem.get('name') == 'ResetHardware' for elem in self.debug_sequences):
            reset = 'n_srst'
        return reset

    @property
    def connect_mode(self) -> str:
        """@brief Connection mode from debugger section."""
        connect = self.debugger.get('connect', 'attach')
        if connect not in {'pre-reset', 'under-reset', 'halt', 'attach'}:
            LOG.warning("Invalid connect mode '%s' in cbuild-run, defaulting to 'attach'", connect)
            connect = 'attach'
        return connect

    @property
    def gdbserver_port(self) -> Optional[Tuple]:
        """@brief GDB server port assignments from debugger section.
            The method will not be called frequently, so performance is not critical.
        """
        return self._get_server_port('gdbserver')

    @property
    def stdio_port(self) -> Optional[Tuple]:
        """@brief STDIO server port assignments from debugger section.
            The method will not be called frequently, so performance is not critical.
        """
        server_type = 'stdio' if 'stdio' in self.debugger else 'telnet'
        return self._get_server_port(server_type)

    @property
    def stdio_mode(self) -> Tuple:
        """@brief STDIO mode assignments from debugger section.
            The method will not be called frequently, so performance is not critical.
        """
        SUPPORTED_MODES = {'off', 'server', 'file', 'console'}
        MODE_ALIASES = {False: 'off', 'monitor': 'server'}
        # Get STDIO configuration from debugger section
        stdio_config = self._get_stdio_config()
        valid_config = any('mode' in s for s in stdio_config)
        # Determine global mode if specified, default to 'off' otherwise
        global_mode = next((s.get('mode') for s in stdio_config if 'pname' not in s), 'off')
        global_mode = MODE_ALIASES.get(global_mode, global_mode)
        # Build list of STDIO modes for each core
        stdio_mode = []
        for core in self.sorted_processors:
            mode = next((s.get('mode') for s in stdio_config if s.get('pname') == core.name), global_mode)
            mode = MODE_ALIASES.get(mode, mode)
            if mode not in SUPPORTED_MODES:
                if valid_config:
                    LOG.warning("Invalid STDIO mode '%s' for core '%s' in cbuild-run, defaulting to '%s'",
                            mode, core.name, global_mode)
                mode = global_mode
            stdio_mode.append(mode)

        return tuple(stdio_mode)

    def _resolve_path(self, file_path: str) -> str:
        """@brief Resolve a file path relative to the cbuild-run directory."""
        path = Path(os.path.expandvars(str(file_path))).expanduser()
        if not path.is_absolute():
            path = self._base_path / path
        return str(path.resolve())

    @property
    def stdio_file(self) -> Dict[str, Optional[Tuple]]:
        """@brief STDIO file path assignments from debugger section.
            The method will not be called frequently, so performance is not critical.
        """
        # Get STDIO configuration from debugger section
        stdio_config = self._get_stdio_config()
        stdio_mode = self.stdio_mode

        if not any(mode == 'file' for mode in stdio_mode):
            # No STDIO file paths needed
            return {'in': None, 'out': None}

        def _resolve_path(file_path: Optional[str], strict: bool = False) -> Optional[str]:
            if file_path is None:
                return None
            resolved_path = Path(self._resolve_path(file_path))
            # In strict mode check if the file exists
            if strict and not resolved_path.is_file():
                LOG.warning("STDIO file '%s' not found", resolved_path)

            return str(resolved_path)

        in_files = []
        out_files = []

        # Per pname configuration
        config_by_pname = {s['pname']: s for s in stdio_config if 'pname' in s}

        if config_by_pname:
            # Build config per pname
            for proc_info, mode in zip(self.sorted_processors, stdio_mode):
                if mode != 'file':
                    in_files.append(None)
                    out_files.append(None)
                    continue

                config = config_by_pname.get(proc_info.name, {})
                # Check for file-in and file-out, use defaults if not provided
                in_file = _resolve_path(config.get('file-in'), strict=True)
                if in_file is None:
                    in_file = str((self._base_path / f"{self._cbuild_name}.{proc_info.name}.in").resolve())
                in_files.append(in_file)
                out_file = _resolve_path(config.get('file-out'))
                if out_file is None:
                    out_file = str((self._base_path / f"{self._cbuild_name}.{proc_info.name}.out").resolve())
                out_files.append(out_file)
        else:
            config = next((s for s in stdio_config if s.get('mode') == 'file'), None)
            if config is not None:
                if len(self.sorted_processors) > 1:
                    LOG.warning("Ignoring invalid STDIO file configuration for multicore target in cbuild-run")
                    for proc_info, mode in zip(self.sorted_processors, stdio_mode):
                        if mode != 'file':
                            in_files.append(None)
                            out_files.append(None)
                        else:
                            in_files.append(str((self._base_path / f"{self._cbuild_name}.{proc_info.name}.in").resolve()))
                            out_files.append(str((self._base_path / f"{self._cbuild_name}.{proc_info.name}.out").resolve()))
                else:
                    in_file = _resolve_path(config.get('file-in'), strict=True)
                    if in_file is None:
                        in_file = str((self._base_path / f"{self._cbuild_name}.in").resolve())
                    in_files.append(in_file)
                    out_file = _resolve_path(config.get('file-out'))
                    if out_file is None:
                        out_file = str((self._base_path / f"{self._cbuild_name}.out").resolve())
                    out_files.append(out_file)

        return {'in': tuple(in_files) if any(in_files) else None,
                'out': tuple(out_files) if any(out_files) else None}

    @property
    def rtt(self) -> Optional[Tuple]:
        rtt = deepcopy(self.debugger.get('rtt') or [])
        for config in rtt:
            for channel in config.get('channel') or []:
                if channel.get('mode') == 'file':
                    for key in ('file-in', 'file-out'):
                        if channel.get(key):
                            channel[key] = self._resolve_path(channel[key])
        return tuple(rtt) if rtt else None

    @property
    def systemview_file(self) -> Optional[str]:
        rtt = self.debugger.get('rtt') or []
        if not rtt:
            return None
        sv = self.debugger.get('systemview') or {}
        file = sv.get('file')
        if file is None:
            # Set default systemview file name if not provided
            file = self._cbuild_run_path.split('.cbuild-run')[0] + '.SVDat'
        return self._resolve_path(file) if file else None

    @property
    def systemview_auto_start(self) -> Optional[bool]:
        rtt = self.debugger.get('rtt') or []
        if not rtt:
            return None
        sv = self.debugger.get('systemview') or {}
        return sv.get('auto-start')

    @property
    def systemview_auto_stop(self) -> Optional[bool]:
        rtt = self.debugger.get('rtt') or []
        if not rtt:
            return None
        sv = self.debugger.get('systemview') or {}
        return sv.get('auto-stop')

    @property
    def trace(self) -> "TraceConfig":
        """@brief Parsed trace configuration from the debugger and debug topology sections."""
        if self._trace_config is None:
            self._trace_config = TraceConfig(
                self.debugger,
                self.debug_topology,
                self._base_path,
                self.proj_path,
                self.solution_set,
            )
        return self._trace_config

    def populate_target(self, target: Optional[str] = None) -> None:
        """@brief Generates and populates the target defined by the .cbuild-run.yml file."""
        if target is None:
            target = normalise_target_type_name(self.target)
        elif target != normalise_target_type_name(self.target):
            return

        LOG.info("Target device: %s", self.target)
        if (primary_core := self.primary_core) is not None:
            LOG.info("start-pname: %s", self.sorted_processors[primary_core].name)

        # Check if we're overwriting an existing target.
        if target in TARGET:
            LOG.info("Internal target %s already exists, overwriting with cbuild-run target", target)

        # Generate target subclass and install it.
        tgt = type(target.capitalize(), (CoreSightTarget,), {
                    "_cbuild_device": self,
                    "__init__": CbuildRunTargetMethods._cbuild_target_init,
                    "create_init_sequence": CbuildRunTargetMethods._cbuild_target_create_init_sequence,
                    "update_processor_name": CbuildRunTargetMethods._cbuild_target_update_processor_name,
                    "configure_core_reset": CbuildRunTargetMethods._cbuild_target_configure_core_reset,
                    "add_core": CbuildRunTargetMethods._cbuild_target_add_core,
                    "get_output": CbuildRunTargetMethods._cbuild_target_get_output,
                    "add_target_command_groups": CbuildRunTargetMethods._cbuild_target_add_target_command_groups,
        })
        TARGET[target] = tgt

    def _get_stdio_config(self) -> List[dict]:
        """@brief Returns STDIO configuration from debugger section, with telnet as an alias."""
        server_type = 'stdio' if 'stdio' in self.debugger else 'telnet'
        return self.debugger.get(server_type) or []

    def _get_server_port(self, server_type: str) -> Optional[Tuple]:
        """@brief Generic method to get server port assignments from debugger section."""
        server_config = self.debugger.get(server_type, [])
        if not server_config:
            # No server configuration provided.
            return None

        ports = []
        if any('pname' in server for server in server_config):
            for proc_info in self.sorted_processors:
                ports.append(next((s.get('port') for s in server_config if s.get('pname') == proc_info.name), None))
        else:
            port = next((s.get('port') for s in server_config), None)
            if port is not None:
                if len(self.sorted_processors) > 1:
                    LOG.warning("Ignoring invalid %s port configuration for multicore target in cbuild-run", server_type)
                    return None
                ports.append(port)
            else:
                return None

        return tuple(ports)

    def _get_memory_to_process(self) -> List[dict]:
        DEFAULT_MEMORY_MAP = sorted([
            {"name": "Code",                 "access": "rx",  "start": 0x00000000, "size": 0x20000000},
            {"name": "SRAM",                 "access": "rwx", "start": 0x20000000, "size": 0x20000000},
            {"name": "Peripherals",          "access": "rwp", "start": 0x40000000, "size": 0x20000000},
            {"name": "RAM1",                 "access": "rwx", "start": 0x60000000, "size": 0x20000000},
            {"name": "RAM2",                 "access": "rwx", "start": 0x80000000, "size": 0x20000000},
            {"name": "Devices-Shareable",    "access": "rwp", "start": 0xA0000000, "size": 0x20000000},
            {"name": "Devices-NonShareable", "access": "rwp", "start": 0xC0000000, "size": 0x20000000},
            {"name": "System-Peripherals",   "access": "rwp", "start": 0xE0000000, "size": 0x20000000}
        ], key=lambda mem: mem['start'])

        def _fill_memory_gap(region: dict, start: int, end: int) -> dict:
            _memory = region.copy()
            _memory['start'] = start
            _memory['size'] = end - start
            return _memory

        # Create a copy of PDSC and user-defined memory regions from system resources
        defined_memory = deepcopy(self.system_resources.get('memory', []))
        LOG.debug("Read defined memory regions")
        # Mark memory as 'defined'
        for memory in defined_memory:
            memory['defined'] = True
        # Filter out memory regions that have alias and start at the same address ('s'/'n' access)
        alias_memory = {(m['alias'], m['start']) for m in defined_memory if 'alias' in m}
        if alias_memory:
            defined_memory = [m for m in defined_memory if (m['name'], m['start']) not in alias_memory]
        # Check if default memory map should be used
        if self._use_default_memory_map:
            # If no user-defined memory is present, use only the default memory map
            if not defined_memory:
                memory_to_process = DEFAULT_MEMORY_MAP
            else:
                memory_to_process = []
                # Sort PDSC and user-defined memory by start address
                defined_memory.sort(key=lambda mem: mem['start'])
                # Get first defined memory
                mem_iter = iter(defined_memory)
                memory = next(mem_iter, None)
                # Start from beginning of the address space
                next_memory_start = 0x00000000
                # Loop over the default memory regions
                for default_memory in DEFAULT_MEMORY_MAP:
                    default_memory_end = default_memory['start'] + default_memory['size']
                    # Search for region overlaps with PDSC and user-defined memory regions
                    while next_memory_start < default_memory_end:
                        if memory is not None:
                            # Exact match: insert defined memory region
                            if next_memory_start == memory['start']:
                                memory.pop('pname', None)
                                memory_to_process.append(memory)
                                next_memory_start = memory['start'] + memory['size']
                                while memory is not None and memory['start'] < next_memory_start:
                                    memory = next(mem_iter, None)
                                continue
                            # Partial overlap: fill gap to next defined memory region with default memory region
                            if next_memory_start <= memory['start'] < default_memory_end:
                                _memory = _fill_memory_gap(default_memory, next_memory_start, memory['start'])
                                memory_to_process.append(_memory)
                                next_memory_start = memory['start']
                                continue
                        # No region overlap: use default memory region
                        _memory = _fill_memory_gap(default_memory, next_memory_start, default_memory_end)
                        memory_to_process.append(_memory)
                        next_memory_start = default_memory_end
            return memory_to_process
        else:
            # If default map is not used, return only PDSC and user-defined memory regions
            return defined_memory

    def _build_memory_map(self) -> None:
        """@brief Constructs the device's memory map including flash and RAM segmentation.

        Processes defined regions, fills gaps, and handles flash algorithm overlays.
        """
        regions = []
        memory_to_process = self._get_memory_to_process()

        def _memory_slice(memory: dict, start: int, size: int) -> None:
            # Create a copy of current memory and amend region start and length
            # and add updated memory to list of memories to process.
            _memory = memory.copy()
            _memory['start'] = start
            _memory['size'] = size
            memory_to_process.append(_memory)

        def _add_flashinfo_regions(
                flash_attrs: Dict[str, Any],
                parent_start: int,
                parent_end: int,
                flash_info: Dict[str, Any],
                fallback_flm: Optional[PackFlashAlgo] = None,
            ) -> None:
            page_size = flash_info.get('page-size')
            blocks = flash_info.get('blocks')
            if page_size is None or blocks is None:
                LOG.error("flash-info entry missing required 'page-size' or 'blocks' fields")
                return

            # Extract optional flashinfo attributes with spec defaults
            blank_val_64 = int(flash_info.get('blank-val', 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
            fill_val_64 = int(flash_info.get('fill-val', 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
            ptime = flash_info.get('ptime', 100) / 1e3  # Programming timeout in s
            etime = flash_info.get('etime', 300) / 1e3  # Erase timeout in s

            # Validate blocks and calculate subregion ranges, extracting per-block args
            block_ranges = []  # List of (start, end, block_size, block_arg)
            current_addr = flash_info['start']
            for elem in blocks:
                try:
                    block_size = int(elem['size'])
                    block_count = int(elem['count'])
                except (KeyError, TypeError, ValueError):
                    LOG.error("flash-info block entries must define integer 'size' and 'count'")
                    return

                if block_size <= 0 or block_count <= 0:
                    LOG.error("flash-info block 'size' and 'count' must be positive")
                    return

                block_start = current_addr
                block_end = current_addr + (block_size * block_count)
                sub_start = max(block_start, parent_start)
                sub_end = min(block_end, parent_end)
                if sub_start < sub_end:
                    block_ranges.append((sub_start, sub_end, block_size, int(elem.get('arg', 0))))
                current_addr = block_end

            if not block_ranges:
                LOG.error("flash-info entry has no valid blocks")
                return

            fi_attrs = {
                'flash_class': FlashDebugSequence,
                '_flashinfo_blank_val': blank_val_64,
                '_flashinfo_fill_val': fill_val_64,
                '_flashinfo_ptime': ptime,
                '_flashinfo_etime': etime,
            }

            parent_attrs = {**flash_attrs, 'start': parent_start, 'length': parent_end - parent_start,
                            'sector_size': max(br[2] for br in block_ranges), 'page_size': page_size, **fi_attrs}
            if fallback_flm is not None:
                parent_attrs['_fallback_flm'] = fallback_flm
            parent_region = MEMORY_TYPE_CLASS_MAP[MemoryType.FLASH](**parent_attrs)

            for sub_start, sub_end, block_size, block_arg in block_ranges:
                sub_attrs = {**flash_attrs, 'start': sub_start, 'length': sub_end - sub_start,
                             'sector_size': block_size, 'page_size': page_size,
                             'erased_byte_value': blank_val_64 & 0xFF,
                             'name': flash_attrs.get('name', 'flash') + f"_{block_size:#x}",
                             **fi_attrs, '_flashinfo_block_arg': block_arg}
                parent_region.submap.add_region(MEMORY_TYPE_CLASS_MAP[MemoryType.FLASH](**sub_attrs))

            regions.append(parent_region)

        while memory_to_process:
            memory = memory_to_process.pop()
            # Determine memory type based on access permissions
            if 'p' in memory['access']:
                memory_type = MemoryType.DEVICE
            elif 'w' in memory['access']:
                memory_type = MemoryType.RAM
            else:
                memory_type = MemoryType.ROM

            # Define attributes for memory region
            attrs = {
                'name': memory['name'],
                'start': memory['start'],
                'length': memory['size'],
                'access': memory['access'],
                'pname': memory.get('pname'),
                'alias': memory.get('alias'),
                'is_default': memory.get('default'),
                'defined': memory.get('defined', False)
            }

            if memory.get('defined', False):
                fallback_algos = []
                for flash in self.flashinfo + self.programming:
                    if any(flash is fallback_algo for fallback_algo in fallback_algos):
                        continue

                    if 'pname' in memory and 'pname' in flash:
                        if memory['pname'] != flash['pname']:
                            # Skip this algorithm if 'Pname' exists and does not match
                            continue

                    if 'blocks' in flash:
                        flash['size'] = sum(block['size'] * block['count'] for block in flash['blocks'])

                    memory_end = memory['start'] + memory['size']
                    flash_end = flash['start'] + flash['size']

                    if (memory['start'] < flash_end) and (flash['start'] < memory_end):
                        # Create a local copy of attributes
                        flash_attrs = attrs.copy()
                        # If memory region and algorithm overlap, classify this part of region as FLASH
                        memory_type = MemoryType.FLASH
                        # Split memory into covered and uncovered section
                        flash_start = max(memory['start'], flash['start'])
                        flash_end = min(memory_end, flash_end)
                        if memory['start'] < flash['start']:
                            _memory_slice(memory, memory['start'], flash['start'] - memory['start'])
                        if memory_end > flash_end:
                            _memory_slice(memory, flash_end, memory_end - flash_end)
                        # Update flash attributes
                        flash_attrs['start'] = flash_start
                        flash_attrs['length'] = flash_end - flash_start
                        # Amend region 'pname' attribute if it is not already set
                        if (flash_attrs['pname'] is None) and ('pname' in flash):
                            flash_attrs['pname'] = flash['pname']
                        if 'algorithm' in flash:
                            # Add additional attributes related to the algorithm
                            if 'ram-start' in flash:
                                flash_attrs['_RAMstart'] = flash['ram-start']
                            if 'ram-size' in flash:
                                flash_attrs['_RAMsize'] = flash['ram-size']
                            if ('_RAMstart' not in flash_attrs) or ('_RAMsize' not in flash_attrs):
                                LOG.error("Flash algorithm '%s' has no RAMstart or RAMsize", flash['algorithm'])
                            algorithm_path = self._check_path(Path(flash['algorithm']), required=True)
                            flash_attrs['flm'] = PackFlashAlgo(str(algorithm_path))
                            # Set sector size to a fixed value to prevent any possibility of infinite recursion due to
                            # the default lambdas for sector_size and blocksize returning each other's value.
                            flash_attrs['sector_size'] = 0
                            # Create appropriate memory region object and store it
                            regions.append(MEMORY_TYPE_CLASS_MAP[memory_type](**flash_attrs))
                        else:
                            fallback_flm = None
                            for programming in self.programming:
                                if 'pname' in memory and 'pname' in programming and memory['pname'] != programming['pname']:
                                    continue

                                algo_size = programming.get('size')
                                if algo_size is None:
                                    continue

                                algo_end = programming['start'] + algo_size
                                if (flash_start >= algo_end) or (programming['start'] >= flash_end):
                                    continue

                                fallback_algos.append(programming)
                                try:
                                    algorithm_path = self._check_path(Path(programming['algorithm']), required=False)
                                    fallback_flm = PackFlashAlgo(str(algorithm_path))
                                except (exceptions.Error, OSError, ValueError) as err:
                                    LOG.debug("Could not load FLM fallback '%s': %s", programming.get('algorithm'), err)
                                else:
                                    if 'ram-start' in programming:
                                        flash_attrs['_RAMstart'] = programming['ram-start']
                                    if 'ram-size' in programming:
                                        flash_attrs['_RAMsize'] = programming['ram-size']
                                break
                            _add_flashinfo_regions(flash_attrs, flash_start, flash_end, flash, fallback_flm)
                        # Stop searching for algorithms if one without pname was found
                        if flash_attrs['pname'] is None:
                            break

            if memory_type != MemoryType.FLASH:
                # Create appropriate memory region object and store it
                regions.append(MEMORY_TYPE_CLASS_MAP[memory_type](**attrs))

        self._memory_map = MemoryMap(regions)

    def _build_aps_map(self) -> None:
        """@brief Builds mappings between Access Ports (APs) and processor descriptions.

        Populates valid APs, processor maps, and resolves SVD paths for debug topology.
        """
        self._built_apid_map = True

        def get_svd_path(pname: Optional[str] = None) -> Optional[str]:
            svd_path = None
            for item in self.system_descriptions:
                if item['type'] == 'svd':
                    if (pname is not None) and (item.get('pname') not in (None, pname)):
                        continue
                    # Expand environment variables first, then resolve relative to base_path
                    file_path = Path(os.path.expandvars(item['file'])).expanduser()
                    if not file_path.is_absolute():
                        file_path = self._base_path / file_path
                    svd_path = str(file_path.resolve())
                    break
            return svd_path

        topology_processors = self.debug_topology.get('processors', [])
        accessport_apids = [ap.get('apid', 0)
                    for dp in self.debug_topology.get('debugports', [])
                    for ap in dp.get('accessports', [])]

        def get_dcore(pname: Optional[str] = None) -> Optional[str]:
            # Match the capability declaration by Pname, never by list order or branding.
            processors = self.system_resources.get('processors') or []
            if not isinstance(processors, list) or any(not isinstance(p, dict) for p in processors):
                return None
            if pname is not None and sum(p.get('pname') == pname for p in topology_processors) > 1:
                return None
            matches = [p for p in processors if pname is not None and p.get('pname') == pname]
            if not matches and len(processors) == 1 and len(topology_processors) <= 1:
                # Pname/topology may be omitted for a single-processor device.
                if not topology_processors or processors[0].get('pname') is None:
                    matches = processors
            if len(matches) != 1:
                return None
            dcore = matches[0].get('core')
            return dcore if isinstance(dcore, str) and dcore.strip() else None

        _processors = {}
        for processor in topology_processors:
            apid = processor.get('apid')
            pname = processor.get('pname', 'Unknown')
            reset_sequence = processor.get('reset-sequence', 'ResetSystem')
            if apid is not None:
                _processors[apid] = (pname, reset_sequence)

        for debugport in self.debug_topology.get('debugports', []):
            dpid = debugport.get('dpid', 0)
            self._valid_dps.append(dpid)
            for accessport in debugport.get('accessports', []):
                apid = accessport.get('apid', 0)

                if 'address' in accessport:
                    self._uses_apv2 = True
                    ap_address = APv2Address(accessport['address'], dpid, apid)
                elif 'index' in accessport:
                    ap_address = APv1Address(accessport['index'], dpid, apid)
                else:
                    ap_address = APv1Address(0, dpid, apid)

                self._apids[apid] = ap_address
                if apid in _processors:
                    pname, reset_sequence = _processors[apid]
                    # Duplicate processor or accessport IDs do not identify a unique mapping.
                    unique_processor = ((sum(p.get('apid') == apid for p in topology_processors) == 1)
                                        and (accessport_apids.count(apid) == 1))
                    self._processors_map[pname] = ProcessorInfo(name=pname,
                                                                ap_address=ap_address,
                                                                svd_path=get_svd_path(pname),
                                                                default_reset_sequence=reset_sequence,
                                                                dcore=get_dcore(pname) if unique_processor else None)
        if not self._valid_dps:
            # Use default __dp of 0.
            self._valid_dps.append(0)
        # At least one processor must have been defined.
        if not self._processors_map:
            # Add dummy processor.
            self._processors_map['Unknown'] = ProcessorInfo(name='Unknown',
                                                            ap_address=APv1Address(0),
                                                            svd_path=get_svd_path(),
                                                            dcore=get_dcore() if not topology_processors else None)


@dataclass(frozen=True)
class TraceSink:
    """@brief A resolved trace source selected by a cbuild-run configuration."""
    type: Literal['swo-uart', 'trace-buffer']
    name: Optional[str]
    mode: Literal['off', 'server', 'file']
    input_clock: Optional[int] = None
    output_clock: Optional[int] = None
    server_port: Optional[int] = None
    file: Optional[str] = None

    @property
    def enabled(self) -> bool:
        return self.mode != 'off'


class TraceConfig:
    """@brief Parse and validate trace sources selected in a cbuild-run file."""

    SUPPORTED_MODES = {'off', 'server', 'file'}

    def __init__(
            self,
            debugger: Dict[str, Any],
            topology: Dict[str, Any],
            base_path: Path,
            project_path: str,
            solution_set: str,
        ) -> None:
        trace_sinks = topology.get('trace-sinks')
        if trace_sinks is None:
            trace_sinks = [{'serialwire': None}, {'tracebuffer': None}]
        elif not isinstance(trace_sinks, list):
            LOG.warning("Debug topology trace-sinks must be a list")
            trace_sinks = []

        serialwire_count = 0
        trace_buffer_names = []
        for sink in trace_sinks:
            if not isinstance(sink, dict):
                LOG.warning("Ignoring invalid trace sink in debug topology")
                continue
            serialwire_count += 'serialwire' in sink
            if 'tracebuffer' not in sink:
                continue
            name = sink['tracebuffer']
            if name is None or isinstance(name, str):
                trace_buffer_names.append(name)
            else:
                LOG.warning("Ignoring trace buffer with invalid name %r in debug topology", name)

        has_serialwire = serialwire_count > 0
        if serialwire_count > 1:
            LOG.warning("Debug topology has multiple serialwire sinks; ignoring all but the first")

        if len(trace_buffer_names) > 1 and None in trace_buffer_names:
            LOG.warning("Ignoring unnamed trace buffer: all trace buffers must be named when more than one is present")
            trace_buffer_names.remove(None)
        for name in set(trace_buffer_names):
            if trace_buffer_names.count(name) > 1:
                LOG.warning("Ignoring duplicate trace buffer '%s' in debug topology", name or '<unnamed>')
                trace_buffer_names = [buffer_name for buffer_name in trace_buffer_names if buffer_name != name]
        self._sources: List[TraceSink] = []
        self._swo_uart: Optional[TraceSink] = None
        self._trace_buffers: Dict[str, TraceSink] = {}
        next_server_port = 5555

        for entry in debugger.get('trace') or []:
            if not isinstance(entry, dict):
                LOG.warning("Trace configuration entries in cbuild-run must be mappings")
                continue

            if 'swo-uart' in entry:
                source_type: Literal['swo-uart', 'trace-buffer'] = 'swo-uart'
            elif 'trace-buffer' in entry:
                source_type = 'trace-buffer'
            else:
                LOG.warning("Trace configuration in cbuild-run must specify either 'swo-uart' or 'trace-buffer'")
                continue

            if source_type == 'swo-uart' and self._swo_uart is not None:
                LOG.warning("Ignoring additional 'swo-uart' trace configuration in cbuild-run")
                continue

            name = entry.get(source_type)
            if name is not None and not isinstance(name, str):
                LOG.warning("Ignoring %s trace configuration with invalid name %r", source_type, name)
                continue
            if source_type == 'swo-uart' and not has_serialwire:
                LOG.warning("Ignoring 'swo-uart' trace configuration: serialwire is not supported by debug topology")
                continue
            if source_type == 'trace-buffer':
                if name is None and trace_buffer_names != [None]:
                    LOG.warning("Ignoring unnamed trace-buffer configuration: debug topology must have exactly one unnamed trace buffer")
                    continue
                if name is not None and name not in trace_buffer_names:
                    LOG.warning("Ignoring trace-buffer configuration '%s': not supported by debug topology", name)
                    continue
                buffer_key = name or ''
                if buffer_key in self._trace_buffers:
                    LOG.warning("Ignoring duplicate trace-buffer configuration '%s'", name or '<unnamed>')
                    continue

            mode = entry.get('mode', 'off')
            mode = 'off' if mode is False else mode
            if mode not in self.SUPPORTED_MODES:
                LOG.warning("Invalid trace mode '%s' in cbuild-run; disabling trace source", mode)
                mode = 'off'

            input_clock = entry.get('input-clock')
            if source_type == 'swo-uart' and mode != 'off' and input_clock is None:
                LOG.warning("Trace input clock not specified in cbuild-run; disabling SWO trace")
                mode = 'off'

            server_port = None
            if mode == 'server':
                server_port = entry.get('server-port')
                if server_port is None:
                    server_port = next_server_port
                    next_server_port += 1
            file = None
            if mode == 'file':
                channel = 'SWO' if source_type == 'swo-uart' else 'TB'
                if source_type == 'trace-buffer' and name:
                    channel += f"_{name}"
                default_file = Path(project_path) / '.trace' / f"{solution_set}.{channel}.raw"
                file_path = Path(entry.get('file', default_file)).expanduser()
                if not file_path.is_absolute():
                    file_path = base_path / file_path
                file = str(file_path.resolve())

            sink = TraceSink(source_type, name, cast(Any, mode), input_clock, entry.get('output-clock'), server_port, file)
            self._sources.append(sink)
            if source_type == 'swo-uart':
                self._swo_uart = sink
            else:
                self._trace_buffers[name or ''] = sink

        LOG.debug("Read %d trace configurations", len(self._sources))

    @property
    def swo_uart(self) -> Optional[TraceSink]:
        """@brief The sole configured SWO UART source, if any."""
        return self._swo_uart

    @property
    def trace_buffers(self) -> Dict[str, TraceSink]:
        """@brief Trace-buffer configurations keyed by their topology names."""
        return self._trace_buffers.copy()

    @property
    def enabled(self) -> Tuple[TraceSink, ...]:
        """@brief All enabled trace sources in declaration order."""
        return tuple(source for source in self._sources if source.enabled)


class CbuildRunSequences(_YAMLSequenceParser):
    """@brief Parses debug sequences and debug variable definitions from .cbuild-run.yml."""

    def __init__(self, device: CbuildRun) -> None:
        self._cbuild_device = device
        self._cbuild_vars = device.debug_vars
        self._cbuild_debugger = device.debugger
        self._cbuild_sequences = device.debug_sequences

        self._debugvars: Optional[Block] = None
        self._debugvars_conf: Optional[Block] = None
        self._device_settings: Optional[Block] = None
        self._sequences: Set[DebugSequence] = set()

    @property
    def variables(self) -> Optional[Block]:
        if (self._debugvars is None) and (self._cbuild_vars.get('vars') is not None):
            self._debugvars = Block(self._cbuild_vars['vars'], info='debugvars')
        return self._debugvars

    @property
    def dbgconf_variables(self) -> Optional[Block]:
        if self._debugvars_conf is None:
            dbgconf_file = self._cbuild_debugger.get('dbgconf')
            # Resolve dbgconf path relative to the device's base path
            if dbgconf_file is not None:
                file_path = Path(os.path.expandvars(dbgconf_file)).expanduser()
                if not file_path.is_absolute():
                    file_path = self._cbuild_device._base_path / file_path
                dbgconf_file = str(file_path.resolve())
            self._debugvars_conf = self._dbgconf_variables(dbgconf_file)
        return self._debugvars_conf

    @property
    def device_settings(self) -> Optional[Block]:
        if self._device_settings is None:
            _device_settings = self._cbuild_debugger.get('device-settings') or {}
            settings = "".join(f"{key} = {value};\n" for key, value in _device_settings.items())
            if settings:
                self._device_settings = Block(settings, info='device-settings')
        return self._device_settings

    @property
    def sequences(self) -> Set[DebugSequence]:
        if not self._sequences:
            self._sequences = self._build_sequences(self._cbuild_sequences)
        return self._sequences


class CbuildRunDebugSequenceDelegate(DebugSequenceDelegate):
    """@brief Delegate class for running debug sequences parsed from cbuild-run files.

    Responsible for:
    - Managing debug variables and overrides from .dbgconf files.
    - Providing runtime execution contexts for sequences.
    - Handling pyOCD wire protocols and connection parameters.
    """
    ## Map from pyocd reset types to the __connection variable reset type field.
    # 0=error, 1=HARDWARE, 2=SYSRESETREQ, 3=VECTRESET
    RESET_TYPE_MAP = {
        Target.ResetType.HARDWARE: 1,
        Target.ResetType.NSRST: 1,
        Target.ResetType.DEFAULT: 2,
        Target.ResetType.SYSTEM: 2,
        Target.ResetType.SYSRESETREQ: 2,
        Target.ResetType.CORE: 3,
        Target.ResetType.VECTRESET: 3,
        Target.ResetType.EMULATED: 3, # no direct match
    }

    def __init__(self, target: CoreSightTarget, device: CbuildRun) -> None:
        self._target = target
        self._session = target.session
        self._device = device
        self._cbuild_sequences = CbuildRunSequences(device)
        self._sequences: Set[DebugSequence] = self._cbuild_sequences.sequences
        self._debugvars: Optional[Scope] = None
        self._functions = DebugSequenceCommonFunctions()

        self._all_sequences: Optional[Set[DebugSequence]] = None
        self._generic_map: Optional[Dict[str, DebugSequence]] = None

        specific = {}
        for seq in self._sequences:
            if seq.pname is None:
                continue
            if seq.pname not in specific:
                specific[seq.pname] = {}
            specific[seq.pname][seq.name] = seq

        self._specific_map_by_pname = specific

    @property
    def all_sequences(self) -> Set[DebugSequence]:
        """@brief Returns all available sequences (cbuild-run + defaults)."""
        if self._all_sequences is None:
            self._all_sequences = set(self._get_generic_map().values())
            for pname_dict in self._specific_map_by_pname.values():
                self._all_sequences.update(pname_dict.values())
        return self._all_sequences

    @property
    def trace_setup(self) -> TraceSetup:
        """@brief Returns the trace setup mode from cbuild-run configuration."""
        return self._device.trace_setup

    @property
    def trace_enabled(self) -> bool:
        """@brief Whether cbuild-run enables trace capture and flush debug sequences."""
        return bool(self._device.trace.enabled)

    @property
    def trace_buffers(self) -> Dict[str, TraceSink]:
        """@brief Selected named trace buffers."""
        return self._device.trace.trace_buffers

    @property
    def cmsis_pack_device(self) -> CbuildRun:
        return self._device

    def _get_generic_map(self) -> Dict[str, DebugSequence]:
        """@brief Lazily load generic debug sequences with correct probe capabilities."""
        if self._generic_map is None:
            self._generic_map = DefaultDebugSequences.get_sequences(self._session.probe)
            generic_overrides = {seq.name: seq for seq in self._sequences if seq.pname is None}
            if generic_overrides:
                self._generic_map.update(generic_overrides)
        return self._generic_map

    def get_root_scope(self, context: DebugSequenceExecutionContext) -> Scope:
        if self._debugvars is not None:
            return self._debugvars

        # Populate default debugvars with values from .cbuild-run.yml file.
        self._debugvars = Scope(name='debugvars')
        debugvars_block = self._cbuild_sequences.variables
        if debugvars_block is not None:
            with context.push(debugvars_block, self._debugvars):
                debugvars_block.execute(context)

        # if `device-settings:` is present then an also specified `*.dbgconf` file is ignored.
        device_settings_block = self._cbuild_sequences.device_settings
        if device_settings_block is not None:
            # Override debugvars with values from the 'device-settings' node in .cbuild-run.yml
            with context.push(device_settings_block, self._debugvars):
                device_settings_block.execute(context)
        else:
            # Override default debugvars with values from *.dbgconf file.
            debugvars_conf_block = self._cbuild_sequences.dbgconf_variables
            if debugvars_conf_block is not None:
                with context.push(debugvars_conf_block, self._debugvars):
                    debugvars_conf_block.execute(context)

        # Make all vars read-only.
        self._debugvars.freeze()

        if LOG.isEnabledFor(logging.DEBUG):
            for name in sorted(self._debugvars.variables):
                value = self._debugvars.get(name)
                LOG.debug("debugvar '%s' = %#x (%d)", name, value, value)

        return self._debugvars

    def run_sequence(
            self,
            name: str,
            pname: Optional[str] = None,
            flash_params: Optional["FlashSequenceParams"] = None
        ) -> Optional[Scope]:
        """@brief Executes a debug sequence by name for the specified processor."""
        pname_desc = f" ({pname})" if (pname and LOG.isEnabledFor(logging.DEBUG)) else ""

        # Error out for invalid sequence.
        if not self.has_sequence_with_name(name, pname):
            raise NameError(name)

        # Get sequence object.
        seq = self.get_sequence_with_name(name, pname)

        LOG.debug("Running debug sequence '%s'%s", name, pname_desc)

        # Create runtime context and contextified functions instance.
        context = DebugSequenceExecutionContext(self._session, self, pname, flash_params=flash_params)

        # Map optional pname to AP address. If the pname is not specified, then use the device's
        # first available AP. If not APs are known (eg haven't been discovered yet) then use 0.
        if pname:
            proc_map = self._device.processors_map
            ap_address = proc_map[pname].ap_address
        else:
            ap = self._target.first_ap
            if ap is not None:
                ap_address = ap.address
            else:
                ap_address = APv1Address(0)

        # Set the default AP in the exec context.
        context.default_ap = ap_address

        with context:
            try:
                executed_scope = seq.execute(context)
            except DebugSequenceMessageError:
                executed_scope = None
            except exceptions.Error as err:
                prefix = f"Error while running debug sequence '{name}'"
                if pname:
                    prefix += f" (core {pname})"
                err.args = (f"{prefix}: {err}",)
                raise

        return executed_scope

    def sequences_for_pname(self, pname: Optional[str]) -> Dict[str, DebugSequence]:
        # Start with generic sequences (defaults + cbuild-run generic)
        result = self._get_generic_map().copy()

        # If pname is specified, override with pname-specific sequences
        if pname is not None and pname in self._specific_map_by_pname:
            result.update(self._specific_map_by_pname[pname])

        return result

    def has_sequence_with_name(self, name: str, pname: Optional[str] = None) -> bool:
        # Check pname-specific sequences first
        if pname is not None and pname in self._specific_map_by_pname:
            if name in self._specific_map_by_pname[pname]:
                return True

        # Check generic sequences
        return name in self._get_generic_map()

    def get_sequence_with_name(self, name: str, pname: Optional[str] = None) -> DebugSequence:
        generic_map = self._get_generic_map()
        # Check pname-specific sequences first (if pname provided)
        if pname is not None and pname in self._specific_map_by_pname:
            if name in self._specific_map_by_pname[pname]:
                return self._specific_map_by_pname[pname][name]

        # Check generic sequences (defaults + cbuild-run generic)
        if name in generic_map:
            return generic_map[name]

        # Sequence not found
        raise KeyError(
            f"sequence '{name}' not found"
            + (f" for pname '{pname}'" if pname else "")
        )

    def default_reset_sequence(self, pname: str) -> str:
        proc_map = self.cmsis_pack_device.processors_map
        return proc_map[pname].default_reset_sequence

    def get_protocol(self) -> int:
        """@brief Return the value for the __protocol variable.
        __protocol fields:
        - [15:0] 0=error, 1=JTAG, 2=SWD, 3=cJTAG
        - [16] SWJ-DP present?
        - [17] switch through dormant state?
        """
        session = self._target.session
        assert session.probe, "must have a valid probe"

        if session.probe.wire_protocol == DebugProbe.Protocol.JTAG:
            protocol = 1
        elif session.probe.wire_protocol == DebugProbe.Protocol.SWD:
            protocol = 2
        else:
            protocol = 0 # Error
        if self._device.swj_enable:
            protocol |= 1 << 16
        if self._device.dormant:
            protocol |= 1 << 17
        return protocol

    def get_connection_type(self) -> int:
        """@brief Return the value for the __connection variable.
        __connection fields:
        - [7:0] connection type: 0=error/disconnected, 1=for debug, 2=for flashing
        - [15:8] reset type: 0=error, 1=hw, 2=SYSRESETREQ, 3=VECTRESET
        - [16] connect under reset?
        - [17] pre-connect reset?
        - [18] halt after reset?
        """
        ctype = 1 if self._session.command not in ('load', 'erase') else 2
        ctype |= self.RESET_TYPE_MAP.get(self._session.options.get('reset_type'), 0) << 8

        connect_mode = self._target.session.options.get('connect_mode')
        if connect_mode == 'under-reset':
            ctype |= 1 << 16

        # The pre-reset bit should only be set when running ResetHardware for a connect pre-reset.
        # This is stored in the is_performing_pre_reset session state variable, set by CoreSightTarget's
        # pre_connect() method.
        if self._session.context_state.is_performing_pre_reset:
            ctype |= 1 << 17
        if self._session.context_state.halt_on_reset:
            ctype |= 1 << 18
        return ctype

    def get_traceout(self) -> int:
        """@brief Return the value for the __traceout variable.
        __traceout fields:
        - [0] SWO enabled?
        - [1] parallel trace enabled?
        - [2] trace buffer enabled?
        - [21:16] selected parallel trace port size
        """
        traceout = 1 if self._target.session.options.get('enable_swv') else 0
        if any(sink.enabled for sink in self._device.trace.trace_buffers.values()):
            traceout |= 1 << 2
        return traceout

    def get_traceclockin(self) -> int:
        """@brief Return the system clock frequency in Hz for __traceclockin.
        Returns 0 if the system clock is not configured.
        """
        if self._target.session.options.get('enable_swv'):
            return self._target.session.options.get('swv_system_clock') or 0
        return 0

    def get_traceclockout(self) -> int:
        """@brief Return the SWO output clock in Hz for __traceclockout.
        Returns 0 if the output clock is not configured.
        """
        if self._target.session.options.get('enable_swv'):
            return self._target.session.options.get('swv_clock') or 0
        return 0

    def get_sequence_functions(self) -> DebugSequenceCommonFunctions:
        return self._functions
