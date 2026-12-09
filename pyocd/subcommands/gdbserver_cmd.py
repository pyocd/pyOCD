# pyOCD debugger
# Copyright (c) 2021 Chris Reed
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

import argparse
from typing import (Optional, List)
import logging
import sys
import os
import signal
from time import sleep

from .base import SubcommandBase
from ..core.helpers import ConnectHelper
from ..core.session import Session
from ..utility.cmdline import (convert_session_options, split_command_line)
from ..probe.shared_probe_proxy import SharedDebugProbeProxy
from ..gdbserver import GDBServer
from ..trace.swv import SWVReader
from ..probe.tcp_probe_server import DebugProbeServer
from ..coresight.generic_mem_ap import GenericMemAPTarget
from ..utility.notification import Notification
from ..utility.rtt_manager import RTTConfig
from ..utility.systemview import SystemViewConfig, SystemViewSVDat

LOG = logging.getLogger(__name__)

class GdbserverSubcommand(SubcommandBase):
    """@brief `pyocd gdbserver` subcommand."""

    NAMES = ['gdbserver', 'gdb']
    HELP = "Run the gdb remote server(s)."

    ## @brief Valid erase mode options.
    ERASE_OPTIONS = [
        'auto',
        'chip',
        'sector',
        ]

    @classmethod
    def get_args(cls) -> List[argparse.ArgumentParser]:
        """@brief Add this subcommand to the subparsers object."""
        gdbserver_parser = argparse.ArgumentParser(description=cls.HELP, add_help=False)

        gdbserver_options = gdbserver_parser.add_argument_group("gdbserver options")
        gdbserver_options.add_argument("-p", "--port", metavar="PORT", dest="port_number", type=int,
            help="Set starting port number for the GDB server (default 3333). Additional cores "
                "will have a port number of this parameter plus the core number.")
        gdbserver_options.add_argument("-T", "--telnet-port", metavar="PORT", dest="telnet_port", type=int,
            help="Specify starting telnet port for semihosting (default 4444).")
        gdbserver_options.add_argument("-R", "--probe-server-port",
            dest="probe_server_port", metavar="PORT", type=int,
            help="Specify the port for the probe server (default 5555).")
        gdbserver_options.add_argument("-r", "--probe-server", action="store_true", dest="enable_probe_server",
            help="Enable the probe server in addition to the GDB server.")
        gdbserver_options.add_argument("--allow-remote", dest="serve_local_only", default=None, action="store_false",
            help="Allow remote TCP/IP connections (default is no).")
        gdbserver_options.add_argument("--persist", default=None, action="store_true",
            help="Keep GDB server running even after remote has detached.")
        gdbserver_options.add_argument("--core", metavar="CORE_LIST",
            help="Comma-separated list of core numbers for which gdbservers will be created. Default is all cores.")
        gdbserver_options.add_argument("--elf", metavar="PATH",
            help="Optionally specify ELF file being debugged.")
        gdbserver_options.add_argument("-e", "--erase", choices=cls.ERASE_OPTIONS,
            help="Choose flash erase method. Default is sector.")
        gdbserver_options.add_argument("--trust-crc", default=None, action="store_true",
            help="Use only the CRC of each page to determine if it already has the same data.")
        gdbserver_options.add_argument("-C", "--vector-catch",
            help="Enable vector catch sources, one letter per enabled source in any order, or 'all' "
                "or 'none'. (b=bus fault, c=check err, e=secure fault, h=hard fault, i=irq err, m=mem fault, "
                "p=nocp, r=reset, s=state err, a=all, n=none). Default is hard fault.")
        gdbserver_options.add_argument("-S", "--semihosting", dest="enable_semihosting", default=None, action="store_true",
            help="Enable semihosting.")
        gdbserver_options.add_argument("--step-into-interrupts", dest="step_into_interrupt", default=None, action="store_true",
            help="Allow single stepping to step into interrupts.")
        gdbserver_options.add_argument("-c", "--command", dest="commands", metavar="CMD", action='append', nargs='+',
            help="Run command (OpenOCD compatibility).")
        gdbserver_options.add_argument("-bh", "--soft-bkpt-as-hard", dest="soft_bkpt_as_hard", default=None, action="store_true",
            help="Replace software breakpoints with hardware breakpoints.")
        gdbserver_options.add_argument("--reset-run", action="store_true",
            help="Reset and run before running GDB server")

        return [cls.CommonOptions.COMMON, cls.CommonOptions.CONNECT, gdbserver_parser]

    def __init__(self, args: argparse.Namespace):
        """@brief Constructor."""
        super().__init__(args)
        self._echo_msg = None

    def _process_commands(self, commands: Optional[List[str]]):
        """@brief Handle OpenOCD commands for compatibility."""
        if commands is None:
            return
        for cmd_list in commands:
            try:
                cmd_list = split_command_line(cmd_list)
                cmd = cmd_list[0]
                if cmd == 'gdb_port':
                    if len(cmd_list) < 2:
                        LOG.error("Command: %s: Missing port argument", cmd)
                    else:
                        self._args.port_number = int(cmd_list[1], base=0)
                elif cmd == 'telnet_port':
                    if len(cmd_list) < 2:
                        LOG.error("Command: %s: Missing port argument", cmd)
                    else:
                        self._args.telnet_port = int(cmd_list[1], base=0)
                elif cmd == 'echo':
                    self._echo_msg = ' '.join(cmd_list[1:])
                else:
                    LOG.error("Unsupported command: %r", ' '.join(cmd_list))
            except IndexError:
                pass

    def _gdbserver_listening_cb(self, note: Notification):
        """@brief Callback invoked when the gdbserver starts listening on its port."""
        if self._echo_msg is not None:
            print(self._echo_msg, file=sys.stderr)
            sys.stderr.flush()

    def invoke(self) -> int:
        """@brief Handle 'gdbserver' subcommand."""
        self._process_commands(self._args.commands)

        # redirect SIGTERM issued e.g. by Eclipse debug plugin into a SIGINT
        signal.signal(signal.SIGTERM, lambda x, y: signal.raise_signal(signal.SIGINT))

        probe_server = None
        swv_reader = None
        systemview = None
        gdbs = []

        # Build dict of session options.
        sessionOptions = convert_session_options(self._args.options)
        modifiable_options = {
            'gdbserver_port' : self._args.port_number,
            'telnet_port' : self._args.telnet_port,
            'persist' : self._args.persist,
            'step_into_interrupt' : self._args.step_into_interrupt,
            'chip_erase': self._args.erase,
            'fast_program' : self._args.trust_crc,
            'enable_semihosting' : self._args.enable_semihosting,
            'serve_local_only' : self._args.serve_local_only,
            'vector_catch' : self._args.vector_catch,
            'soft_bkpt_as_hard' : self._args.soft_bkpt_as_hard,
            }
        modified_options = {k: v for k, v in modifiable_options.items() if v is not None}
        sessionOptions.update(modified_options)

        # Split list of cores to serve.
        if self._args.core is not None:
            try:
                core_list = {int(x) for x in self._args.core.split(',')}
            except ValueError as err:
                LOG.error("Invalid --core value %r: %s", self._args.core, err)
                return 1
        else:
            core_list = None

        try:
            # Get the probe.
            probe = ConnectHelper.choose_probe(
                        blocking=(not self._args.no_wait),
                        return_first=False,
                        unique_id=self._args.unique_id,
                        )
            if probe is None:
                LOG.error("No probe selected")
                return 1

            # Create a proxy so the probe can be shared between the session and probe server.
            probe_proxy = SharedDebugProbeProxy(probe)

            # Create the session.
            session = Session(probe_proxy,
                project_dir=self._args.project_dir,
                user_script=self._args.script,
                config_file=self._args.config,
                no_config=self._args.no_config,
                pack=self._args.pack,
                cbuild_run=self._args.cbuild_run,
                unique_id=self._args.unique_id,
                target_override=self._args.target_override,
                frequency=self._args.frequency,
                connect_mode=self._args.connect_mode,
                options=sessionOptions,
                option_defaults=self._modified_option_defaults(),
            )
            if session is None:
                LOG.error("Failed to create session: no probe selected")
                return 1

        except Exception as e:
            LOG.error("Failed to create session: %s", e)
            return 1

        # Check if quiet initialization should be applied
        quiet_init = (not any((self._args.verbose, self._args.quiet, self._args.log_level))
                      and session.options.get('logging') is None
                      and session.cbuild_run is not None)
        # Apply quiet initialization
        if quiet_init:
            logging.getLogger().setLevel(logging.WARNING)
            logging.getLogger(type(session.cbuild_run).__module__).setLevel(logging.INFO)

        with session:
            # Restore default log level after quiet initialization
            if quiet_init:
                logging.getLogger(type(session.cbuild_run).__module__).setLevel(logging.NOTSET)
                logging.getLogger().setLevel(self.DEFAULT_LOG_LEVEL)

            # Validate the core selection.
            all_cores = set(session.target.cores.keys())
            if core_list is None:
                core_list = all_cores
            bad_cores = core_list.difference(all_cores)
            if len(bad_cores):
                LOG.error("Invalid core number%s: %s",
                    "s" if len(bad_cores) > 1 else "",
                    ", ".join(str(x) for x in sorted(bad_cores)))
                return 1

            # Set ELF if provided.
            if self._args.elf:
                session.board.target.elf = os.path.expanduser(self._args.elf)

            try:
                # Process RTT configuration
                rtt_config_list = {
                    core_number: RTTConfig(_session=session, _target=core, _core=core_number)
                    for core_number, core in session.board.target.cores.items()
                    if core_number in core_list and not isinstance(core, GenericMemAPTarget)
                }
            except Exception as e:
                LOG.warning("Failed to read RTT configuration: %s", e)

            systemview_config = None
            try:
                # Process SystemView configuration
                systemview_config = SystemViewConfig(_session=session)
                if any(cfg.has_rtt_config and cfg.num_systemview_channels > 0 for cfg in rtt_config_list.values()):
                    systemview = SystemViewSVDat(session=session, rtt_configs=rtt_config_list,
                                                 systemview_config=systemview_config)
            except Exception as e:
                LOG.warning("Failed to initialize SystemView: %s", e)

            # Check whether we are using the attach mode
            attached = session.options.get("connect_mode") == 'attach'

            try:
                # Run the probe server is requested.
                if self._args.enable_probe_server:
                    probe_server = DebugProbeServer(session, session.probe,
                            self._args.probe_server_port, self._args.serve_local_only)
                    session.probeserver = probe_server
                    probe_server.start()

                # Halt all cores if required
                if attached and (self._args.reset_run or session.board.target.trace_enabled):
                    for core in session.board.target.cores.values():
                        core.halt()

                # Initialize SWV reader before any GDB activity.
                if session.options.get("enable_swv"):
                    if "swv_system_clock" not in session.options:
                        LOG.warning("SWV disabled: swv_system_clock option missing")
                    else:
                        sys_clock = int(session.options.get("swv_system_clock"))
                        swo_clock = int(session.options.get("swv_clock"))
                        swv_reader = SWVReader(session)
                        swv_reader.init(sys_clock, swo_clock, sys.stdout)

                # Reset the cores if requested before starting the GDB servers.
                if self._args.reset_run:
                    for core in session.board.target.cores.values():
                        core.set_reset_catch()
                    session.board.target.reset()
                    for core in session.board.target.cores.values():
                        core.clear_reset_catch()

                # Start trace capture before running the target
                if session.board.target.trace_enabled:
                    session.board.target.trace_capture()

                # Resume target if it was previously attached or if a reset_run was requested.
                if attached and (self._args.reset_run or session.board.target.trace_enabled):
                    for core in session.board.target.cores.values():
                        core.resume()

                # Determine if the target is running based on attach mode or reset_run argument
                target_running = attached or self._args.reset_run

                # Start up the gdbservers.
                for core_number, core in session.board.target.cores.items():
                    # Don't create a server for CPU-less memory Access Port.
                    if isinstance(session.board.target.cores[core_number], GenericMemAPTarget):
                        continue
                    # Don't create a server if this core is not listed by the user.
                    if core_number not in core_list:
                        continue
                    gdb = GDBServer(session=session,
                                    core=core_number,
                                    target_running=target_running,
                                    rtt_config=rtt_config_list[core_number],
                                    systemview_config=systemview_config)
                    # Only subscribe to the server for the first core, so echo messages aren't printed
                    # multiple times.
                    if not gdbs:
                        session.subscribe(self._gdbserver_listening_cb, GDBServer.GDBSERVER_START_LISTENING_EVENT, gdb)
                    session.gdbservers[core_number] = gdb
                    gdbs.append(gdb)
                    gdb.start()

                while any(g.is_alive() for g in gdbs):
                    sleep(0.1)

            except KeyboardInterrupt:
                LOG.info("Ctrl-C received; shutting down all %s servers", "GDB")
                for server in gdbs:
                    server.stop()
                return 0
            except Exception as e:
                LOG.exception("Failed to execute %s subcommand: %s", self.NAMES[0], e)
                for server in gdbs:
                    server.stop()
                raise
            finally:
                if probe_server:
                    probe_server.stop()
                if swv_reader:
                    swv_reader.stop()
                if session.board.target.trace_enabled:
                    session.board.target.trace_flush()
                if systemview:
                    systemview.assemble_file()

        return 0
