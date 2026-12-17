# pyOCD debugger
# Copyright (c) 2006-2020,2025-2026 Arm Limited
# Copyright (c) 2021-2022 Chris Reed
# Copyright (c) 2022 Clay McClure
# Copyright (c) 2026 j4rvisstant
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

from errno import ENOTCONN
import logging
import threading
import time
from time import sleep
import io
from xml.etree.ElementTree import (Element, SubElement, tostring)
from typing import (Dict, List, Literal, Optional, Tuple, Union)

from ..core import exceptions
from ..core.target import Target
from ..flash.loader import FlashLoader
from ..utility.cmdline import convert_vector_catch
from ..utility.conversion import (hex_to_byte_list, hex_encode, hex_decode, hex8_to_u32le)
from ..utility.compatibility import (to_bytes_safe, to_str_safe)
from ..utility.timeout import Timeout
from ..utility.rtt_server import RTTServer
from ..utility.rtt_manager import RTTConfig, RTTManager
from ..utility.systemview import SystemViewConfig
from ..utility.sockets import ConnectedSocket, ListenerSocket
from ..utility.stdio import StdioHandler
from .syscall import GDBSyscallIOHandler
from ..debug import semihost
from .context_facade import GDBDebugContextFacade
from .symbols import GDBSymbolProvider
from ..rtos import RTOS
from . import signals
from .packet_io import (
    checksum,
    ConnectionClosedException,
    GDBServerPacketIOThread,
    )
from ..commands.execution_context import CommandExecutionContext
from ..commands.commander import ToolExitException

# Import this module, even though it's not used below, to ensure the gdbserver commands get loaded.
from . import gdbserver_commands # noqa

LOG = logging.getLogger(__name__)

TRACE_MEM = LOG.getChild("trace.mem")
TRACE_MEM.setLevel(logging.CRITICAL)

# Prepend the explicit core and client index supplied by a log record, or fall
# back to the active server or client thread context.
class _GDBLogFilter(logging.Filter):
    def __init__(self):
        super().__init__()
        self._tls = threading.local()

    def set_client_context(self, index: int, core: Optional[int]) -> None:
        self._tls._context = (index, core)

    def set_server_context(self, core: int) -> None:
        self._tls._context = (None, core)

    def clear_context(self) -> None:
        self._tls._context = (None, None)

    def filter(self, record: logging.LogRecord) -> bool:
        idx = getattr(record, 'client_index', None)
        core = getattr(record, 'core_number', None)
        if idx is None and core is None:
            idx, core = getattr(self._tls, '_context', (None, None))
        if idx is not None or core is not None:
            try:
                msg = record.getMessage()
            except Exception:
                msg = str(record.msg)
            if idx is not None and core is not None:
                record.msg = "Client %d@%d: %s" % (idx, core, msg)
            elif idx is not None:
                record.msg = "Client %d: %s" % (idx, msg)
            else:
                record.msg = "Server %d: %s" % (core, msg)
            record.args = ()
        return True

# Single shared filter instance for this module's logger.
_gdb_log_filter = _GDBLogFilter()
LOG.addFilter(_gdb_log_filter)
TRACE_MEM.addFilter(_gdb_log_filter)

def unescape(data: bytes) -> List[int]:
    """@brief De-escapes binary data from Gdb.

    @param data Bytes-like object with possibly escaped values.
    @return List of integers in the range 0-255, with all escaped bytes de-escaped.
    """
    data_idx = 0

    # unpack the data into binary array
    result = list(data)

    # check for escaped characters
    while data_idx < len(result):
        if result[data_idx] == 0x7d:
            result.pop(data_idx)
            result[data_idx] = result[data_idx] ^ 0x20
        data_idx += 1

    return result

## Tuple of int values of characters that must be escaped.
_GDB_ESCAPED_CHARS = tuple(b'#$}*')

def escape(data):
    """@brief Escape binary data to be sent to Gdb.

    @param data Bytes-like object containing raw binary.
    @return Bytes object with the characters in '#$}*' escaped as required by Gdb.
    """
    result: List[int] = []
    for c in data:
        if c in _GDB_ESCAPED_CHARS:
            # Escape by prefixing with '}' and xor'ing the char with 0x20.
            result += [0x7d, c ^ 0x20]
        else:
            result.append(c)
    return bytes(result)

def _parse_thread_id(value: bytes) -> int:
    # Older GDB versions can send 32-bit thread IDs with bit 31 set as negative
    # hexadecimal numbers. Recover the original unsigned ID so RTOS thread
    # lookups succeed, while preserving the special selectors 0 and -1.
    thread_id = int(value, 16)
    if thread_id < -1:
        thread_id += 0x100000000
    return thread_id

class GDBClientSession(threading.Thread):
    """@brief GDB client session thread.

    This class represents a per-connection GDB client session. It manages the state and communication
    for a single GDB client connected to the server. The session delegates command handling to the
    GDBServer, which owns the target and coordinates access among multiple clients.
    """
    def __init__(self, server: 'GDBServer', connected_socket: 'ConnectedSocket', index: int):
        super().__init__(daemon=True)
        self.name = "gdb-client-%d" % index
        self.index: int = index
        self._server: GDBServer = server
        self._connected_socket: ConnectedSocket = connected_socket
        self._packet_io = None
        self.is_extended_remote: bool = False
        self.non_stop: bool = False
        self.is_attached_to_target: bool = False
        self.is_socket_connected: bool = True
        self.gdb_features = []
        self.target_facade = GDBDebugContextFacade(server.target_context)
        self.shutdown_event = threading.Event()
        # A non-stop stop reply is awaiting the client's vStopped acknowledgement.
        self._awaiting_vstopped = False
        self._cleanup_lock = threading.Lock()
        self._did_cleanup = False

    def start_packet_io(self) -> None:
        """@brief Start packet processing before attaching this client to the target."""
        self._packet_io = GDBServerPacketIOThread(self._connected_socket, self.index, core_number=self._server.log_core)

    def run(self) -> None:
        # Include the core and client index in messages from this thread.
        _gdb_log_filter.set_client_context(self.index, self._server.log_core)

        _remote_address = self._connected_socket.get_remote_address()
        LOG.info("Connected on port %d (remote=%s)", self._server.port, _remote_address or "unknown")
        LOG.debug("Thread started")
        try:
            while not self.shutdown_event.is_set() and not self._server.shutdown_event.is_set():
                try:
                    # Non-stop clients poll for asynchronous stop notifications, while
                    if self.non_stop:
                        self._server.service_non_stop_client(self)

                    # read command
                    try:
                        packet = self.receive(block=not self.non_stop)
                    except ConnectionClosedException:
                        LOG.debug("Connection closed")
                        break

                    if self._server.shutdown_event.is_set():
                        break

                    if self.non_stop and packet is None:
                        self.wait_for_interrupt(0.01)
                        continue

                    if packet:
                        # decode and prepare resp
                        resp = self._server.handle_message(self, packet)

                        if resp is not None:
                            # send resp
                            self.send(resp)
                except Exception as e:
                    LOG.error("Processing failed: %s", e, exc_info=self._server.session.log_tracebacks)
        finally:
            LOG.debug("Thread stopping")

            try:
                self.cleanup()
            except Exception as e:
                LOG.warning("Failed to clean up connection resources: %s", e, exc_info=self._server.session.log_tracebacks)

            # Notify server that session detached.
            try:
                self._server.notify_client_detached(self)
            except Exception as e:
                LOG.warning("Failed to notify server of client detachment: %s",
                        e, exc_info=self._server.session.log_tracebacks)

            _gdb_log_filter.clear_context()
            LOG.info("Disconnected", extra={'client_index': self.index, 'core_number': self._server.log_core})

    # packet_io wrapper methods
    def send(self, data) -> None:
        self._packet_io.send(data)

    def receive(self, block=True):
        return self._packet_io.receive(block)

    @property
    def is_connection_closed(self) -> bool:
        """@brief Return whether the packet I/O thread detected a closed connection."""
        return self._packet_io is not None and self._packet_io._closed

    def interrupt_clear(self):
        self._packet_io.interrupt_event.clear()

    def is_interrupted(self):
        return self._packet_io.interrupt_event.is_set()

    def set_interrupt(self):
        self._packet_io.interrupt_event.set()

    def set_drop_reply(self, value=True):
        self._packet_io.drop_reply = value

    def set_send_acks(self, enable):
        self._packet_io.set_send_acks(enable)

    def wait_for_interrupt(self, timeout=None):
        return self._packet_io.interrupt_event.wait(timeout)

    # Cleanup resources
    def cleanup(self):
        """
        Gracefully stop the packet I/O handler.
        """
        # Cleanup can be requested by both the client thread and the server thread.
        # Serialize these paths and release the connection resources only once.
        with self._cleanup_lock:
            if self._did_cleanup:
                return
            self._did_cleanup = True

            try:
                try:
                    if self._packet_io is not None:
                        self._packet_io.stop()
                finally:
                    self._connected_socket.close()
            except Exception as e:
                LOG.warning("Failed to stop packet I/O or close socket: %s", e,
                        exc_info=self._server.session.log_tracebacks,
                        extra={'client_index': self.index, 'core_number': self._server.log_core})
            finally:
                self.is_socket_connected = False

    def stop(self, timeout: float = 1.0) -> None:
        self.shutdown_event.set()
        current_thread = threading.current_thread()
        if current_thread is not self:
            self.cleanup()
            if self.is_alive():
                self.join(timeout)

class GDBServer(threading.Thread):
    """@brief GDB remote server thread.

    This class start a GDB server listening a gdb connection on a specific port.
    It implements the RSP (Remote Serial Protocol).
    """

    ## Notification event for the gdbserver beginnning to listen on its RSP port.
    GDBSERVER_START_LISTENING_EVENT = 'gdbserver-start-listening'

    ## Timer delay for sending the notification that the server is listening.
    START_LISTENING_NOTIFY_DELAY = 0.03 # 30 ms

    ## Interval for retrying automatic RTT discovery, in seconds.
    _RTT_DISCOVERY_INTERVAL = 0.010
    ## RTT channel polling interval used by the service thread, in seconds.
    _RTT_POLL_INTERVAL = 0.001
    ## Target state polling interval used by the service thread, in seconds.
    _TARGET_STATE_INTERVAL = 0.010

    def __init__(self, session, core=None,
                 target_running: Optional[bool] = None,
                 rtt_config: Optional[RTTConfig] = None,
                 systemview_config: Union[SystemViewConfig, None, Literal[False]] = False):
        super().__init__(daemon=True)
        self.session = session
        self.board = session.board
        self.log_core = core if len(self.board.target.cores) > 1 else None
        if core is None:
            self.core = 0
            self.target = self.board.target
        else:
            self.core = core
            self.target = self.board.target.cores[core]
        self.name = "gdb-server-core%d" % self.core

        _ports = session.options.get('gdbserver_port')
        if isinstance(_ports, (list, tuple)):
            if len(_ports) <= self.core:
                raise ValueError(f"GDB server for core {self.core} requires a port number in the 'gdbserver_port' list")
            self.port = _ports[self.core]
        else:
            self.port = _ports
            if self.port != 0:
                self.port += self.core

        self.client_sessions: List[GDBClientSession] = []
        # Lock to protect access to the sessions list
        self.client_sessions_lock = threading.Lock()
        self.client_last_index = 0

        self.vector_catch = session.options.get('vector_catch')
        self.target.set_vector_catch(convert_vector_catch(self.vector_catch))
        self.step_into_interrupt = session.options.get('step_into_interrupt')
        self.persist = session.options.get('persist')
        self.enable_semihosting = session.options.get('enable_semihosting')
        self.semihost_use_syscalls = session.options.get('semihost_use_syscalls') # Not subscribed.
        self.serve_local_only = session.options.get('serve_local_only') # Not subscribed.
        self.report_core = session.options.get('report_core_number')
        self.soft_bkpt_as_hard = session.options.get('soft_bkpt_as_hard')

        # Subscribe to changes for those of the above options that make sense to change at runtime.
        self.session.options.subscribe(self._option_did_change, [
                'vector_catch',
                'step_into_interrupt',
                'persist',
                'enable_semihosting',
                'report_core_number',
                'soft_bkpt_as_hard',
                ])

        self.packet_size = 2048
        if target_running is None:
            self._is_halted = self.target.get_state() == Target.State.HALTED
        else:
            self._is_halted = not target_running
        self.flash_loader = None
        self.shutdown_event = threading.Event()
        if core is None:
            self.target_context = self.board.target.get_target_context()
        else:
            self.target_context = self.board.target.get_target_context(core=core)
        self.thread_provider = None
        self.did_init_thread_providers = False
        self.first_run_after_reset_or_flash = True

        # Listening socket - same port for all clients
        self.listen_socket = ListenerSocket(self.port, self.packet_size)
        if not self.serve_local_only:
            # We really should be binding to explicit interfaces, not all available.
            self.listen_socket.host = ''
        self.listen_socket.init()
        # Read back bound port in case auto-assigned (port 0)
        self.port = self.listen_socket.port

        # Coarse grain lock to synchronize activity
        self.lock = threading.RLock()

        self._active_run_client: Optional[GDBClientSession] = None
        self._cleanup_lock = threading.RLock()
        self._did_cleanup = False
        self.rtt_server: Optional[RTTServer] = None
        self._rtt_manager: Optional[RTTManager] = None

        self.session.subscribe(self.event_handler, Target.Event.POST_RESET)

        # Init semihosting and stdio.
        if self.semihost_use_syscalls:
            semihost_io_handler = GDBSyscallIOHandler(self)
        else:
            # Use internal IO handler.
            semihost_io_handler = semihost.InternalSemihostIOHandler()

        # Use stdio handler for semihost console.
        self.stdio_handler = StdioHandler(session=session, core=self.core, eot_enabled=False)
        semihost_console = semihost.ConsoleIOHandler(self.stdio_handler)
        self.semihost = semihost.SemihostAgent(self.target_context, io_handler=semihost_io_handler, console=semihost_console)
        self._semihosting_client = None

        if rtt_config is None:
            try:
                rtt_config = RTTConfig(_session=session, _target=self.target, _core=self.core)
            except Exception as error:
                LOG.warning("Failed to read RTT configuration: %s; RTT disabled", error, exc_info=self.session.log_tracebacks,
                        extra={'core_number': self.core})

        if rtt_config is not None and rtt_config.channels is not None:
            # False requests automatic configuration; None disables SystemView.
            if systemview_config is False:
                systemview_config = None
                try:
                    systemview_config = SystemViewConfig(_session=session)
                except Exception as error:
                    LOG.warning("Failed to process SystemView configuration: %s", error,
                            extra={'core_number': self.core})
            try:
                self._rtt_manager = RTTManager(session=session, core=self.core, rtt_config=rtt_config,
                                               systemview_config=systemview_config)
            except Exception as error:
                LOG.warning("Failed to initialize RTT support: %s; RTT disabled", error, exc_info=self.session.log_tracebacks,
                        extra={'core_number': self.core})

        self._service_thread = threading.Thread(target=self._run_service_thread, daemon=True, name="gdb-service-%d" % self.core,)

        self._init_remote_commands()

        # pylint: disable=invalid-name

        # Command handler table.
        #
        # The dict keys are the first character of the incoming command from gdb. Values are a
        # bi-tuple. The first element is the handler method, and the second element is the start
        # offset of the command string passed to the handler.
        #
        # Start offset values:
        #  0 - Special case: handler method does not take any parameters.
        #  1 - Strip off leading "$" from command.
        #  2 - Strip leading "$" plus character matched through this table.
        #  3+ - Supported, but not very useful.
        #
        self.COMMANDS = {
        #       CMD    HANDLER                   START    DESCRIPTION
                b'!' : (self.extended_remote,    0   ), # Enable extended remote mode.
                b'?' : (self.stop_reason_query,  0   ), # Stop reason query.
                b'c' : (self.resume,             1   ), # Continue (at addr)
                b'C' : (self.resume,             1   ), # Continue with signal.
                b'D' : (self.detach,             1   ), # Detach.
                b'g' : (self.get_registers,      0   ), # Read general registers.
                b'G' : (self.set_registers,      2   ), # Write general registers.
                b'H' : (self.set_thread,         2   ), # Set thread for subsequent operations.
                b'k' : (self.kill,               0   ), # Kill.
                b'm' : (self.get_memory,         2   ), # Read memory.
                b'M' : (self.write_memory_hex,   2   ), # Write memory (hex).
                b'p' : (self.read_register,      2   ), # Read register.
                b'P' : (self.write_register,     2   ), # Write register.
                b'q' : (self.handle_query,       2   ), # General query.
                b'Q' : (self.handle_general_set, 2   ), # General set.
                b'R' : (self.restart,            1   ), # Extended remote restart command.
                b's' : (self.step,               1   ), # Single step.
                b'S' : (self.step,               1   ), # Step with signal.
                b'T' : (self.is_thread_alive,    1   ), # Thread liveness query.
                b'v' : (self.v_command,          2   ), # v command.
                b'X' : (self.write_memory,       2   ), # Write memory (binary).
                b'z' : (self.breakpoint,         1   ), # Insert breakpoint/watchpoint.
                b'Z' : (self.breakpoint,         1   ), # Remove breakpoint/watchpoint.
            }

        self._service_thread.start()

        # pylint: enable=invalid-name

    def trace_flush(self) -> None:
        if self.board.target.trace_enabled:
            try:
                self.board.target.trace_flush(self.target)
            except Exception as error:
                LOG.debug("Failed to flush trace: %s", error, exc_info=self.session.log_tracebacks)

    def trace_capture(self) -> None:
        if self.board.target.trace_enabled:
            try:
                self.board.target.trace_capture(self.target)
            except Exception as error:
                LOG.debug("Failed to capture trace: %s", error, exc_info=self.session.log_tracebacks)

    def _init_remote_commands(self):
        """@brief Initialize the remote command processor infrastructure."""
        # Create command execution context. The output stream will default to stdout
        # but we'll change it to a fresh StringIO prior to running each command.
        #
        # Note we also modify the selected_core property so it is initially set to the gdbserver's core.
        self._command_context = CommandExecutionContext()
        self._command_context.selected_core = self.target
        self._command_context.attach_session(self.session)

        # Add the gdbserver command group.
        self._command_context.command_set.add_command_group('gdbserver')

    def _start_rtt(self) -> None:
        """@brief Discover and configure RTT."""
        _rtt_action = "start RTT server"
        try:
            rtt_server = self._rtt_manager.start_server()
            if rtt_server is not None:
                if self.shutdown_event.is_set():
                    _rtt_action = "stop RTT server during shutdown"
                    rtt_server.stop()
                    return
                self.rtt_server = rtt_server
                _rtt_action = "configure RTT channels"
                self._rtt_manager.configure_channels(stdio_handler=self.stdio_handler)
        except Exception as error:
            LOG.debug("Failed to %s: %s", _rtt_action, error, exc_info=self.session.log_tracebacks)

    def _claim_active_run_client(self, client: GDBClientSession) -> bool:
        """@brief Claim exclusive run ownership."""
        with self.lock:
            if self._active_run_client is not None:
                core_suffix = f"@{self.log_core}" if self.log_core is not None else ""
                LOG.warning("Cannot start execution: Client %d%s owns run control",
                        self._active_run_client.index, core_suffix)
                return False
            self._active_run_client = client
            return True

    def _release_active_run_client(self, client: GDBClientSession) -> None:
        """@brief Release the client's run ownership."""
        with self.lock:
            if self._active_run_client is client:
                self._active_run_client = None

    def _handle_semihosting(self, client: Optional[GDBClientSession] = None) -> bool:
        """@brief Check for and service a semihost request. Called with self.lock held."""
        use_gdb_client = self.semihost_use_syscalls and threading.current_thread() is client
        if use_gdb_client:
            self._semihosting_client = client
        try:
            return self.semihost.check_and_handle_semihost_request()
        finally:
            if use_gdb_client:
                self._semihosting_client = None

    def _read_target_state(self) -> Target.State:
        """@brief Read physical state without publishing an unprocessed halt."""
        with self.lock:
            return self.target.get_state()

    def _read_and_process_target_state(self, client: Optional[GDBClientSession] = None) -> None:
        """@brief Process the observed execution state and transparently resume semihosting.
        Called with self.lock held.
        """
        if not self.target.get_state() == Target.State.HALTED:
            return

        # Handle semihosting could raise an exception, so we mark the target as halted before.
        self._is_halted = True
        if self.enable_semihosting and self._handle_semihosting(client=client):
            self._is_halted = False
            self.target.resume()
        else:
            self.trace_flush()

    def _halt_target(self) -> None:
        """@brief Halt the target, assuming a successful request leaves it halted."""
        with self.lock:
            # Preserve the cached halt state if target.halt() raises.
            self.target.halt()
            self._is_halted = True
            self.trace_flush()

    def _request_stop(self, client: GDBClientSession) -> bool:
        """@brief Halt and classify its halt reason.

        Called with self.lock held.
        """
        self._halt_target()
        halt_reason = self.target.get_halt_reason()
        return halt_reason == Target.HaltReason.DEBUG

    def service_non_stop_client(self, client: GDBClientSession) -> None:
        """@brief Handle a non-stop client's interrupt and pending stop notification."""
        with self.lock:
            if self._active_run_client is not client:
                # Client is not the active run client; drop the interrupt request.
                client.interrupt_clear()
                return

            force_signal = None
            stop_reply = None
            if client.is_interrupted():
                try:
                    if not self._is_halted:
                        halted_by_request = self._request_stop(client)
                        force_signal = signals.SIGINT if halted_by_request else None
                except exceptions.TransferError as error:
                    LOG.error("Failed to halt target: %s; reporting synthetic S%02x (SIGINT)",
                            error, signals.SIGINT, exc_info=self.session.log_tracebacks)
                    # The target may still be running; report SIGINT to complete GDB's Ctrl-C.
                    stop_reply = ('S%02x' % signals.SIGINT).encode()
                finally:
                    client.interrupt_clear()

            if (self._is_halted or stop_reply is not None) and not client._awaiting_vstopped:
                try:
                    self._send_stop_notification(client, forceSignal=force_signal, data=stop_reply)
                except Exception as error:
                    LOG.error("Failed to send stop notification: %s", error, exc_info=self.session.log_tracebacks)

    def _resume_target(self) -> None:
        """@brief Resume the target. Called with self.lock held."""
        try:
            self.target.skip_breakpoint_instruction(exclude_semihosting=self.enable_semihosting)
        except Exception:
            # Resume must still execute even if skipping the breakpoint instruction fails.
            pass
        self.trace_capture()
        # Clear the cached halt first; resume may raise after the core starts.
        self._is_halted = False
        self.target.resume()

    def _run_service_thread(self) -> None:
        """@brief Poll RTT, retry discovery, and read target state."""
        _gdb_log_filter.set_server_context(self.core)
        rtt_poll_error = False

        _fault_retry_limit = self.session.options.get('live.status_fault_retry_timeout')
        fault_retry_timeout = Timeout(_fault_retry_limit)

        now = time.monotonic()
        if self._rtt_manager is not None and self.rtt_server is None:
            rtt_discovery_time = now
        else:
            rtt_discovery_time = float('inf')
        rtt_poll_time = now
        target_state_time = now

        while not self.shutdown_event.is_set():
            with self.lock:
                now = time.monotonic()

                # Discover RTT control block
                if now >= rtt_discovery_time:
                    rtt_discovery_time = now + self._RTT_DISCOVERY_INTERVAL
                    if self._rtt_manager is not None and self.rtt_server is None:
                        self._start_rtt()
                        if self.rtt_server is not None:
                            rtt_discovery_time = float('inf')

                # Poll RTT
                if now >= rtt_poll_time:
                    if self.rtt_server is not None and self.rtt_server.running:
                        rtt_poll_time = now + self._RTT_POLL_INTERVAL
                        try:
                            self.rtt_server.poll()
                            if rtt_poll_error:
                                LOG.info("RTT polling recovered after error")
                                rtt_poll_error = False
                        except (exceptions.TransferError, exceptions.RTTError) as error:
                            if not rtt_poll_error:
                                LOG.warning("Failed to poll RTT: %s", error)
                                rtt_poll_error = True
                        except Exception as error:
                            if not rtt_poll_error:
                                LOG.warning("Failed to poll RTT: %s", error, exc_info=self.session.log_tracebacks)
                                rtt_poll_error = True
                    else:
                        # RTT server might be started by a command; increase the poll interval for discovery.
                        rtt_poll_time = now + self._RTT_DISCOVERY_INTERVAL

                # Check target and handle target state
                if now >= target_state_time:
                    target_state_time = now + self._TARGET_STATE_INTERVAL
                    client = self._active_run_client

                    # Active All-Stop clients are polling target state in their run loops.
                    # The service thread is polling target state for active Non-Stop clients or when no client is active.
                    if not self._is_halted and (client is None or client.non_stop):
                        if fault_retry_timeout.did_time_out:
                            # Transfer error persisted beyond the retry timeout.
                            # Shut down the GDB server instance for this core.
                            LOG.error("Reading and processing target state did not recover within %s s; shutting down GDB server",
                                    _fault_retry_limit)
                            self.shutdown_event.set()
                            return
                        try:
                            self._read_and_process_target_state(client=client)
                            if fault_retry_timeout.is_running:
                                # Target state read succeeded after a transfer error; clear the fault retry timeout.
                                LOG.info("Reading and processing target state recovered")
                                fault_retry_timeout.clear()
                        except exceptions.TransferError as error:
                            if not fault_retry_timeout.is_running:
                                # Start the timeout on the first fault; the next scheduled poll retries.
                                LOG.warning("Failed to read or process target state: %s; retrying (timeout=%s)",
                                        error, "none" if _fault_retry_limit is None else "%s s" % _fault_retry_limit)
                                fault_retry_timeout.start()
                        except Exception as error:
                            LOG.error("Failed to read or process target state: %s; shutting down GDB server", error, exc_info=self.session.log_tracebacks)
                            self.shutdown_event.set()
                            return
                    else:
                        if fault_retry_timeout.is_running:
                            fault_retry_timeout.clear()

            wait_time = min(rtt_discovery_time, rtt_poll_time, target_state_time) - time.monotonic()
            if wait_time <= 0.0:
                # Give the client session thread time to acquire the lock and run.
                wait_time = 0.001
            self.shutdown_event.wait(wait_time)

    def _stop_service_thread(self) -> None:
        """@brief Stop the background service thread."""
        self.shutdown_event.set()
        service_thread = self._service_thread
        if service_thread is None or threading.current_thread() is service_thread:
            return

        if service_thread.is_alive():
            service_thread.join(1.0)
            if service_thread.is_alive():
                LOG.warning("Failed to stop service thread: timeout expired",
                        extra={'core_number': self.core})
                return

        self._service_thread = None

    def stop(self, wait=True):
        self.shutdown_event.set()
        if self.is_alive():
            if wait:
                LOG.debug("Shutdown requested; waiting for thread to exit", extra={'core_number': self.core})
                self.join()
                LOG.info("Stopped", extra={'core_number': self.core})
            else:
                LOG.debug("Shutdown event set", extra={'core_number': self.core})
                LOG.info("Shutdown requested", extra={'core_number': self.core})
        else:
            self._cleanup()

    def _cleanup_client_sessions(self):
        # Stop and clean client sessions
        with self.client_sessions_lock:
            clients = list(self.client_sessions)
        for client in clients:
            try:
                client.stop()
            except Exception as e:
                LOG.warning("Failed to stop: %s", e, exc_info=self.session.log_tracebacks,
                        extra={'client_index': client.index, 'core_number': self.log_core})

            # stop() normally performs cleanup; call it again in case stop() failed before closing the connection.
            try:
                client.cleanup()
            except Exception as e:
                LOG.warning("Failed to clean up: %s", e, exc_info=self.session.log_tracebacks,
                        extra={'client_index': client.index, 'core_number': self.log_core})
            finally:
                with self.client_sessions_lock:
                    if client in self.client_sessions:
                        self.client_sessions.remove(client)

    def _cleanup(self):
        self.shutdown_event.set()
        # stop() and the server thread can both request cleanup, so release resources only once.
        with self._cleanup_lock:
            if self._did_cleanup:
                return
            self._did_cleanup = True

            LOG.debug("Cleaning up", extra={'core_number': self.core})
            try:
                self._cleanup_client_sessions()
            except Exception as e:
                LOG.warning("Failed to clean up client sessions: %s", e, exc_info=self.session.log_tracebacks,
                        extra={'core_number': self.core})

            try:
                self._stop_service_thread()
            except Exception as e:
                LOG.warning("Failed to stop service thread: %s", e, exc_info=self.session.log_tracebacks,
                        extra={'core_number': self.core})

            if self.rtt_server is not None:
                try:
                    self.rtt_server.stop()
                except Exception as e:
                    LOG.warning("Failed to stop RTT server: %s", e, exc_info=self.session.log_tracebacks,
                            extra={'core_number': self.core})
                finally:
                    self.rtt_server = None

            if self.semihost is not None:
                try:
                    self.semihost.cleanup()
                except Exception as e:
                    LOG.warning("Failed to clean up semihosting: %s", e, exc_info=self.session.log_tracebacks,
                            extra={'core_number': self.core})
                finally:
                    self.semihost = None

            if self.stdio_handler is not None:
                try:
                    self.stdio_handler.shutdown()
                except Exception as e:
                    LOG.warning("Failed to shut down stdio: %s", e, exc_info=self.session.log_tracebacks,
                            extra={'core_number': self.core})
                finally:
                    self.stdio_handler = None

            try:
                self.listen_socket.close()
            except Exception as e:
                LOG.warning("Failed to close listener socket: %s", e, exc_info=self.session.log_tracebacks,
                        extra={'core_number': self.core})

    def run(self):
        _gdb_log_filter.set_server_context(self.core)
        LOG.info("Listening on port %d", self.port)

        # Notify listeners that the server is running after a short delay.
        #
        # This timer prevents a race condition where the notification is sent before the server is
        # actually listening. It's not a 100% guarantee, though.
        notify_timer = threading.Timer(self.START_LISTENING_NOTIFY_DELAY, self.session.notify,
                args=(self.GDBSERVER_START_LISTENING_EVENT, self))
        notify_timer.start()

        # Main GDB server loop: listens for incoming GDB client connections.
        try:
            while not self.shutdown_event.is_set():
                # Wait for a GDB client to connect to the TCP socket.
                try:
                    connected_socket = self.listen_socket.accept(0.001)
                except Exception as e:
                    LOG.warning("Failed to accept socket connection on port %d: %s", self.port, e, exc_info=self.session.log_tracebacks)
                    connected_socket = None

                if connected_socket is None:
                    sleep(0.1)
                    continue

                client = None
                index = None
                resume_on_failure = False
                try:
                    with self.client_sessions_lock:
                        self.client_last_index += 1
                        index = self.client_last_index
                    # Open client session
                    client = GDBClientSession(self, connected_socket, index)
                    client.start_packet_io()
                    with self.lock:
                        if self.shutdown_event.is_set():
                            raise RuntimeError("GDB server is shutting down")

                        client.is_attached_to_target = True
                        with self.client_sessions_lock:
                            self.client_sessions.append(client)

                        # Make sure the target is halted. Otherwise gdb gets easily confused.
                        if not self._is_halted:
                            resume_on_failure = True
                        self._halt_target()

                    # Start the client command loop after target attachment.
                    client.start()

                except Exception as e:
                    client_id = str(index) if index is not None else "?"
                    if self.log_core is not None:
                        client_id += f"@{self.log_core}"
                    LOG.error("Failed to start Client %s on port %d: %s",
                            client_id, self.port, e, exc_info=self.session.log_tracebacks)

                    if client is not None:
                        try:
                            client.stop()
                        except:
                            pass
                        try:
                            client.cleanup()
                        except:
                            pass
                        with self.lock:
                            if resume_on_failure:
                                try:
                                    self._resume_target()
                                except Exception as cleanup_error:
                                    LOG.error("Failed to resume target after Client %s startup failure on port %d: %s",
                                                client_id, self.port, cleanup_error, exc_info=self.session.log_tracebacks)
                            client.is_attached_to_target = False
                            with self.client_sessions_lock:
                                if client in self.client_sessions:
                                    self.client_sessions.remove(client)
                    else:
                        # Client construction failed, so only the accepted socket needs cleanup.
                        try:
                            connected_socket.close()
                        except Exception:
                            pass
        finally:
            LOG.debug("Exiting (port=%d)", self.port)
            self._cleanup()

    def notify_client_detached(self, client: GDBClientSession):
        """
        Called when a client session detaches from target.
        """
        with self.lock, self.client_sessions_lock:
            # Mark client detached from program
            was_attached = client.is_attached_to_target
            client.is_attached_to_target = False
            client._awaiting_vstopped = False
            self._release_active_run_client(client)

            # Client is detached from the target. If its socket connection is closed, remove it from the session list.
            if client in self.client_sessions and not client.is_socket_connected:
                LOG.debug("Removing from session list")
                self.client_sessions.remove(client)

            # Resume target if no client is attached to program
            if was_attached and not any(c.is_attached_to_target for c in self.client_sessions):
                self.thread_provider = None
                self.did_init_thread_providers = False
                self.first_run_after_reset_or_flash = True

                # Resume target when no clients are connected.
                try:
                    self._resume_target()
                except Exception as e:
                    LOG.error("Failed to resume target after client detachment: %s", e, exc_info=self.session.log_tracebacks)

            # Decide server lifecycle on connected sessions
            if not self.client_sessions and not self.persist:
                self.shutdown_event.set()

    def handle_message(self, client, msg):
        try:
            assert msg[0:1] == b'$', "invalid first char of message != $"

            try:
                handler, msgStart = self.COMMANDS[msg[1:2]]
            except (KeyError, IndexError):
                LOG.error("Unknown RSP command: %r", to_str_safe(msg[1:2]))
                return self.create_rsp_packet(b"")

            with self.lock:
                if msgStart == 0:
                    reply = handler(client)
                else:
                    reply = handler(client, msg[msgStart:])

            return reply

        except Exception as e:
            LOG.error("Failed to process RSP packet %r: %s", msg, e, exc_info=self.session.log_tracebacks)
            return self.create_rsp_packet(b"E01")

    def extended_remote(self, client):
        LOG.debug("Command: Extended mode")
        client.is_extended_remote = True
        return self.create_rsp_packet(b"OK")

    def detach(self, client, data):
        LOG.debug("Command: Detach")
        # In extended-remote mode, detach should detach from the program but not close the connection. gdb assumes
        # the server connection is still valid.
        try:
            if client.is_extended_remote:
                self.notify_client_detached(client)
            else:
                # In normal mode, close the connection and stop the client thread
                client.stop()
        except Exception as e:
            LOG.warning("Command: Detach: Failed to detach: %s", e, exc_info=self.session.log_tracebacks)
        # Ensure we return OK to gdb even if an error occurred.
        return self.create_rsp_packet(b"OK")

    def kill(self, client):
        LOG.debug("Command: Kill")
        if not client.is_extended_remote:
            # In normal mode, close the connection and stop the client thread
            try:
                client.stop()
            except Exception as e:
                LOG.warning("Command: Kill: Failed to stop client: %s", e, exc_info=self.session.log_tracebacks)
        # No reply for 'k' command.

    def restart(self, client, data):
        LOG.debug("Command: Restart")

        try:
            client.is_attached_to_target = True
            was_halted = self._is_halted
            self.target.reset_and_halt()
            self._is_halted = True
            if not was_halted:
                self.trace_flush()
        except Exception as e:
            LOG.error("Command: Restart: Failed to reset and halt target: %s", e, exc_info=self.session.log_tracebacks)
        # No reply for 'R' command.

    def breakpoint(self, client, data):
        # handle breakpoint/watchpoint commands
        split = data.split(b'#')[0].split(b',')
        addr = int(split[1], 16)

        # handle software breakpoint Z0/z0
        if data[1:2] == b'0':
            if data[0:1] == b'Z':
                bkpt_type = Target.BreakpointType.HW if self.soft_bkpt_as_hard else Target.BreakpointType.SW
                _configured_type = "hardware" if self.soft_bkpt_as_hard else "software"
                LOG.debug("Command: Set breakpoint (addr=0x%08x, requested_type=software, configured_type=%s)",
                        addr, _configured_type)
                if not self.target.set_breakpoint(addr, bkpt_type):
                    LOG.debug("Command: Set breakpoint (addr=0x%08x, requested_type=software, configured_type=%s): Failed to accept breakpoint request",
                            addr, _configured_type)
                    return self.create_rsp_packet(b'E01') #EPERM
            else:
                LOG.debug("Command: Clear breakpoint (addr=0x%08x, requested_type=software)", addr)
                self.target.remove_breakpoint(addr)
                if not self._commit_breakpoint_removal(addr):
                    return self.create_rsp_packet(b'E01')
            return self.create_rsp_packet(b"OK")

        # handle hardware breakpoint Z1/z1
        if data[1:2] == b'1':
            if data[0:1] == b'Z':
                LOG.debug("Command: Set breakpoint (addr=0x%08x, requested_type=hardware, configured_type=hardware)", addr)
                if self.target.set_breakpoint(addr, Target.BreakpointType.HW) is False:
                    LOG.debug("Command: Set breakpoint (addr=0x%08x, requested_type=hardware, configured_type=hardware): Failed to accept breakpoint request", addr)
                    return self.create_rsp_packet(b'E01') #EPERM
            else:
                LOG.debug("Command: Clear breakpoint (addr=0x%08x, requested_type=hardware)", addr)
                self.target.remove_breakpoint(addr)
                if not self._commit_breakpoint_removal(addr):
                    return self.create_rsp_packet(b'E01')
            return self.create_rsp_packet(b"OK")

        # handle hardware watchpoint Z2/z2/Z3/z3/Z4/z4
        if data[1:2] == b'2':
            # Write-only watch
            watchpoint_type = Target.WatchpointType.WRITE
        elif data[1:2] == b'3':
            # Read-only watch
            watchpoint_type = Target.WatchpointType.READ
        elif data[1:2] == b'4':
            # Read-Write watch
            watchpoint_type = Target.WatchpointType.READ_WRITE
        else:
            LOG.debug("Command: Breakpoint/watchpoint: Invalid command %r", to_str_safe(data[0:2]))
            return self.create_rsp_packet(b'E01') #EPERM

        _WP_NAMES = {
            Target.WatchpointType.WRITE: "write",
            Target.WatchpointType.READ: "read",
            Target.WatchpointType.READ_WRITE: "access",
        }

        size = int(split[2], 16)
        if data[0:1] == b'Z':
            LOG.debug("Command: Set %s watchpoint (addr=0x%08x, size=%d)", _WP_NAMES[watchpoint_type], addr, size)
            if self.target.set_watchpoint(addr, size, watchpoint_type) is False:
                LOG.debug("Command: Set %s watchpoint (addr=0x%08x, size=%d): Failed to set watchpoint", _WP_NAMES[watchpoint_type], addr, size)
                return self.create_rsp_packet(b'E01') #EPERM
        else:
            LOG.debug("Command: Clear %s watchpoint (addr=0x%08x, size=%d)", _WP_NAMES[watchpoint_type], addr, size)
            self.target.remove_watchpoint(addr, size, watchpoint_type)
        return self.create_rsp_packet(b"OK")

    def _commit_breakpoint_removal(self, addr: int) -> bool:
        """@brief Commit pending breakpoint removals to the target before acknowledging gdb.

        A removal that is acknowledged with OK while the core is halted must already have reached
        the target, so a session that ends without a further resume or step cannot leave a deleted
        breakpoint armed. Pending additions stay deferred until the next resume or step. A removal
        that arrives while the core is running (non-stop mode) stays pending, as before.

        @return True if OK may be sent, False if the removal failed and E01 must be sent.
        """
        bp_manager = getattr(self.target, 'bp_manager', None)
        if bp_manager is None:
            return True
        try:
            bp_manager.flush_removals()
            return True
        except exceptions.Error as e:
            LOG.error("Command: Clear breakpoint (addr=0x%08x): failed to commit removal to target: %s",
                      addr, e, exc_info=self.session.log_tracebacks)
            return False

    def set_thread(self, client, data):
        op = data[0:1]
        thread_id = _parse_thread_id(data[1:-3])
        LOG.debug("Command: Set thread (thread_id=%s, operation=%s)",
                  ("0x%08x" % thread_id) if thread_id >= 0 else str(thread_id), to_str_safe(op))

        if not self.is_threading_enabled():
            LOG.debug("Command: Set thread: Threading not enabled")
            return self.create_rsp_packet(b'OK')

        if not (thread_id in (0, -1) or self.thread_provider.is_valid_thread_id(thread_id)):
            LOG.debug("Command: Set thread (thread_id=0x%08x): Invalid thread ID", thread_id)
            return self.create_rsp_packet(b'E01')

        if op == b'c':
            pass
        elif op == b'g':
            if thread_id == -1:
                client.target_facade.set_context(self.target_context)
            else:
                if thread_id == 0:
                    thread = self.thread_provider.current_thread
                    thread_id = thread.unique_id
                else:
                    thread = self.thread_provider.get_thread(thread_id)
                client.target_facade.set_context(thread.context)
        else:
            LOG.debug("Command: Set thread (thread_id=%s, operation=%s): Invalid thread operation",
                      ("0x%08x" % thread_id) if thread_id >= 0 else str(thread_id), to_str_safe(op))
            return self.create_rsp_packet(b'E01')

        return self.create_rsp_packet(b'OK')

    def is_thread_alive(self, client, data):
        threadId = _parse_thread_id(data[1:-3])

        if self.is_threading_enabled():
            isAlive = self.thread_provider.is_valid_thread_id(threadId)
        else:
            isAlive = (threadId == 1)

        if isAlive:
            LOG.debug("Command: Is thread alive (thread_id=0x%08x): OK", threadId)
            return self.create_rsp_packet(b'OK')
        else:
            LOG.debug("Command: Is thread alive (thread_id=0x%08x): Not alive (E00)", threadId)
            return self.create_rsp_packet(b'E00')

    def stop_reason_query(self, client):
        LOG.debug("Command: Query stop reason")

        # In non-stop mode, if no threads are stopped we need to reply with OK.
        if client.non_stop and not self._is_halted:
            # This query completes any previous stop sequence. Preserve ownership
            # of an ongoing run that has not reported a stop yet.
            if client._awaiting_vstopped:
                client._awaiting_vstopped = False
                self._release_active_run_client(client)
            return self.create_rsp_packet(b"OK")

        response = self.create_rsp_packet(self.get_t_response(client))
        if client.non_stop:
            # The synchronous stop reply starts a sequence completed by vStopped.
            client._awaiting_vstopped = True
        return response

    def _get_resume_step_addr(self, data):
        data = data.split(b'#')[0]
        if b';' not in data:
            return None
        # c[;addr]
        if data[0:1] in (b'c', b's'):
            addr = int(data[2:], base=16)
        # Csig[;addr]
        elif data[0:1] in (b'C', b'S'):
            addr = int(data[1:].split(b';')[1], base=16)
        # else:
        #     # Address is currently ignored - no need to log error
        #     LOG.error("Invalid step address received from gdb")
        return addr

    def resume(self, client, data):
        if client.non_stop:
            return self.create_rsp_packet(b'')
        if not self._claim_active_run_client(client):
            return self.create_rsp_packet(b'E01')

        try:
            return self._resume(client, data)
        finally:
            self._release_active_run_client(client)

    def _resume(self, client, data):
        """@brief Continue with run ownership claimed and self.lock held."""
        if data and data[0:1] in (b'c', b'C'):
            addr = self._get_resume_step_addr(data)
            if addr:
                LOG.debug("Command: Continue (addr=0x%08x): Address is ignored", addr)
            else:
                LOG.debug("Command: Continue")

        self._resume_target()
        LOG.debug("Target resumed")

        if self.first_run_after_reset_or_flash:
            self.first_run_after_reset_or_flash = False
            if self.thread_provider is not None:
                self.thread_provider.read_from_target = True

        rsp = b''

        # Timeout used only if the target starts returning faults. The is_running property of this timeout
        # also serves as a flag that a fault occurred and we're attempting to retry.
        _fault_retry_limit = self.session.options.get('debug.status_fault_retry_timeout')
        fault_retry_timeout = Timeout(_fault_retry_limit)

        while fault_retry_timeout.check():
            if self.shutdown_event.is_set():
                client.interrupt_clear()
                return self.create_rsp_packet(rsp)

            # Yield between polls so other clients and RTT can use the target, and wake immediately on Ctrl-C.
            self.lock.release()
            client.wait_for_interrupt(0.01)
            self.lock.acquire()

            if client.shutdown_event.is_set() or client.is_connection_closed:
                return None

            if client.is_interrupted():
                LOG.debug("Ctrl-C received; halting target")

                # Be careful about reading the target state. If we previously got a fault (the timeout
                # is running) then ignore the error. In all cases we still return SIGINT.
                try:
                    halted_by_request = self._request_stop(client)
                    force_signal = signals.SIGINT if halted_by_request else None
                    rsp = self.get_t_response(client, forceSignal=force_signal)
                except exceptions.TransferError as e:
                    # Note: if the target is not actually halted, gdb can get confused from this point on.
                    # But there's not much we can do if we're getting faults attempting to control it.
                    if not fault_retry_timeout.is_running:
                        LOG.error("Failed to halt target: %s; reporting synthetic S%02x (SIGINT)",
                                e, signals.SIGINT, exc_info=self.session.log_tracebacks)
                    rsp = ('S%02x' % signals.SIGINT).encode()
                finally:
                    client.interrupt_clear()
                break

            try:
                if not self._is_halted:
                    self._read_and_process_target_state(client=client)
                if client.shutdown_event.is_set() or client.is_connection_closed:
                    return None
                if self._is_halted:
                    pc = self.target_context.read_core_register('pc')
                    LOG.debug("Target halted (pc=0x%08x)", pc)
                    rsp = self.get_t_response(client)
                if fault_retry_timeout.is_running:
                    LOG.info("Reading and processing target state recovered")
                    fault_retry_timeout.clear()
                if self._is_halted:
                    break
            except exceptions.TransferError as e:
                # If we get any sort of transfer error or fault while checking target status, then start
                # a timeout running. Upon a later successful target access, the timeout is cleared. In the event
                # that the timeout expires, this loop is exited and an error raised to gdb.
                if not fault_retry_timeout.is_running:
                    LOG.warning("Failed to read or process target state: %s; retrying (timeout=%s)",
                            e, "none" if _fault_retry_limit is None else "%s s" % _fault_retry_limit)
                    fault_retry_timeout.start()
            except exceptions.Error as e:
                if not self._is_halted:
                    try:
                        self._halt_target()
                    except exceptions.Error:
                        pass
                LOG.warning("Failed to read or process target state: %s", e, exc_info=self.session.log_tracebacks)
                # This exception was not a transfer error, so reading the target state should be ok.
                rsp = ('S%02x' % client.target_facade.get_signal_value()).encode()
                break

        # Check if we exited the above loop due to a timeout after a fault.
        if fault_retry_timeout.did_time_out:
            LOG.error("Reading and processing target state did not recover within %s s; reporting synthetic S%02x (SIGSEGV)",
                    _fault_retry_limit, signals.SIGSEGV)
            rsp = ('S%02x' % signals.SIGSEGV).encode()

        return self.create_rsp_packet(rsp)

    def _execute_step(self, client: GDBClientSession, start=0, end=0) -> None:
        """@brief Step until a visible halt or the end of a range. Called with self.lock held."""
        try:
            if self.target.skip_breakpoint_instruction(exclude_semihosting=self.enable_semihosting):
                if start == end or not (start <= self.target_context.read_core_register('pc') < end):
                    return
        except Exception:
            # Step must still execute even if skipping the breakpoint instruction fails.
            pass

        self.trace_capture()
        while not (client.is_connection_closed or client.shutdown_event.is_set() or client.is_interrupted()):
            self.target.step(not self.step_into_interrupt, start, end, hook_cb=client.is_interrupted)
            if not (self.enable_semihosting and self._handle_semihosting(client=client)):
                break
            pc = self.target_context.read_core_register('pc')
            if start == end or not (start <= pc < end):
                break
        self.trace_flush()

    def step(self, client, data):
        if not self._claim_active_run_client(client):
            return self.create_rsp_packet(b'E01')

        try:
            addr = self._get_resume_step_addr(data)
            if addr:
                LOG.debug("Command: Step (addr=0x%08x): Address is ignored", addr)
            else:
                LOG.debug("Command: Step")

            self._execute_step(client)

            if client.is_interrupted():
                LOG.debug("Ctrl-C received during step")
                force_signal = signals.SIGINT
                client.interrupt_clear()
            else:
                force_signal = None
            return self.create_rsp_packet(self.get_t_response(client, forceSignal=force_signal))
        finally:
            self._release_active_run_client(client)

    def _send_stop_notification(self, client, forceSignal=None, data=None) -> None:
        """@brief Send a stop notification and mark its vStopped acknowledgement pending.

        The caller must verify run ownership and that no stop reply is pending.
        """
        with self.lock:
            LOG.debug("Notification: Stop")
            if data is None:
                data = self.get_t_response(client, forceSignal=forceSignal)
            payload = b'Stop:' + data
            packet = b'%' + payload + b'#' + checksum(payload)
            client._awaiting_vstopped = True
            client.send(packet)

    def v_command(self, client, data):
        cmd = data.split(b'#')[0]

        # Flash command.
        if cmd.startswith(b'Flash'):
            return self.flash_op(data)

        # vCont capabilities query.
        elif b'Cont?' == cmd:
            response = b"vCont;c;C;s;S;r;t"
            LOG.debug("Command: Query vCont actions: %s", to_str_safe(response))
            return self.create_rsp_packet(response)

        # vCont, thread action command.
        elif cmd.startswith(b'Cont'):
            return self.v_cont(client, cmd)

        # vStopped, part of thread stop state notification sequence.
        elif b'Stopped' in cmd:
            # Because we only support one thread for now, we can just reply OK to vStopped.
            LOG.debug("Command: vStopped")
            if client._awaiting_vstopped:
                client._awaiting_vstopped = False
                self._release_active_run_client(client)
            return self.create_rsp_packet(b"OK")

        LOG.debug("Command: v%s: Unknown command", to_str_safe(cmd))
        return self.create_rsp_packet(b"")

    # Example: $vCont;s:1;c#c1
    def v_cont(self, client, cmd):
        ops = cmd.split(b';')[1:] # split and remove 'Cont' from list
        if not ops:
            LOG.debug("Command: vCont: No operations")
            return self.create_rsp_packet(b"OK")

        # Maps the thread unique ID to an action char (byte).
        thread_actions: Dict[int, Optional[bytes]] = {}

        if self.is_threading_enabled():
            threads = self.thread_provider.get_threads()
            for k in threads:
                thread_actions[k.unique_id] = None
            currentThread = self.thread_provider.get_current_thread_id()
        else:
            thread_actions[1] = None # our only thread
            currentThread = 1
        default_action = None

        for op in ops:
            args = op.split(b':')
            action = args[0]
            if len(args) > 1:
                thread_id = _parse_thread_id(args[1])
                if thread_id == -1 or thread_id == 0:
                    thread_id = currentThread
                thread_actions[thread_id] = action
            else:
                default_action = action

        # Only the current thread is supported at the moment.
        if thread_actions[currentThread] is None:
            if default_action is None:
                LOG.debug("Command: vCont (thread_id=0x%08x): No action for current thread", currentThread)
                return self.create_rsp_packet(b'E01')
            thread_actions[currentThread] = default_action

        action = thread_actions[currentThread]
        if (client.non_stop and self._active_run_client is client and
            action[0:1] in (b'c', b'C', b's', b'S', b'r')):
            action_name = "continue" if action[0:1] in (b'c', b'C') else "step"
            LOG.debug("Command: vCont (thread_id=0x%08x, action=%s): Skipped; run control already owned",
                    currentThread, action_name)
            return self.create_rsp_packet(b"OK")

        if action[0:1] in (b'c', b'C'):
            LOG.debug("Command: vCont (thread_id=0x%08x, action=continue)", currentThread)
            if client.non_stop:
                if not self._claim_active_run_client(client):
                    return self.create_rsp_packet(b'E01')
                try:
                    self._resume_target()
                except Exception:
                    self._release_active_run_client(client)
                    raise
                return self.create_rsp_packet(b"OK")
            else:
                return self.resume(client, None)
        elif action[0:1] in (b's', b'S', b'r'):
            start = 0
            end = 0
            if action[0:1] == b'r':
                start, end = [int(addr, base=16) for addr in action[1:].split(b',')]
                LOG.debug("Command: vCont (thread_id=0x%08x, action=step, start=0x%08x, end=0x%08x)", currentThread, start, end)
            else:
                LOG.debug("Command: vCont (thread_id=0x%08x, action=step)", currentThread)
            if not self._claim_active_run_client(client):
                return self.create_rsp_packet(b'E01')
            release_run_client = True
            try:
                self._execute_step(client, start, end)

                if client.is_interrupted():
                    force_signal = signals.SIGINT
                    client.interrupt_clear()
                else:
                    force_signal = None

                if not client.non_stop:
                    return self.create_rsp_packet(self.get_t_response(client, forceSignal=force_signal))

                client.send(self.create_rsp_packet(b"OK"))
                # Keep ownership until GDB acknowledges the stop with vStopped.
                release_run_client = False
                if not client._awaiting_vstopped:
                    try:
                        self._send_stop_notification(client, forceSignal=force_signal)
                    except Exception as error:
                        LOG.error("Failed to send stop notification: %s", error, exc_info=self.session.log_tracebacks)
                return None
            finally:
                if release_run_client:
                    self._release_active_run_client(client)
        elif action == b't':
            LOG.debug("Command: vCont (thread_id=0x%08x, action=stop)", currentThread)
            # Must ignore t command in all-stop mode.
            if not client.non_stop:
                return self.create_rsp_packet(b"")
            if self._is_halted or client._awaiting_vstopped:
                return self.create_rsp_packet(b"OK")
            if client != self._active_run_client:
                return self.create_rsp_packet(b'E01')

            force_signal = None
            stop_reply = None
            try:
                halted_by_request = self._request_stop(client)
                force_signal = 0 if halted_by_request else None
            except exceptions.TransferError as error:
                LOG.error("Command: vCont (thread_id=0x%08x, action=stop): Failed to stop target: %s", currentThread, error, exc_info=self.session.log_tracebacks)
                # The target may still be running; report signal zero to complete GDB's stop request.
                stop_reply = b'S00'
            except exceptions.Error as error:
                LOG.error("Command: vCont (thread_id=0x%08x, action=stop): Failed to stop target: %s", currentThread, error, exc_info=self.session.log_tracebacks)
                return self.create_rsp_packet(b'E01')

            # Acknowledge vCont;t first; report the stop separately with %Stop.
            client.send(self.create_rsp_packet(b"OK"))
            try:
                self._send_stop_notification(client, forceSignal=force_signal, data=stop_reply)
            except Exception as error:
                # The command was already acknowledged, so do not return a second response.
                LOG.error("Failed to send stop notification: %s", error, exc_info=self.session.log_tracebacks)
            return None
        else:
            LOG.warning("Command: vCont (thread_id=0x%08x, action=%r): Unsupported action", currentThread, to_str_safe(action))

    def flash_op(self, data):
        ops = data.split(b':')[0]

        # Select current core
        if self.board.target.selected_core != self.core:
            self.board.target.selected_core = self.core

        if ops == b'FlashErase':
            LOG.debug("Command: Flash erase")
            return self.create_rsp_packet(b"OK")

        elif ops == b'FlashWrite':
            write_addr = int(data.split(b':')[1], 16)
            LOG.debug("Command: Flash write (addr=0x%08x)", write_addr)
            # search for second ':' (beginning of data encoded in the message)
            second_colon = 0
            idx_begin = 0
            while second_colon != 2:
                if data[idx_begin:idx_begin+1] == b':':
                    second_colon += 1
                idx_begin += 1

            # Get flash loader if there isn't one already
            if self.flash_loader is None:
                self.flash_loader = FlashLoader(self.session)

            # Add data to flash loader
            self.flash_loader.add_data(write_addr, unescape(data[idx_begin:len(data) - 3]))

            return self.create_rsp_packet(b"OK")

        # we need to flash everything
        elif b'FlashDone' in ops :
            LOG.debug("Command: Flash done")
            # Only program if we received data.
            if self.flash_loader is not None:
                try:
                    # Write all buffered flash contents.
                    self.flash_loader.commit()
                finally:
                    # Set flash loader to None so that on the next flash command a new
                    # object is used.
                    self.flash_loader = None

            self.first_run_after_reset_or_flash = True
            if self.thread_provider is not None:
                self.thread_provider.read_from_target = False

            return self.create_rsp_packet(b"OK")

        return None

    def get_memory(self, client, data):
        split = data.split(b',')
        addr = int(split[0], 16)
        length = split[1].split(b'#')[0]
        length = int(length, 16)

        TRACE_MEM.debug("Command: Read memory (addr=0x%08x, len=%d)", addr, length)

        try:
            mem = self.target_context.read_memory_block8(addr, length)
            # Flush so an exception is thrown now if invalid memory was accesses
            self.target_context.flush()
            val = hex_encode(bytearray(mem))
        except exceptions.TransferError as e:
            LOG.debug("Command: Read memory (addr=0x%08x, len=%d): Failed to read memory: %s", addr, length, str(e))
            val = b'E01' #EPERM
        return self.create_rsp_packet(val)

    def write_memory_hex(self, client, data):
        split = data.split(b',')
        addr = int(split[0], 16)

        split = split[1].split(b':')
        length = int(split[0], 16)

        split = split[1].split(b'#')
        data = hex_to_byte_list(split[0])

        TRACE_MEM.debug("Command: Write memory (addr=0x%08x, len=%d, encoding=hex)", addr, length)

        try:
            if length > 0:
                self.target_context.write_memory_block8(addr, data)
                # Flush so an exception is thrown now if invalid memory was accessed
                self.target_context.flush()
            resp = b"OK"
        except exceptions.TransferError as e:
            LOG.debug("Command: Write memory (addr=0x%08x, len=%d, encoding=hex): Failed to write memory: %s", addr, length, str(e))
            resp = b'E01' #EPERM

        return self.create_rsp_packet(resp)

    def write_memory(self, client, data):
        split = data.split(b',')
        addr = int(split[0], 16)
        length = int(split[1].split(b':')[0], 16)

        idx_begin = data.index(b':') + 1
        data = data[idx_begin:len(data) - 3]
        data = unescape(data)

        TRACE_MEM.debug("Command: Write memory (addr=0x%08x, len=%d)", addr, length)

        try:
            if length > 0:
                self.target_context.write_memory_block8(addr, data)
                # Flush so an exception is thrown now if invalid memory was accessed
                self.target_context.flush()
            resp = b"OK"
        except exceptions.TransferError as e:
            LOG.debug("Command: Write memory (addr=0x%08x, len=%d): Failed to write memory: %s", addr, length, str(e))
            resp = b'E01' #EPERM

        return self.create_rsp_packet(resp)

    def read_register(self, client, which):
        TRACE_MEM.debug("Command: Read register (reg_num=0x%x)", which)
        return self.create_rsp_packet(client.target_facade.get_register(which))

    def write_register(self, client, data):
        reg = int(data.split(b'=')[0], 16)
        val = data.split(b'=')[1].split(b'#')[0]
        TRACE_MEM.debug("Command: Write register (reg_num=0x%x, value=%s)", reg, to_str_safe(val))
        client.target_facade.set_register(reg, val)
        return self.create_rsp_packet(b"OK")

    def get_registers(self, client):
        TRACE_MEM.debug("Command: Read general registers")
        return self.create_rsp_packet(client.target_facade.get_register_context())

    def set_registers(self, client, data):
        TRACE_MEM.debug("Command: Write general registers (registers_data=%s)", to_str_safe(data))
        client.target_facade.set_register_context(data)
        return self.create_rsp_packet(b"OK")

    def handle_query(self, client, msg):
        query = msg.split(b'#', 1)[0].split(b':')

        if query is None:
            LOG.warning("Command: General query: Malformed packet received")
            return None

        if query[0] == b'Supported':
            # Save features sent by gdb.
            client.gdb_features = query[1].split(b';')

            # Build our list of features.
            features = [b'qXfer:features:read+', b'QStartNoAckMode+', b'qXfer:threads:read+']
            if not self.semihost_use_syscalls:
                features.append(b'QNonStop+')
            features.append(b'PacketSize=' + (hex(self.packet_size).encode())[2:])
            if client.target_facade.get_memory_map_xml() is not None:
                features.append(b'qXfer:memory-map:read+')
            resp = b';'.join(features)
            LOG.debug("Command: Query supported features (gdb_features=%s): %s", client.gdb_features, features)
            return self.create_rsp_packet(resp)

        elif query[0] == b'Xfer':
            # qXfer:<object>:read:<annex>:<offset>,<length>
            if query[2] == b'read':
                data = query[4].split(b',')
                resp = self.handle_query_xml(client, query[1], query[3], int(data[0], 16), int(data[1].split(b'#')[0], 16))
                return self.create_rsp_packet(resp)
            else:
                LOG.debug("Command: Query Xfer:%s:%s: Unsupported request", to_str_safe(query[1]), to_str_safe(query[2]))
                # Must return an empty packet for an unrecognized qXfer.
                return self.create_rsp_packet(b"")

        elif query[0] == b'C':
            if not self.is_threading_enabled():
                thread_id = 1
            else:
                thread_id = self.thread_provider.get_current_thread_id()
            LOG.debug("Command: Query current thread ID: 0x%08x", thread_id)
            return self.create_rsp_packet(("QC%x" % thread_id).encode())

        elif query[0].find(b'Attached') != -1:
            LOG.debug("Command: Query attached: 1")
            return self.create_rsp_packet(b"1")

        elif query[0].find(b'TStatus') != -1:
            LOG.debug("Command: Query TStatus: Not supported")
            return self.create_rsp_packet(b"")

        elif query[0].find(b'Tf') != -1:
            LOG.debug("Command: Query Tf: Not supported")
            return self.create_rsp_packet(b"")

        elif b'Offsets' in query[0]:
            resp = b"Text=0;Data=0;Bss=0"
            LOG.debug("Command: Query offsets: %s", to_str_safe(resp))
            return self.create_rsp_packet(resp)

        elif b'Symbol' in query[0]:
            LOG.debug("Command: Query Symbol")
            if self.did_init_thread_providers:
                return self.create_rsp_packet(b"OK")
            return self.init_thread_providers(client)

        elif query[0].startswith(b'Rcmd,'):
            cmd = hex_decode(query[0][5:].split(b'#')[0])
            return self.handle_remote_command(cmd)

        else:
            LOG.debug("Command: Query %s: Not supported",  to_str_safe(query[0]))
            return self.create_rsp_packet(b"")

    def init_thread_providers(self, client):
        if not self.session.options.get('rtos.enable'):
            LOG.debug("RTOS loading disabled by option")
            return self.create_rsp_packet(b"OK")

        forced_rtos_name = self.session.options.get('rtos.name')
        if forced_rtos_name and (forced_rtos_name not in RTOS.keys()):
            LOG.warning("Specified RTOS plugin '%s' not found", to_str_safe(forced_rtos_name))
            return self.create_rsp_packet(b"OK")

        symbol_provider = GDBSymbolProvider(self, client)

        LOG.debug("Attempting to load RTOS plugins")
        for rtos_name, rtos_class in RTOS.items():
            if (forced_rtos_name is not None) and (rtos_name != forced_rtos_name):
                continue
            try:
                LOG.debug("Attempting to load RTOS plugin '%s'", rtos_name)
                rtos = rtos_class(self.target)
                if rtos.init(symbol_provider):
                    LOG.info("Loaded RTOS plugin '%s'", rtos_name)
                    self.thread_provider = rtos
                    break
                elif forced_rtos_name is not None:
                    LOG.warning("Failed to load specified RTOS plugin '%s'", rtos_name)
            except exceptions.Error as e:
                LOG.warning("Failed to look up RTOS symbols: %s", e, exc_info=self.session.log_tracebacks)

        self.did_init_thread_providers = True

        # Done with symbol processing.
        return self.create_rsp_packet(b"OK")

    def get_symbol(self, client, name: bytes) -> Optional[int]:
        try:
            # Send the symbol request.
            request = self.create_rsp_packet(b'qSymbol:' + hex_encode(name))
            client.send(request)

            # Read a packet.
            try:
                packet = client.receive()
            except ConnectionClosedException:
                LOG.warning("Connection closed during GDB lookup of symbol '%s'", to_str_safe(name))
                client.is_socket_connected = False
                return None
            assert packet is not None

            # Parse symbol value reply packet.
            packet = packet[1:-3]
            if not packet.startswith(b'qSymbol:'):
                LOG.warning("Unexpected response from GDB for symbol value request")
                return None
            packet = packet[8:]
            sym_value, sym_name = packet.split(b':')

            sym_name = hex_decode(sym_name)
            if sym_name != name:
                LOG.warning("GDB symbol reply has an unexpected name (expected='%s', received='%s')",
                        to_str_safe(name), to_str_safe(sym_name))
                return None
            if sym_value:
                sym_value = hex8_to_u32le(sym_value)
            else:
                return None
            return sym_value
        except Exception as e:
            LOG.warning("Failed to get value of symbol '%s' from GDB: %s", to_str_safe(name), e, exc_info=self.session.log_tracebacks)
            return None

    def handle_remote_command(self, cmd):
        """@brief Pass remote commands to the commander command processor."""
        # Convert the command line to a string.
        cmd = to_str_safe(cmd)
        LOG.debug("Command: Remote (cmd=%r)", cmd)

        # Create a new stream to collect the command output.
        stream = io.StringIO()
        self._command_context.output_stream = stream

        # TODO run this in a separate thread so we can cancel the command with ^C from gdb?
        try:
            # Run command and collect output.
            self._command_context.process_command_line(cmd)
        except exceptions.CommandError as err:
            stream.write("Error: %s\n" % err)
        except ToolExitException:
            stream.write("Error: cannot exit gdbserver\n")
        except exceptions.TransferError as err:
            stream.write("Transfer failed: %s\n" % err)
            LOG.warning("Command: Remote (cmd=%r): Failed to execute command (transfer error): %s", cmd, err,
                    exc_info=self.session.log_tracebacks)
        except Exception as err:
            stream.write("Unexpected error: %s\n" % err)
            LOG.warning("Command: Remote (cmd=%r): Failed to execute command (unexpected error): %s", cmd, err,
                    exc_info=self.session.log_tracebacks)

        # Convert back to bytes, hex encode, then return the response packet.
        output = stream.getvalue()
        if not output:
            output = "OK\n"
        response = hex_encode(to_bytes_safe(output))

        # Disconnect the stream.
        self._command_context.output_stream = None

        return self.create_rsp_packet(response)

    def handle_general_set(self, client, msg):
        feature = msg.split(b'#')[0]

        if feature == b'StartNoAckMode':
            # Disable acks after the reply and ack.
            client.set_send_acks(False)
            LOG.debug("Command: General set StartNoAckMode")
            return self.create_rsp_packet(b"OK")

        elif feature.startswith(b'NonStop'):
            enable = feature.split(b':')[1]
            if enable == b'1' and self.semihost_use_syscalls:
                LOG.debug("Command: General set NonStop: Rejected; GDB File-I/O requires all-stop mode")
                return self.create_rsp_packet(b"E01")
            client.non_stop = (enable == b'1')
            LOG.debug("Command: General set NonStop=%s", (enable == b'1'))
            return self.create_rsp_packet(b"OK")

        else:
            LOG.debug("Command: General set %s: Not supported", to_str_safe(feature))
            return self.create_rsp_packet(b"")

    def handle_query_xml(self, client, query: bytes, annex: bytes, offset: int, size: int) -> bytes:
        requested_size = size

        # For each query object, we check the annex and return E00 for invalid values. Only 'features'
        # has a non-empty annex.
        if query == b'memory-map':
            if annex != b'':
                LOG.debug("Command: Query Xfer:memory-map:read (annex=%r, offset=%d, size=%d): Annex not empty", to_str_safe(annex), offset, size)
                return b"E00"
            xml = client.target_facade.get_memory_map_xml()
        elif query == b'features':
            if annex == b'target.xml':
                xml = client.target_facade.get_target_xml()
            else:
                LOG.debug("Command: Query Xfer:features:read (annex=%r, offset=%d, size=%d): Unsupported annex", to_str_safe(annex), offset, size)
                return b"E00"
        elif query == b'threads':
            if annex != b'':
                LOG.debug("Command: Query Xfer:threads:read (annex=%r, offset=%d, size=%d): Annex not empty", to_str_safe(annex), offset, size)
                return b"E00"
            xml = self.get_threads_xml()
        else:
            # Unrecognised query object, so return empty packet.
            LOG.debug("Command: Query Xfer:%s:read (annex=%r, offset=%d, size=%d): Unsupported XML query", to_str_safe(query), to_str_safe(annex), offset,size)
            return b""

        size_xml = len(xml)

        prefix = b'm'

        if offset > size_xml:
            LOG.debug("Command: Query Xfer:%s:read (annex=%r, offset=%d, size=%d): Offset out of bounds", to_str_safe(query), to_str_safe(annex), offset, size)
            return b"E16" # EINVAL

        if size > (self.packet_size - 4):
            size = self.packet_size - 4

        nbBytesAvailable = size_xml - offset

        if size > nbBytesAvailable:
            prefix = b'l'
            size = nbBytesAvailable

        resp = prefix + escape(xml[offset:offset + size])

        LOG.debug("Command: Query Xfer:%s:read (annex=%r, offset=%d, size=%d): %s", to_str_safe(query), to_str_safe(annex), offset, requested_size, to_str_safe(xml[offset:offset + size]))
        return resp

    def create_rsp_packet(self, data):
        resp = b'$' + data + b'#' + checksum(data)
        return resp

    def syscall(self, op: str) -> Tuple[int, int]:
        """@brief Run GDB File-I/O with the server lock held by the caller."""
        client = self._semihosting_client

        LOG.debug("Syscall request: %s", op)
        if client is None:
            LOG.debug("Skipping GDB syscall %s: no client assigned to this semihosting operation", op)
            return -1, ENOTCONN

        self.lock.release()
        try:
            return self._exchange_syscall_packets(client, op)
        finally:
            self.lock.acquire()

    def _exchange_syscall_packets(self, client: GDBClientSession, op: str) -> Tuple[int, int]:
        """@brief Exchange File-I/O packets without holding the server lock."""
        request = self.create_rsp_packet(b'F' + op.encode())
        client.send(request)

        while not client.shutdown_event.is_set() and not client.is_interrupted():
            # Read a packet.
            try:
                packet = client.receive(False)
            except ConnectionClosedException:
                LOG.warning("Connection closed during syscall")
                client.is_socket_connected = False
                return -1, ENOTCONN
            if packet is None:
                sleep(0.1)
                continue

            # Check for GDB syscall response.
            if packet[0:1] == b'$' and packet[1:2] == b'F':
                LOG.debug("Syscall response received: %r", packet)
                args = packet[2:packet.index(b'#')].split(b',')
                result = int(args[0], base=16)
                errno = int(args[1], base=16) if len(args) > 1 else 0
                ctrl_c = args[2] if len(args) > 2 else b''
                if ctrl_c == b'C':
                    client.set_interrupt()
                    client.set_drop_reply(True)
                return result, errno

            # decode and prepare resp
            resp = self.handle_message(client, packet)

            if resp is not None:
                # send resp
                client.send(resp)

            # check if detach
            if packet[1:2] == b'D':
                LOG.warning("Detach received during syscall")
                break

        if client.is_connection_closed or client.shutdown_event.is_set():
            return -1, ENOTCONN
        return -1, 0

    def get_t_response(self, client, forceSignal=None):
        if self.is_threading_enabled():
            currentThread = self.thread_provider.current_thread
            currentThreadId = currentThread.unique_id
            client.target_facade.set_context(currentThread.context)
        else:
            currentThreadId = 1
            client.target_facade.set_context(self.target_context)

        response  = client.target_facade.get_t_response(forceSignal)
        response += ("thread:%x;" % currentThreadId).encode()

        # Optionally append core
        if self.report_core:
            response += ("core:%x;" % self.core).encode()
        LOG.debug("Stop reply: %s", to_str_safe(response))
        return response

    def get_threads_xml(self):
        root = Element('threads')

        if not self.is_threading_enabled():
            t = SubElement(root, 'thread', id="1")
            if self.report_core:
                t.set("core", str(self.core))
            if self.is_target_in_reset():
                t.text = "Reset"
            else:
                t.text = self.exception_name()
        else:
            threads = self.thread_provider.get_threads()
            for thread in threads:
                hexId = "%x" % thread.unique_id
                t = SubElement(root, 'thread', id=hexId, name=thread.name)
                if self.report_core:
                    t.set("core", str(self.core))
                t.text = thread.description

        return b'<?xml version="1.0"?><!DOCTYPE feature SYSTEM "threads.dtd">' + tostring(root)

    def is_threading_enabled(self):
        return (self.thread_provider is not None) and self.thread_provider.is_enabled \
            and (self.thread_provider.current_thread is not None)

    def is_target_in_reset(self):
        return self._read_target_state() == Target.State.RESET

    def exception_name(self):
        try:
            ipsr = self.target_context.read_core_register('ipsr')
            return self.target_context.core.exception_number_to_name(ipsr)
        except exceptions.Error:
            return None

    def event_handler(self, notification):
        if notification.event == Target.Event.POST_RESET:
            # Invalidate threads list if flash is reprogrammed.
            LOG.debug("POST_RESET event received", extra={'core_number': self.core})
            with self.lock:
                self._is_halted = False
            self.first_run_after_reset_or_flash = True
            if self.thread_provider is not None:
                self.thread_provider.read_from_target = False

    def _option_did_change(self, notification):
        """@brief Handle an option changing at runtime.

        For option notifications, the event is the name of the option and the `data` attribute is an
        OptionChangeInfo object with `new_value` and `old_value` attributes.
        """
        if notification.event == 'vector_catch':
            self.target.set_vector_catch(convert_vector_catch(notification.data.new_value))
        elif notification.event == 'step_into_interrupt':
            self.step_into_interrupt = notification.data.new_value
        elif notification.event == 'persist':
            self.persist = notification.data.new_value
        elif notification.event == 'enable_semihosting':
            self.enable_semihosting = notification.data.new_value
            LOG.info("Semihosting %s", ("enabled" if self.enable_semihosting else "disabled"),
                    extra={'core_number': self.core})
        elif notification.event == 'report_core_number':
            self.report_core = notification.data.new_value
        elif notification.event == 'soft_bkpt_as_hard':
            self.soft_bkpt_as_hard = notification.data.new_value
