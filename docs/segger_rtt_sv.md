---
title: SEGGER RTT and SystemView
---

[SEGGER Real Time Transfer (RTT)](https://www.segger.com/products/debug-probes/j-link/technology/about-real-time-transfer/) exchanges data between target and the host through buffers in target RAM. The debug probe accesses the buffers while the target runs. An *up* channel carries data from the target to the host, and a *down* channel carries data from the host to the target. Channel 0 is typically used for console I/O. See the [SEGGER RTT documentation](https://kb.segger.com/RTT).

[SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/) application displays runtime events such as task switches and interrupts on a timeline. The target firmware writes these events to an RTT up-channel buffer in RAM. The host reads the buffer through the debug probe while the target runs. See the [SystemView User Guide](https://doc.segger.com/UM08027_SystemView.html).

The pyOCD `run` and `gdbserver` subcommands support RTT and SystemView. Use the <a href="https://pyocd.io/docs/options.html#rtt-and-systemview-options">RTT and SystemView session options</a> to enable and configure them.

> **Note.** The pyOCD `rtt` subcommand is being deprecated. See the [migration guide](#migrating-from-pyocd-rtt-to-run-subcommand).

## Configuration using session options

RTT and SystemView can be configured through session options. The [RTT session option](#rtt-session-option) specifies where pyOCD looks for the RTT control block, which channels it uses, and how each channel is routed. The [SystemView session options](#systemview-session-options) specify recording settings for SystemView events.

On the command line, each `-O NAME=VALUE` argument sets one pyOCD session option. Repeat `-O` to set multiple options.

The following [session options](https://pyocd.io/docs/options.html#rtt-and-systemview-options) are available to configure RTT and SystemView.

### RTT session option

`rtt` session option takes a YAML list and specifies the RTT configuration for pyOCD. Quote the entire `rtt=...` argument so the shell passes the YAML list as a single value.

- `pname` identifies the processor on multicore targets. An entry without `pname` applies to all processors, and processor-specific settings take precedence.

- `control-block` specifies the RTT control block discovery configuration.

    - `address` specifies the control block address or the start of the scan range when `size` is set.
    - `size` specifies the scan length in bytes.
    - `auto-detect` enables a scan of the default RAM region. If an explicit address or range is also configured, pyOCD tries it first and scans the default region if the explicit search fails. Defaults to `true`.

- `channel` specifies the configuration for an RTT channel.

    - `number` specifies the channel number.
    - `mode` specifies how pyOCD routes the channel data.
        - `stdio` uses pyOCD's standard input and output. The `stdio_mode` session option selects the console, a file, or a TCP server.
        - `file` saves raw RTT output to `file-out` and can send input from `file-in` to the target.
        - `server` exposes a raw RTT channel over TCP on `localhost` at the configured `port`.
        - `systemview` records SystemView events to an `.SVDat` file.
        - `systemview-server` streams SystemView events over TCP for live recording with the [SystemView IP Recorder](https://doc.segger.com/UM08027_SystemView.html#IP_Recorder). The recorder connects to `localhost` at the configured `port`.
    - `port` specifies the TCP port for the server modes (`server` and `systemview-server`).
    - `file-out` specifies the output file for `file` mode.
    - `file-in` specifies the input file for `file` mode.

### SystemView session options

To capture SystemView data, at least one RTT channel must be configured in `systemview` or `systemview-server` mode.

The following options apply when an RTT channel uses `systemview` mode.

- `systemview_file` sets the path to the `.SVDat` output file in `systemview` mode.
- `systemview_auto_start` controls whether pyOCD sends the start command. Defaults to `true`.
- `systemview_auto_stop` controls whether pyOCD sends the stop command. Defaults to `true`.

### Examples using session options

Pass these options to pyOCD `run` or `gdbserver` subcommand.

1. Control-block at address `0x20000100`, channel `0` in `stdio` mode routed to the console

    ```sh
    -O stdio_mode=console -O 'rtt=[{control-block: {address: 0x20000100}, channel: [{number: 0, mode: stdio}]}]'
    ```

2. Control block in address range `0x20010000`..`0x2002FFFF`, channel `1` in `server` mode listening on TCP port `19021`

    ```sh
    -O 'rtt=[{control-block: {address: 0x20010000, size: 0x20000}, channel: [{number: 1, mode: server, port: 19021}]}]'
    ```

3. Auto-detect control block in default RAM region, channel `0` in `systemview` mode recording to an `.SVDat` file

    ```sh
    -O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: systemview}]}]'
    ```

    The generated `.SVDat` file can be opened and analyzed in [SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/).

4. Auto-detect control block in default RAM region, channel `0` in `systemview-server` mode listening on TCP port `19111` for live recording

    ```sh
    -O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: systemview-server, port: 19111}]}]'
    ```

    In [SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/), open **Target** > **Recorder Configuration** and select the [IP Recorder](https://doc.segger.com/UM08027_SystemView.html#IP_Recorder). Connect to `localhost` on port `19111`, the default IP Recorder port, and start recording.

## Configuration with `cbuild-run.yml`

For CMSIS-Toolbox projects, `--cbuild-run` loads RTT and SystemView configuration from the generated `.cbuild-run.yml` file
which provides RTT and SystemView settings based on user configuration in the associated *CSolution project*.
See the [CMSIS-Toolbox RTT and SystemView configuration](https://open-cmsis-pack.github.io/cmsis-toolbox/pyOCD-Debugger/#rtt).

## Migrating from pyOCD `rtt` to `run` subcommand

The pyOCD `rtt` subcommand is being deprecated. The same functionality can be achieved using the `run` subcommand.
The table below shows how the legacy `rtt` command-line options map to the new `rtt` session option.

| command-line options for pyOCD `rtt` subcommand | `rtt` session option for pyOCD `run` subcommand |
| :--- | :--- |
| `--address` | `control-block: {address: <address>}` |
| `--size` | `control-block: {address: <start>, size: <size>}`. When `size` is specified, `address` is also required. |
| Neither `--address` nor `--size` specified | `control-block: {auto-detect: true}` |
| `--up-channel-id`, `--down-channel-id` | `channel: [{number: <number>}]`. The same number applies to both directions. |
| Neither `--up-channel-id` nor `--down-channel-id` specified (both default to `0`) | `channel: [{number: 0}]` |
| `--log-file <file>` | `channel: [{number: <number>, mode: file, file-out: <file>}]` |
| No `--log-file` specified (defaults to console) | `channel: [{number: <number>, mode: stdio}]` and set `-O stdio_mode=console`. |

### Migration examples

1. Console I/O: Auto-detect control block in default RAM region, channel 0 routed to the console

    pyOCD `rtt` subcommand

    ```sh
    pyocd rtt -t <target>
    ```

    pyOCD `run` subcommand

    ```sh
    pyocd run -t <target> -O stdio_mode=console -O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: stdio}]}]'
    ```

2. File logging: Control-block at address `0x20000100`, channel 0 output saved to file `out.bin`

    pyOCD `rtt` subcommand

    ```sh
    pyocd rtt -t <target> --address 0x20000100 --log-file out.bin
    ```

    pyOCD `run` subcommand

    ```sh
    pyocd run -t <target> -O 'rtt=[{control-block: {address: 0x20000100}, channel: [{number: 0, mode: file, file-out: out.bin}]}]'
    ```
