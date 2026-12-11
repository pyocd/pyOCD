---
title: Target family usage notes
---

This section documents usage notes for certain target types.


## Nordic Semiconductor

### nRF51 family

See [SoftDevice](#softdevice) for notes about handling firmware containing SoftDevice images.

### nRF52 family

See [SoftDevice](#softdevice) for notes about handling firmware containing SoftDevice images.

Unlocking of flash security, also called APPROTECT, is supported. For more, see the
[security and protection]({% link _docs/security.md %}) documentation.

### SoftDevice

The nRF51 and nRF52 series have support for so-called “SoftDevice” firmware, which implements Nordic's Bluetooth LE or
other wireless protocol API. When firmware containing a SoftDevice is loaded, the SoftDevice region of flash is locked.
In order to reprogram the flash sectors containing the SoftDevice image, a mass erase must first be performed. This can
potentially cause issues with flash programming if one is not aware of this requirement.

For a development workflow with firmware using a SoftDevice, no extra steps are required.

PyOCD will by default scan flash sectors when programming flash in order to only erase and program sectors whose
contents are changing. Since normally the SoftDevice sectors do not change during development, pyOCD will skip over
these sectors.

In addition, a chip erased performed with a SoftDevice in flash will erase only the non-SoftDevice sectors. For example,
running `pyocd erase --chip` on such a device will leave the SoftDevice intact and erase all other sectors.

However, any case where the SoftDevice sectors are being erased requires a prior mass erase. This includes
changing the SoftDevice variant or version, as well as switching to firmware that doesn't include a SoftDevice.
Mass erase is a separate operation. It mostly functions like a chip erase, but can also be used to
[unlock]({% link _docs/security.md %}) devices that have APPROTECT enabled.

To perform a mass erase:

```
pyocd erase --mass
```


## NXP

### Kinetis family

Unlocking of flash security is supported for all Kinetis targets. For more, see the
[security and protection]({% link _docs/security.md %}) documentation.

### i.MX95

On i.MX95 the System Manager runs on the Cortex-M33 and controls the Cortex-M7.

- `mimx95_cm7`, `mimx95_cm7_mx25um`: debug the Cortex-M7 while the System Manager keeps running.
- `mimx95_cm33`, `mimx95_cm33_mx25um`: debug the Cortex-M33. A flash with `mimx95_cm33_mx25um` halts the
  System Manager and the Cortex-M7 and ends with a SoC reset.
- The `_mx25um` targets program a Macronix MX25UM octal NOR on XSPI1 port A, mapped at 0x28000000.

Resets:

- A Cortex-M7 reset is a core-only restart from the application vector table. Only `sysresetreq` asks the
  System Manager to reset the Cortex-M7; reset and halt is not supported with it.
- `pyocd reset -m hw` resets the whole SoC. Every reset of the Cortex-M33 is a SoC reset, and reset and
  halt is not supported there.
- The `pre-reset` and `under-reset` connect modes are refused on the Cortex-M7 targets.

Session options of the Cortex-M7 targets:

- `imx95.vtor`: address of the application vector table for the core-only restart. It must be a 128-byte
  aligned address in Cortex-M7 memory. Without it, the current VTOR is used if it holds an application
  vector table, else the start of the boot memory. The older name `vtor` is still accepted.
- `imx95.stop_dma` (default true): stop the eDMA channels of the Cortex-M7 before a core-only restart.

```
pyocd flash -t mimx95_cm7_mx25um -a 0x28020000 -O imx95.vtor=0x28020800 app.bin
```

Things to know:

- A flash or an erase leaves the Cortex-M7 halted until a restart completes, so `pyocd erase` and a flash
  with `--no-reset` leave it halted. After a flash that did not complete, flash again before a reset.
- When the System Manager resets the Cortex-M7, a debugger write in progress at that moment lands at
  address 0, in the boot image in TCM. pyOCD writes nothing to a Cortex-M7 that it sees in reset or locked
  up, but cannot close this window completely. A SoC reset restores the boot image.
- A connect to a Cortex-M7 whose boot image locks up after every reset fails and writes nothing. Reset the
  SoC with `pyocd reset -t mimx95_cm33 -m hw`. If the lockup comes back, the application in flash damages
  the boot image: flash a good one with `pyocd flash -t mimx95_cm33_mx25um -a 0x28020000 app.bin`.
- A gdbserver that ends without its cleanup can leave the Cortex-M7 halted;
  `pyocd commander -t mimx95_cm7_mx25um -M attach -c go` lets it run again.


## HDSC

### HC32L110
The documentation for this chip states that no external pull-up resistors are required on the SWD lines due to the internal pull-up
hardware. Testing has found this to be largely inaccurate. Most debug probes will require an external 4.7k&ohm; pull-up resistor 
between Ports P27/P31 and V+.
