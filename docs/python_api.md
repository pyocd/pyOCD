---
title: Introduction to the API
---

Using pyOCD's Python API, you have extreme flexibility and precise control, and can do anything
SWD allows, at the expense of more complexity compared to `pyocd commander`. Using pyOCD like this is
particularly useful for situations where other debuggers become ineffective, such as device and
board bringup, or automated testing.

This document assumes familiarity with the Arm CoreSight debug architecture.

See the [architecture]({% link _docs/api/architecture.md %}) documentation for an overview of the classes and how
they are connected.

## Connecting

pyOCD provides a handful of helper routines that make it very easy to enumerate and connect to
available debug probes. These routines are all available as static methods on the `ConnectHelper`
class in `pyocd.core.helpers`.

`ConnectHelper.session_with_chosen_probe()` is the primary connection helper. This method returns
a single `Session` object, or None. If only a single probe is available, a new session for that
probe is returned immediately. But if there are multiple probes available, then by default, it will
present a simple console UI that lets the user select which probe they want to use. Other options
allow automatically picking the first available probe.

One of the most useful parameters for `session_with_chosen_probe()` is `unique_id`. Pass whole or
part of a probe's unique ID (aka serial number) to programmatically select a specific probe.

Session options may be passed to `session_with_chosen_probe()` in two ways. The `options`
parameter accepts a dictionary of session options. Or, you may pass options as keyword parameters.
The two methods may be combined.


## CPU type and product names

CPU type names, device declarations, and processor instance names serve different purposes:

| Core interface | Meaning |
| --- | --- |
| `core.name` | Compatibility CPU type name derived from CPUID. |
| `core.name_aliases` | Immutable set of accepted names for that CPU type. |
| `core.matches_name(name)` | CPU type name matching, ignoring case and surrounding whitespace. |
| `core.product_name` | CPU type declared by the selected device description, or `None`. |
| `core.product_name_source` | Declaration source, or `None` when no name was supplied. |
| `core.node_name` | Processor instance identifier used for core selection and debug sequence routing. |

For the shared Arm-China CPUID record `(0x63, 0xD25)`, `core.name` retains the exact
legacy string `Star-MC3`. `core.name_aliases` includes both `Star-MC3` and `Cortex-M42`.
The constants `ARM_China_StarMC3` and `ARM_CortexM42` both retain the value `0xD25`.
Default core and CoreSight component log descriptions also retain the legacy name, without
appending declaration metadata or changing their format.

For pack targets, `core.product_name` is the effective `Dcore` of the selected device or variant,
including inherited attributes and overrides. It is not taken from `Pname`, an arbitrary installed
pack, or a pack filename. For cbuild-run targets, it is the verbatim generated
`system-resources.processors[].core` value associated with that processor's `pname`;
for example, a generated value such as `CM42` is not rewritten to `Cortex-M42`.
Names are left unset when the description is missing or processor association is ambiguous.

| Selected DFP declaration | `core.name` | `core.product_name` |
| --- | --- | --- |
| `Dcore="Star-MC3"` | `Star-MC3` | `Star-MC3` |
| `Dcore="Cortex-M42"` | `Star-MC3` | `Cortex-M42` |
| No DFP or no usable declaration | `Star-MC3` | `None` |

The immutable `CoreProductNameSource` record has `kind` (`pack` or `cbuild-run`), `path`,
`device`, and `pack` fields. `pack` contains `Vendor::Pack@version` when the selected
description supplies it; it may omit a version or be `None` for incomplete descriptions.
For a pack target, `path` identifies the actual pack archive or expanded directory. For
cbuild-run, it identifies the run description, and `pack` is its `device-pack` declaration.
These fields make a declaration change between pack versions traceable without scanning other packs.

Example for new name-aware code:

```py
core = session.target.selected_core
assert core is not None
if core.matches_name("Cortex-M42"):
  print(core.product_name or core.name)
  print(core.product_name_source)
```

Alias matching does not select a processor instance: continue to use the existing `Pname` /
`node_name` for that. Neither a compatibility name, an alias, nor a device declaration proves
a distinct silicon identity. Use architecture, extension, and register information for capability
checks. Product names do not change the device target, debug implementation, memory map, or flash
algorithm selection; do not replace a device's DFP merely to change its displayed CPU name.


## DP access

The DP is controlled through an instance of the `DebugPort` class (in `pyocd.coresight.dap`). You
get the `DebugPort` object via the 'dp' attribute of the target instance, i.e., `session.board.target.dp`.

The `DebugPort` class has `read_reg(addr)` and `write_reg(addr, data)` methods. 'addr' must be an
integer in the set (0x0, 0x4, 0x8, 0xC).

Example:
```py
x = session.board.target.dp.read_reg(0x4)
session.board.target.dp.write_reg(0x8, 0x1)
```

For completeness, the DebugPort class also has `readDP(addr)`, `writeDP(addr, data)`, `readAP(addr)`, and
`writeAP(addr, data)` methods. They work as described below, except that the `readAP()` and `writeAP()` methods
require the APSEL in the address (i.e., 0x010000fc to read ID of APSEL=1). The AP will automatically be
selected.


## AP access

CoreSight APs are represented with `AccessPort` classes defined in `pyocd.coresight.ap`. These include
the `MEM_AP` subclass and `AHB_AP` subclass of that.

To get the AP objects you can use the 'aps' attribute of the `DebugPort`. This attribute is a dict
with the keys being the APSEL number and values being AccessPort instances. For instance, use
`session.board.target.aps[1]` to get the AP with APSEL=1, assuming it exists (if not, you'll get an
`IndexError` exception).

`AccessPort` also has `read_reg(addr)` and `write_reg(addr, data)` methods. For these methods, `addr` is
an integer of the register offset. Note that you do not need to include the APSEL in the address, and
you do not need to modify the DP's SELECT register prior to accessing AP registers. The AP will
automatically be selected in the DP as required.

The `MEM_AP`/`AHB_AP` class has the memory access methods that are available on
the target, but the access is, of course, performed through that specific AP. This is particularly
useful for multicore devices or Cortex-A class devices.

Example showing access of the proprietary MDM-AP of NXP Kinetis MCUs:
```py
mdm_ap = session.board.target.dp.aps[1]
idr = mdm_ap.read_reg(0xfc) # Read IDR.
mdm_ap.write_reg(0x4, 0x1)
```


## Reset control

To control reset, there are several options.

`DebugPort` has methods for driving the hardware reset signal:
- `DebugPort.reset()`, asks the debug probe to perform a hardware reset of the target.
- `DebugPort.assert_reset(asserted)` to directly control the nRESET signal. Pass True to drive
  nRESET low, False to drive high.

A wider range of reset options is provided by these `Target` methods:
- `Target.reset(reset_type=None)`. Normally performs a software reset unless the optional parameter
  is set to False.
- `Target.reset_and_halt(reset_type=None)` to perform a halting reset. Again, the reset defaults
  to software but may be set to hardware.

The `reset_type` parameter on the `Target` reset methods can be set to one of the `Target.ResetType`
enums:
- `ResetType.DEFAULT`: Uses the core's default reset method. For pack targets `defaultResetSequence` is used.
For internal targets, the default is mapped to `ResetType.SYSTEM`, unless `default_reset_type`
property is explicitly set.
- `ResetType.HARDWARE`: Execute `ResetHardware` debug sequence for pack targets, if the sequence doesn't exist,
hardware reset using the nSRST signal is used. The same mapping applies for internal targets.
- `ResetType.SYSTEM`: Execute `ResetSystem` debug sequence for pack targets, if the sequence doesn't exist,
software reset using SYSRESETREQ is used. The same mapping applies for internal targets.
- `ResetType.CORE`: Execute `ResetProcessor` debug sequence for pack targets, if the sequence doesn't exist,
software reset using VECTRESET is used. The same mapping applies for internal targets.
- `ResetType.NSRST`: Hardware reset using the nSRST signal.
- `ResetType.SYSRESETREQ`: Software reset using SYSRESETREQ, which usually resets the entire system
on most MCUs.
- `ResetType.VECTRESET`: Software reset using VECTRESET, only available on v7-M targets. This
resets only the core itself. If requested on non-v7-M targets, it will fall back to `ResetType.EMULATED`.
- `ResetType.EMULATED`: Restores the core to reset conditions by writing registers. However, this
will not trigger a reset vector catch.

The `CortexM` objects have a `default_reset_type` property that lets you control the overall default reset type.
Property value can be any one of the `ResetType` enums.

Another option for performing a halting reset is by setting vector catch with the target's `set_vector_catch()`
method, then using a normal reset. This has the benefit of always halting at reset, if you leave the
vector catch enabled.

Example timed reset using the DP:
```
import time

dp = session.board.target.dp

# Timed reset.
dp.assert_reset(True)
time.sleep(1.0)
dp.assert_reset(False)
```


## Notes

You are encouraged to look through the code to see what additional functionality is available. The
most interesting places to look at are:

- pyocd.core.target: defines Target class, which is the main API.
- pyocd.core.coresight_target: Represents the chip as a whole,
    provides access to DP and APs, as well as each of the cores.
- pyocd.coresight.cortex_m: CortexM class to control a core,
    implements Target API and adds some stuff.
- pyocd.flash.loader: high level flash programming of raw binary data.
- pyocd.flash.eraser: high level flash erasing.
- pyocd.flash.file_programmer: high level file programming.
- pyocd.flash.flash: low level flash programming API in the @ref pyocd.flash.flash.Flash "Flash"
    class. Each flash memory region has a @ref pyocd.flash.flash.Flash "Flash" class instance
    associated with it, accessible from the `flash` property on the region. To get the boot flash
    memory region, call `target.memory_map.get_boot_memory()`. The `flash` attribute of this region
    then returns the boot flash memory's @ref pyocd.flash.flash.Flash "Flash" instance.
