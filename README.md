# host-ipcc-comms

Host-side [IPCC](https://rfd.shared.oxide.computer/rfd/0316) client for a
[Hubris](https://github.com/oxidecomputer/hubris) SP over serial UART.

Built as a standalone, statically-linked Linux binary with no runtime
dependencies. Designed to run on an x86_64 Linux host talking
to an STM32-based Nucleo board running the Hubris
[`host-sp-comms`](https://github.com/oxidecomputer/hubris/tree/master/task/host-sp-comms)
task, but should work with any SP that speaks the
[`host-sp-messages`](https://github.com/oxidecomputer/hubris/tree/master/lib/host-sp-messages)
wire protocol.

See also [`faux-ipcc`](https://github.com/oxidecomputer/ipcc-rs/tree/main/faux-ipcc),
Oxide's reference host-side IPCC client (uses the `host-sp-messages` crate
directly rather than raw byte constants).

## What it does

Implements the host side of the Oxide IPCC protocol over a serial UART:

- **Boot handshake** (`GetStatus` + `AckSpStart`) on startup
- **Sensor telemetry** loop pushing host temperatures to the SP via `KeySet{SensorData}`
- **Health check** via `KeyLookup{Ping}`
- **Identity & inventory** queries (`GetIdentity`, `GetInventoryData`)
- **Panic / boot failure reporting** (`HostPanic`, `HostBootFailure`)
- **Automatic reconnection** if the SP is temporarily disconnected

## Wire protocol

Defined in [RFD 316](https://rfd.shared.oxide.computer/rfd/0316) and
implemented by
[`host-sp-messages`](https://github.com/oxidecomputer/hubris/tree/master/lib/host-sp-messages):

```
Header: magic(0x01DE19CC, u32 LE) + version(1, u32 LE) + sequence(u64 LE)
Command: hubpack-serialized HostToSp variant
Data blob: optional trailing bytes (sensor records, panic text, etc.)
Checksum: Fletcher-16 (u16 LE)
Framing: COBS encoded with 0x00 terminator
```

Serialization uses [hubpack](https://github.com/oxidecomputer/hubpack)
(compact binary encoding), framing uses
[COBS](https://en.wikipedia.org/wiki/Consistent_Overhead_Byte_Stuffing) via
the [`corncobs`](https://github.com/cbiffle/corncobs) crate, and integrity
checking uses a [Fletcher-16](https://en.wikipedia.org/wiki/Fletcher%27s_checksum)
checksum.

## Building

### Native (for development)

```
cargo check
```

### Cross-compile for x86_64 Linux (static musl binary)

From any host with the musl target installed:

```
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

The resulting binary is at `target/x86_64-unknown-linux-musl/release/host-ipcc-comms` (~1.5 MB).

You may need a cross-linker configured in `.cargo/config.toml`:

```toml
[target.x86_64-unknown-linux-musl]
linker = "x86_64-linux-gnu-gcc"
```

## Usage

```
host-ipcc-comms <PORT> [--baud <RATE>] [--debug] [COMMAND]
```

### Commands

With no subcommand, runs the sensor loop with boot handshake (the default
daemon mode):

```sh
# Daemon mode: handshake + sensor loop every 5s
host-ipcc-comms /dev/ttyUSB0

# Explicit sensor subcommand with options
host-ipcc-comms /dev/ttyUSB0 sensors --interval 10 --no-handshake
host-ipcc-comms /dev/ttyUSB0 sensors --once
```

One-shot commands for interactive use:

```sh
# Query SP status flags
host-ipcc-comms /dev/ttyUSB0 status

# Health check (SP replies "pong")
host-ipcc-comms /dev/ttyUSB0 ping

# Query SP identity (model, revision, serial)
host-ipcc-comms /dev/ttyUSB0 identity

# Enumerate SP hardware inventory
host-ipcc-comms /dev/ttyUSB0 inventory

# Report a panic to the SP
host-ipcc-comms /dev/ttyUSB0 panic "something went wrong"

# Report a boot failure (reason code 1-255)
host-ipcc-comms /dev/ttyUSB0 boot-failure --reason 1 "kernel panic detected"
```

Add `--debug` before the subcommand for hex dumps of all COBS traffic.

## systemd service architecture

### Sensor daemon

The primary use case: run as a long-lived systemd service that pushes host
sensor data to the SP. The daemon automatically reconnects if the SP is
temporarily disconnected.

`/etc/systemd/system/host-ipcc-comms.service`:

```ini
[Unit]
Description=Host IPCC client for Hubris SP
After=dev-ttyUSB0.device

[Service]
Type=simple
ExecStart=/usr/local/bin/host-ipcc-comms /dev/ttyUSB0
ExecStopPost=/bin/sh -c 'if [ "$EXIT_STATUS" != "0" ]; then /usr/local/bin/host-ipcc-comms /dev/ttyUSB0 boot-failure --reason 2 "sensor daemon exited with status $EXIT_STATUS"; fi'
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

### Previous kernel panic detection

A oneshot service that checks if the previous boot had a kernel panic and
reports it to the SP:

`/etc/systemd/system/sp-boot-check.service`:

```ini
[Unit]
Description=Check previous boot for kernel panic and notify SP
After=dev-ttyUSB0.device
Before=host-ipcc-comms.service

[Service]
Type=oneshot
ExecCondition=/bin/sh -c 'journalctl -b -1 -p emerg -q --no-pager | grep -q "Kernel panic"'
ExecStart=/usr/local/bin/host-ipcc-comms /dev/ttyUSB0 boot-failure --reason 1 "kernel panic detected in previous boot"

[Install]
WantedBy=multi-user.target
```

(`ExecCondition` requires systemd 252+. For older versions, wrap the check in
a shell script.)

### Critical service failure notifications

A template service that reports service failures to the SP:

`/etc/systemd/system/sp-notify-failure@.service`:

```ini
[Unit]
Description=Notify SP of service failure: %i

[Service]
Type=oneshot
ExecStart=/usr/local/bin/host-ipcc-comms /dev/ttyUSB0 panic "systemd service failed: %i"
```

Add `OnFailure=sp-notify-failure@%n.service` to any critical service via
drop-in overrides:

```sh
mkdir -p /etc/systemd/system/sshd.service.d
cat > /etc/systemd/system/sshd.service.d/sp-notify.conf << 'EOF'
[Unit]
OnFailure=sp-notify-failure@%n.service
EOF
systemctl daemon-reload
```

## Sensor channels

The daemon auto-discovers Linux hwmon sensors:

| Channel | Name    | hwmon source          |
|---------|---------|-----------------------|
| 0       | cpu     | `coretemp` (Package)  |
| 1       | ambient | `acpitz`              |
| 2       | nvme    | `nvme*`               |

These map to SP sensor IDs viewable via
[`humility`](https://github.com/oxidecomputer/humility) `sensors` over the
management network.

## Disconnection resilience

The sensor loop handles transient SP disconnections gracefully:

1. I/O errors are caught and logged (not fatal)
2. After 10 consecutive errors, the serial port is dropped
3. Each interval, the daemon attempts to reopen the port
4. On successful reconnection, the boot handshake is re-run

One-shot commands (`ping`, `status`, etc.) fail fast since the user is
watching interactively.

## License

This Source Code Form is subject to the terms of the Mozilla Public License,
v. 2.0. See [LICENSE](LICENSE) for details.
