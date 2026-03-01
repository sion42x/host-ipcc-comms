// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Host-side IPCC client for Hubris SP over serial.
//!
//! Implements the host side of the Inter-Processor Communication Channel
//! (RFD 316) protocol: boot handshake, sensor injection, health checks,
//! identity/inventory queries, and panic reporting.
//!
//! Wire protocol: host-sp-messages
//!   - Header: magic(u32 LE) + version(u32 LE) + sequence(u64 LE)
//!   - Command: hubpack-serialized HostToSp variant
//!   - Data blob (optional): trailing bytes
//!   - Checksum: Fletcher-16 (u16 LE)
//!   - Framing: COBS encoded with 0x00 terminator

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use nix::fcntl::OFlag;
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::termios;
use nix::unistd;
use std::collections::BTreeMap;
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ── IPCC Protocol Constants ─────────────────────────────────────────

const MAGIC: u32 = 0x01DE_19CC;
const VERSION: u32 = 1;

/// Sequence number reply bit (SP sets this in responses)
const SEQ_REPLY_BIT: u64 = 0x8000_0000_0000_0000;

// ── HostToSp Command Tags ───────────────────────────────────────────
// hubpack enum discriminants from host-sp-messages::HostToSp.
// Verified against test at host-sp-messages/src/lib.rs lines 1094-1131.

const CMD_GET_IDENTITY: u8 = 0x04;
const CMD_HOST_BOOT_FAILURE: u8 = 0x06;
const CMD_HOST_PANIC: u8 = 0x07;
const CMD_GET_STATUS: u8 = 0x08;
const CMD_ACK_SP_START: u8 = 0x09;
const CMD_KEY_LOOKUP: u8 = 0x0E;
const CMD_GET_INVENTORY_DATA: u8 = 0x0F;
const CMD_KEY_SET: u8 = 0x10;

// ── SpToHost Response Tags ──────────────────────────────────────────
// Verified against test at host-sp-messages/src/lib.rs lines 1137-1177.

const RSP_ACK: u8 = 0x01;
const RSP_DECODE_FAILURE: u8 = 0x02;
const RSP_IDENTITY: u8 = 0x04;
const RSP_STATUS: u8 = 0x06;
const RSP_KEY_LOOKUP_RESULT: u8 = 0x0A;
const RSP_INVENTORY_DATA: u8 = 0x0B;
const RSP_KEY_SET_RESULT: u8 = 0x0C;

// ── Key Enum Values ─────────────────────────────────────────────────
// From host-sp-messages::Key (hubpack discriminants, 0-indexed)

const KEY_PING: u8 = 0;
const KEY_SENSOR_DATA: u8 = 5;

// ── Result/Status Constants ─────────────────────────────────────────

const KEY_SET_RESULT_OK: u8 = 0x00;
const KEY_LOOKUP_RESULT_OK: u8 = 0x00;
const INVENTORY_RESULT_OK: u8 = 0x00;

const STATUS_SP_TASK_RESTARTED: u64 = 1 << 0;
const STATUS_ALERTS_AVAILABLE: u64 = 1 << 1;

// ── Sensor Channel Assignments ──────────────────────────────────────

const CHAN_HOST_CPU: u8 = 0;
const CHAN_AMBIENT: u8 = 1;
const CHAN_MGMT: u8 = 2;

fn channel_name(ch: u8) -> &'static str {
    match ch {
        CHAN_HOST_CPU => "cpu",
        CHAN_AMBIENT => "ambient",
        CHAN_MGMT => "nvme",
        _ => "?",
    }
}

// ── Raw Serial Port ─────────────────────────────────────────────────

/// Minimal serial port using raw termios. Matches the Python RawSerial
/// class exactly: zeroed flags, CS8 | CREAD | CLOCAL, VMIN=0, VTIME=0.
struct RawSerial {
    fd: RawFd,
}

impl RawSerial {
    fn open(device: &str, baud: u32) -> Result<Self> {
        let fd = nix::fcntl::open(
            device,
            OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_NONBLOCK,
            nix::sys::stat::Mode::empty(),
        )
        .with_context(|| format!("failed to open {}", device))?;

        let baud_rate = match baud {
            9600 => termios::BaudRate::B9600,
            19200 => termios::BaudRate::B19200,
            38400 => termios::BaudRate::B38400,
            57600 => termios::BaudRate::B57600,
            115200 => termios::BaudRate::B115200,
            230400 => termios::BaudRate::B230400,
            460800 => termios::BaudRate::B460800,
            _ => bail!("unsupported baud rate: {}", baud),
        };

        let mut attrs =
            termios::tcgetattr(fd).context("tcgetattr failed")?;

        attrs.input_flags = termios::InputFlags::empty();
        attrs.output_flags = termios::OutputFlags::empty();
        attrs.control_flags = termios::ControlFlags::CS8
            | termios::ControlFlags::CREAD
            | termios::ControlFlags::CLOCAL;
        attrs.local_flags = termios::LocalFlags::empty();

        termios::cfsetispeed(&mut attrs, baud_rate)
            .context("cfsetispeed failed")?;
        termios::cfsetospeed(&mut attrs, baud_rate)
            .context("cfsetospeed failed")?;

        attrs.control_chars
            [termios::SpecialCharacterIndices::VMIN as usize] = 0;
        attrs.control_chars
            [termios::SpecialCharacterIndices::VTIME as usize] = 0;

        termios::tcsetattr(fd, termios::SetArg::TCSANOW, &attrs)
            .context("tcsetattr failed")?;

        // Clear O_NONBLOCK now that termios is configured
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFL)
            .context("fcntl F_GETFL failed")?;
        let flags = OFlag::from_bits_truncate(flags);
        nix::fcntl::fcntl(
            fd,
            nix::fcntl::FcntlArg::F_SETFL(flags & !OFlag::O_NONBLOCK),
        )
        .context("fcntl F_SETFL failed")?;

        termios::tcflush(fd, termios::FlushArg::TCIOFLUSH)
            .context("tcflush failed")?;

        Ok(Self { fd })
    }

    fn write_all(&self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            let n = unistd::write(self.fd, &data[offset..])
                .context("write failed")?;
            offset += n;
        }
        Ok(())
    }

    fn read_byte(&self, timeout_ms: i32) -> Result<Option<u8>> {
        let mut pfd = [PollFd::new(self.fd, PollFlags::POLLIN)];
        let n = poll(&mut pfd, timeout_ms).context("poll failed")?;
        if n == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; 1];
        match unistd::read(self.fd, &mut buf) {
            Ok(1) => Ok(Some(buf[0])),
            Ok(_) => Ok(None),
            Err(e) => Err(e).context("read failed"),
        }
    }

    fn flush_input(&self) {
        termios::tcflush(self.fd, termios::FlushArg::TCIFLUSH).ok();
    }
}

impl Drop for RawSerial {
    fn drop(&mut self) {
        unistd::close(self.fd).ok();
    }
}

// ── IPCC Message Construction ───────────────────────────────────────

/// Build a complete IPCC message (before COBS encoding).
///
/// `command` is the hubpack-serialized HostToSp (tag + fields).
/// `data_blob` is optional trailing data (sensor records, panic text, etc).
fn build_message(sequence: u64, command: &[u8], data_blob: &[u8]) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(16 + command.len() + data_blob.len() + 2);

    // Header: magic(u32 LE) + version(u32 LE) + sequence(u64 LE)
    msg.extend_from_slice(&MAGIC.to_le_bytes());
    msg.extend_from_slice(&VERSION.to_le_bytes());
    msg.extend_from_slice(&sequence.to_le_bytes());

    // Command
    msg.extend_from_slice(command);

    // Data blob
    msg.extend_from_slice(data_blob);

    // Fletcher-16 checksum (u16 LE)
    let cksum = fletcher::calc_fletcher16(&msg);
    msg.extend_from_slice(&cksum.to_le_bytes());

    msg
}

/// Build a sensor data blob from readings.
/// Each record is 5 bytes: channel(u8) + value(f32 LE).
fn build_sensor_blob(readings: &BTreeMap<u8, f32>) -> Vec<u8> {
    let mut blob = Vec::with_capacity(readings.len() * 5);
    for (&channel, &value) in readings {
        blob.push(channel);
        blob.extend_from_slice(&value.to_le_bytes());
    }
    blob
}

// ── Command Byte Builders ───────────────────────────────────────────

fn cmd_get_status() -> [u8; 1] {
    [CMD_GET_STATUS]
}

fn cmd_ack_sp_start() -> [u8; 1] {
    [CMD_ACK_SP_START]
}

fn cmd_get_identity() -> [u8; 1] {
    [CMD_GET_IDENTITY]
}

fn cmd_key_lookup(key: u8, max_response_len: u16) -> [u8; 4] {
    let mut cmd = [CMD_KEY_LOOKUP, key, 0, 0];
    cmd[2..4].copy_from_slice(&max_response_len.to_le_bytes());
    cmd
}

fn cmd_key_set(key: u8) -> [u8; 2] {
    [CMD_KEY_SET, key]
}

fn cmd_get_inventory_data(index: u32) -> [u8; 5] {
    let mut cmd = [CMD_GET_INVENTORY_DATA, 0, 0, 0, 0];
    cmd[1..5].copy_from_slice(&index.to_le_bytes());
    cmd
}

fn cmd_host_panic() -> [u8; 1] {
    [CMD_HOST_PANIC]
}

fn cmd_host_boot_failure(reason: u8) -> [u8; 2] {
    [CMD_HOST_BOOT_FAILURE, reason]
}

// ── COBS Framing ────────────────────────────────────────────────────

/// COBS-encode a message and send it on the serial port.
fn send_message(
    port: &RawSerial,
    message: &[u8],
    debug: bool,
) -> Result<()> {
    if debug {
        eprintln!("  TX raw ({}B): {:02x?}", message.len(), message);
    }
    let mut encoded = vec![0u8; corncobs::max_encoded_len(message.len())];
    let n = corncobs::encode_buf(message, &mut encoded);
    // encode_buf returns count including the 0x00 terminator
    if debug {
        eprintln!("  TX cobs ({}B): {:02x?}", n, &encoded[..n]);
    }
    port.write_all(&encoded[..n])
}

/// Receive a COBS-framed IPCC response.
///
/// Skips 0x00 keepalive/framing bytes, collects the COBS frame
/// (non-zero bytes until the 0x00 terminator), then COBS-decodes it.
fn recv_response(
    port: &RawSerial,
    timeout: Duration,
    debug: bool,
) -> Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut in_frame = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        let timeout_ms = remaining.as_millis().min(100) as i32;

        match port.read_byte(timeout_ms)? {
            Some(b) => {
                if !in_frame {
                    if b != 0 {
                        in_frame = true;
                        buf.push(b);
                    }
                } else if b == 0 {
                    break;
                } else {
                    buf.push(b);
                }
            }
            None => continue,
        }
    }

    if buf.is_empty() {
        if debug {
            eprintln!("  RX: (no bytes received)");
        }
        return Ok(None);
    }

    if debug {
        eprintln!("  RX cobs ({}B): {:02x?}", buf.len(), buf);
    }

    // corncobs::decode_buf expects the 0x00 terminator in the buffer
    buf.push(0x00);

    let mut decoded = vec![0u8; buf.len()];
    match corncobs::decode_buf(&buf, &mut decoded) {
        Ok(n) => {
            if debug {
                eprintln!("  RX raw ({}B): {:02x?}", n, &decoded[..n]);
            }
            Ok(Some(decoded[..n].to_vec()))
        }
        Err(_) => {
            if debug {
                eprintln!("  RX: COBS decode failed");
            }
            Ok(None)
        }
    }
}

// ── Response Parsing ────────────────────────────────────────────────

/// A validated IPCC response (header/checksum verified).
struct ValidatedResponse<'a> {
    /// SpToHost discriminant byte
    command_tag: u8,
    /// Everything after the command tag, before the checksum
    payload: &'a [u8],
}

/// Validate header, sequence, and checksum. Returns the command region.
fn validate_response(
    decoded: &[u8],
    expected_seq: u64,
) -> Result<ValidatedResponse<'_>> {
    // Minimum: header(16) + command tag(1) + checksum(2) = 19
    if decoded.len() < 19 {
        bail!("response too short ({} bytes)", decoded.len());
    }

    // Verify checksum
    let payload_end = decoded.len() - 2;
    let expected_cksum = fletcher::calc_fletcher16(&decoded[..payload_end]);
    let actual_cksum = u16::from_le_bytes([
        decoded[payload_end],
        decoded[payload_end + 1],
    ]);
    if expected_cksum != actual_cksum {
        bail!(
            "checksum mismatch: expected {:#06x}, got {:#06x}",
            expected_cksum,
            actual_cksum
        );
    }

    // Parse header
    let magic = u32::from_le_bytes(decoded[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(decoded[4..8].try_into().unwrap());
    let seq = u64::from_le_bytes(decoded[8..16].try_into().unwrap());

    if magic != MAGIC {
        bail!("magic mismatch: {:#010x}", magic);
    }
    if version != VERSION {
        bail!("version mismatch: {}", version);
    }
    if seq != (expected_seq | SEQ_REPLY_BIT) {
        bail!(
            "sequence mismatch: expected {:#018x}, got {:#018x}",
            expected_seq | SEQ_REPLY_BIT,
            seq
        );
    }

    // Check for DecodeFailure response from SP
    if decoded[16] == RSP_DECODE_FAILURE {
        let reason = if payload_end > 17 { decoded[17] } else { 0 };
        let reason_str = match reason {
            0x01 => "COBS decode error",
            0x02 => "CRC mismatch",
            0x03 => "deserialization error",
            0x04 => "magic mismatch",
            0x05 => "version mismatch",
            0x06 => "invalid sequence",
            0x07 => "invalid data length",
            _ => "unknown",
        };
        bail!("SP decode failure: {} (0x{:02x})", reason_str, reason);
    }

    Ok(ValidatedResponse {
        command_tag: decoded[16],
        payload: &decoded[17..payload_end],
    })
}

/// Send a message and receive/validate the response.
fn send_recv(
    port: &RawSerial,
    sequence: u64,
    command: &[u8],
    data_blob: &[u8],
    debug: bool,
) -> Result<(u8, Vec<u8>)> {
    let msg = build_message(sequence, command, data_blob);
    send_message(port, &msg, debug)?;

    let decoded = recv_response(port, Duration::from_secs(2), debug)?
        .ok_or_else(|| anyhow::anyhow!("no response from SP"))?;

    let resp = validate_response(&decoded, sequence)?;
    Ok((resp.command_tag, resp.payload.to_vec()))
}

// ── Feature Implementations ─────────────────────────────────────────

/// Boot handshake: GetStatus + AckSpStart
fn do_handshake(
    port: &RawSerial,
    sequence: &mut u64,
    debug: bool,
) -> Result<()> {
    // 1. GetStatus — first IPCC command on real Gimlets
    eprintln!("  Handshake: GetStatus...");
    let (tag, payload) =
        send_recv(port, *sequence, &cmd_get_status(), &[], debug)?;
    *sequence += 1;

    if tag != RSP_STATUS {
        bail!("expected Status (0x06), got {:#04x}", tag);
    }
    if payload.len() < 16 {
        bail!("Status payload too short: {} bytes", payload.len());
    }

    let status = u64::from_le_bytes(payload[0..8].try_into().unwrap());
    let startup = u64::from_le_bytes(payload[8..16].try_into().unwrap());

    eprint!("  Status: {:#018x}", status);
    if status & STATUS_SP_TASK_RESTARTED != 0 {
        eprint!(" SP_TASK_RESTARTED");
    }
    if status & STATUS_ALERTS_AVAILABLE != 0 {
        eprint!(" ALERTS_AVAILABLE");
    }
    eprintln!();
    eprintln!("  Startup options: {:#018x}", startup);

    // 2. AckSpStart — clears SP_TASK_RESTARTED
    eprintln!("  Handshake: AckSpStart...");
    let (tag, _) =
        send_recv(port, *sequence, &cmd_ack_sp_start(), &[], debug)?;
    *sequence += 1;

    if tag != RSP_ACK {
        bail!("expected Ack (0x01), got {:#04x}", tag);
    }
    eprintln!("  Handshake complete.");
    eprintln!();
    Ok(())
}

/// GetStatus one-shot query
fn do_status(
    port: &RawSerial,
    sequence: &mut u64,
    debug: bool,
) -> Result<()> {
    let (tag, payload) =
        send_recv(port, *sequence, &cmd_get_status(), &[], debug)?;
    *sequence += 1;

    if tag != RSP_STATUS {
        bail!("expected Status (0x06), got {:#04x}", tag);
    }
    if payload.len() < 16 {
        bail!("Status payload too short: {} bytes", payload.len());
    }

    let status = u64::from_le_bytes(payload[0..8].try_into().unwrap());
    let startup = u64::from_le_bytes(payload[8..16].try_into().unwrap());

    eprintln!("Status:  {:#018x}", status);
    if status & STATUS_SP_TASK_RESTARTED != 0 {
        eprintln!("  SP_TASK_RESTARTED");
    }
    if status & STATUS_ALERTS_AVAILABLE != 0 {
        eprintln!("  ALERTS_AVAILABLE");
    }
    if status == 0 {
        eprintln!("  (no flags set)");
    }
    eprintln!("Startup: {:#018x}", startup);
    Ok(())
}

/// KeyLookup{Ping} health check
fn do_ping(
    port: &RawSerial,
    sequence: &mut u64,
    debug: bool,
) -> Result<()> {
    let (tag, payload) = send_recv(
        port,
        *sequence,
        &cmd_key_lookup(KEY_PING, 256),
        &[],
        debug,
    )?;
    *sequence += 1;

    if tag != RSP_KEY_LOOKUP_RESULT {
        bail!("expected KeyLookupResult (0x0A), got {:#04x}", tag);
    }
    if payload.is_empty() {
        bail!("KeyLookupResult payload empty");
    }

    let result = payload[0];
    let data = &payload[1..];

    if result == KEY_LOOKUP_RESULT_OK {
        let text = std::str::from_utf8(data).unwrap_or("<non-utf8>");
        eprintln!("{}", text);
    } else {
        let name = match result {
            0x01 => "InvalidKey",
            0x02 => "NoValueForKey",
            0x03 => "MaxResponseLenTooShort",
            _ => "Unknown",
        };
        bail!("KeyLookup failed: {} (0x{:02x})", name, result);
    }
    Ok(())
}

/// GetIdentity query
fn do_identity(
    port: &RawSerial,
    sequence: &mut u64,
    debug: bool,
) -> Result<()> {
    let (tag, payload) =
        send_recv(port, *sequence, &cmd_get_identity(), &[], debug)?;
    *sequence += 1;

    if tag != RSP_IDENTITY {
        bail!("expected Identity (0x04), got {:#04x}", tag);
    }
    // Identity: model([u8;51]) + revision(u32 LE) + serial([u8;51]) = 106
    if payload.len() < 106 {
        bail!("Identity payload too short: {} bytes", payload.len());
    }

    let model = nul_trimmed(&payload[0..51]);
    let revision =
        u32::from_le_bytes(payload[51..55].try_into().unwrap());
    let serial = nul_trimmed(&payload[55..106]);

    eprintln!("Identity:");
    eprintln!(
        "  Model:    {}",
        if model.is_empty() { "(none)" } else { model }
    );
    eprintln!("  Revision: {}", revision);
    eprintln!(
        "  Serial:   {}",
        if serial.is_empty() { "(none)" } else { serial }
    );
    Ok(())
}

/// GetInventoryData enumeration
fn do_inventory(
    port: &RawSerial,
    sequence: &mut u64,
    debug: bool,
) -> Result<()> {
    eprintln!("Inventory:");

    for index in 0u32.. {
        let (tag, payload) = send_recv(
            port,
            *sequence,
            &cmd_get_inventory_data(index),
            &[],
            debug,
        )?;
        *sequence += 1;

        if tag != RSP_INVENTORY_DATA {
            bail!("expected InventoryData (0x0B), got {:#04x}", tag);
        }
        // payload: result(u8) + name([u8;32]) + data blob
        if payload.len() < 33 {
            bail!(
                "InventoryData payload too short: {} bytes",
                payload.len()
            );
        }

        let result = payload[0];
        if result != INVENTORY_RESULT_OK {
            if index == 0 {
                eprintln!("  (no inventory items)");
            }
            break;
        }

        let name = nul_trimmed(&payload[1..33]);
        let data_blob = &payload[33..];

        eprint!("  [{}] {}", index, name);

        // Try to parse known InventoryData variants
        if !data_blob.is_empty() {
            parse_inventory_blob(data_blob);
        }
        eprintln!();
    }
    Ok(())
}

/// Parse and display an InventoryData blob.
fn parse_inventory_blob(blob: &[u8]) {
    if blob.is_empty() {
        return;
    }

    // First byte is the hubpack enum discriminant
    let variant = blob[0];
    let data = &blob[1..];

    match variant {
        // InventoryData::Stm32H7 = discriminant 3
        // uid: [u32; 3] (12 bytes) + dbgmcu_rev_id: u16 + dbgmcu_dev_id: u16
        3 if data.len() >= 16 => {
            let uid0 =
                u32::from_le_bytes(data[0..4].try_into().unwrap());
            let uid1 =
                u32::from_le_bytes(data[4..8].try_into().unwrap());
            let uid2 =
                u32::from_le_bytes(data[8..12].try_into().unwrap());
            let rev_id =
                u16::from_le_bytes(data[12..14].try_into().unwrap());
            let dev_id =
                u16::from_le_bytes(data[14..16].try_into().unwrap());

            eprint!(
                " (STM32H7 UID={:08x}:{:08x}:{:08x} REV={:#06x} DEV={:#06x})",
                uid0, uid1, uid2, rev_id, dev_id
            );
        }
        _ => {
            eprint!(" (variant={}, {} bytes)", variant, data.len());
        }
    }
}

/// Report a host panic to the SP.
fn do_panic(
    port: &RawSerial,
    sequence: &mut u64,
    message: &str,
    debug: bool,
) -> Result<()> {
    let (tag, _) = send_recv(
        port,
        *sequence,
        &cmd_host_panic(),
        message.as_bytes(),
        debug,
    )?;
    *sequence += 1;

    if tag != RSP_ACK {
        bail!("expected Ack (0x01), got {:#04x}", tag);
    }
    eprintln!(
        "Panic reported ({} bytes). Retrieve with: humility host last-panic",
        message.len()
    );
    Ok(())
}

/// Report a host boot failure to the SP.
fn do_boot_failure(
    port: &RawSerial,
    sequence: &mut u64,
    reason: u8,
    message: &str,
    debug: bool,
) -> Result<()> {
    let (tag, _) = send_recv(
        port,
        *sequence,
        &cmd_host_boot_failure(reason),
        message.as_bytes(),
        debug,
    )?;
    *sequence += 1;

    if tag != RSP_ACK {
        bail!("expected Ack (0x01), got {:#04x}", tag);
    }
    eprintln!(
        "Boot failure reported (reason={}, {} bytes).",
        reason,
        message.len()
    );
    Ok(())
}

/// Attempt a single sensor send/recv cycle.
/// Returns Ok((tag, payload)) on success, Err on I/O or protocol error.
fn try_send_sensors(
    port: &RawSerial,
    sequence: u64,
    blob: &[u8],
    debug: bool,
) -> Result<(u8, Vec<u8>)> {
    let msg = build_message(sequence, &cmd_key_set(KEY_SENSOR_DATA), blob);
    send_message(port, &msg, debug)?;

    let decoded = recv_response(port, Duration::from_secs(2), debug)?
        .ok_or_else(|| anyhow::anyhow!("no response"))?;

    let resp = validate_response(&decoded, sequence)?;
    Ok((resp.command_tag, resp.payload.to_vec()))
}

/// Sensor injection loop.
///
/// Owns its serial port connection and handles transient disconnections
/// (e.g., USB cable unplugged) by catching errors and attempting to
/// reconnect automatically. One-shot subcommands are not affected.
fn do_sensors(
    port_path: &str,
    baud: u32,
    sequence: &mut u64,
    interval: f64,
    once: bool,
    handshake: bool,
    debug: bool,
) -> Result<()> {
    // Discover sysfs sensor paths
    let sensors = SensorPaths::discover();

    eprintln!("  Interval: {}s", interval);
    for (&ch, path) in &sensors.paths {
        eprintln!(
            "  Channel {} ({}): {}",
            ch,
            channel_name(ch),
            path.display()
        );
    }
    if sensors.paths.is_empty() {
        eprintln!("  WARNING: No sensor paths discovered!");
    }
    eprintln!();

    // Open port with retries at startup
    let mut port: Option<RawSerial> = None;
    for attempt in 1..=5 {
        match RawSerial::open(port_path, baud) {
            Ok(p) => {
                port = Some(p);
                break;
            }
            Err(e) => {
                eprintln!(
                    "  Port open attempt {}/5 failed: {}",
                    attempt, e
                );
                if attempt < 5 {
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    }

    // Boot handshake (best-effort if port is available)
    if handshake {
        if let Some(ref p) = port {
            if let Err(e) = do_handshake(p, sequence, debug) {
                eprintln!("  Handshake failed: {} (continuing anyway)", e);
            }
        } else {
            eprintln!("  Skipping handshake (port not available)");
        }
    }

    let mut ok_count: u64 = 0;
    let mut err_count: u64 = 0;
    let mut consecutive_errors: u32 = 0;
    const RECONNECT_THRESHOLD: u32 = 10;

    loop {
        // If disconnected, try to reopen before sending
        if port.is_none() {
            match RawSerial::open(port_path, baud) {
                Ok(new_port) => {
                    eprintln!(
                        "[{}] Reconnected to {}",
                        chrono_free_timestamp(),
                        port_path
                    );
                    port = Some(new_port);
                    consecutive_errors = 0;

                    if handshake {
                        if let Err(e) = do_handshake(
                            port.as_ref().unwrap(),
                            sequence,
                            debug,
                        ) {
                            eprintln!(
                                "[{}] Handshake failed after reconnect: {}",
                                chrono_free_timestamp(),
                                e
                            );
                        }
                    }
                }
                Err(_) => {
                    eprintln!(
                        "[{}] Port still unavailable, retrying in {}s...",
                        chrono_free_timestamp(),
                        interval
                    );
                    std::thread::sleep(Duration::from_secs_f64(interval));
                    continue;
                }
            }
        }

        let readings = sensors.read_all();

        if !readings.is_empty() {
            let blob = build_sensor_blob(&readings);
            let temps: Vec<String> = readings
                .iter()
                .map(|(&ch, &v)| {
                    format!("{}={:.1}C", channel_name(ch), v)
                })
                .collect();
            let temps_str = temps.join(", ");
            let now = chrono_free_timestamp();

            let result = try_send_sensors(
                port.as_ref().unwrap(),
                *sequence,
                &blob,
                debug,
            );

            match result {
                Ok((RSP_KEY_SET_RESULT, ref p))
                    if !p.is_empty() && p[0] == KEY_SET_RESULT_OK =>
                {
                    ok_count += 1;
                    consecutive_errors = 0;
                    eprintln!(
                        "[{}] {}  [OK #{}]",
                        now, temps_str, ok_count
                    );
                }
                Ok((RSP_KEY_SET_RESULT, ref p)) if !p.is_empty() => {
                    err_count += 1;
                    consecutive_errors += 1;
                    eprintln!(
                        "[{}] {}  [ERR: result={}]",
                        now, temps_str, p[0]
                    );
                }
                Ok((tag, _)) => {
                    err_count += 1;
                    consecutive_errors += 1;
                    eprintln!(
                        "[{}] {}  [ERR: unexpected tag {:#04x}]",
                        now, temps_str, tag
                    );
                    if let Some(ref p) = port {
                        p.flush_input();
                    }
                }
                Err(e) => {
                    err_count += 1;
                    consecutive_errors += 1;
                    eprintln!(
                        "[{}] {}  [ERR #{}: {}]",
                        now, temps_str, consecutive_errors, e
                    );

                    if consecutive_errors >= RECONNECT_THRESHOLD {
                        eprintln!(
                            "[{}] {} consecutive errors, dropping port...",
                            chrono_free_timestamp(),
                            consecutive_errors
                        );
                        port = None;
                    } else if let Some(ref p) = port {
                        p.flush_input();
                    }
                }
            }

            *sequence += 1;
        } else {
            eprintln!(
                "[{}] No sensor readings",
                chrono_free_timestamp()
            );
        }

        if once {
            break;
        }

        std::thread::sleep(Duration::from_secs_f64(interval));
    }

    eprintln!(
        "\nStopped. Sent {} OK, {} errors.",
        ok_count, err_count
    );
    Ok(())
}

// ── Sysfs Sensor Discovery ──────────────────────────────────────────

struct SensorPaths {
    paths: BTreeMap<u8, PathBuf>,
}

impl SensorPaths {
    fn discover() -> Self {
        let mut paths = BTreeMap::new();

        let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") else {
            return Self { paths };
        };

        let mut hwmon_dirs: Vec<_> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        hwmon_dirs.sort();

        for hwmon_dir in hwmon_dirs {
            let name_file = hwmon_dir.join("name");
            let Ok(name) = std::fs::read_to_string(&name_file) else {
                continue;
            };
            let name = name.trim();

            match name {
                "coretemp" => {
                    if let Some(path) =
                        find_labeled_temp(&hwmon_dir, "Package")
                    {
                        paths.insert(CHAN_HOST_CPU, path);
                    } else {
                        let t = hwmon_dir.join("temp1_input");
                        if t.exists() {
                            paths.insert(CHAN_HOST_CPU, t);
                        }
                    }
                }
                "acpitz" => {
                    let t = hwmon_dir.join("temp1_input");
                    if t.exists() {
                        paths.insert(CHAN_AMBIENT, t);
                    }
                }
                n if n.starts_with("nvme") => {
                    let t = hwmon_dir.join("temp1_input");
                    if t.exists() {
                        paths.insert(CHAN_MGMT, t);
                    }
                }
                _ => {}
            }
        }

        Self { paths }
    }

    fn read_all(&self) -> BTreeMap<u8, f32> {
        let mut readings = BTreeMap::new();
        for (&channel, path) in &self.paths {
            if let Some(temp) = read_temp(path) {
                readings.insert(channel, temp);
            }
        }
        readings
    }
}

fn find_labeled_temp(
    hwmon_dir: &std::path::Path,
    label_prefix: &str,
) -> Option<PathBuf> {
    let Ok(entries) = std::fs::read_dir(hwmon_dir) else {
        return None;
    };

    let mut label_files: Vec<_> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| {
                    n.starts_with("temp") && n.ends_with("_label")
                })
                .unwrap_or(false)
        })
        .collect();
    label_files.sort();

    for label_file in label_files {
        if let Ok(label) = std::fs::read_to_string(&label_file) {
            if label.trim().starts_with(label_prefix) {
                let input_name = label_file
                    .file_name()?
                    .to_str()?
                    .replace("_label", "_input");
                return Some(hwmon_dir.join(input_name));
            }
        }
    }
    None
}

fn read_temp(path: &std::path::Path) -> Option<f32> {
    let contents = std::fs::read_to_string(path).ok()?;
    let millidegrees: i32 = contents.trim().parse().ok()?;
    Some(millidegrees as f32 / 1000.0)
}

// ── Utilities ───────────────────────────────────────────────────────

/// Trim trailing NUL bytes and return as a string.
fn nul_trimmed(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("<non-utf8>")
}

/// Simple HH:MM:SS timestamp without pulling in chrono.
fn chrono_free_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

// ── CLI ─────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(about = "Host-side IPCC client for Hubris SP over serial")]
struct Args {
    /// Serial port (e.g., /dev/ttyUSB0)
    port: String,

    /// Baud rate
    #[arg(long, default_value_t = 115200)]
    baud: u32,

    /// Print hex dumps of sent/received data
    #[arg(long)]
    debug: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run sensor injection loop (default if no subcommand)
    Sensors {
        /// Send interval in seconds
        #[arg(long, default_value_t = 5.0)]
        interval: f64,

        /// Send once and exit
        #[arg(long)]
        once: bool,

        /// Skip boot handshake at startup
        #[arg(long)]
        no_handshake: bool,
    },

    /// Query SP status (GetStatus)
    Status,

    /// Health check (KeyLookup Ping → "pong")
    Ping,

    /// Query SP identity
    Identity,

    /// Enumerate SP hardware inventory
    Inventory,

    /// Report a host panic to the SP
    Panic {
        /// Panic message text
        message: String,
    },

    /// Report a host boot failure to the SP
    BootFailure {
        /// Failure reason code (0-255)
        #[arg(long, default_value_t = 1)]
        reason: u8,

        /// Failure message text
        message: String,
    },
}

// ── Main ────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let args = Args::parse();

    eprintln!(
        "IPCC via {} at {} baud",
        args.port, args.baud
    );

    match args.command {
        // Sensor loop commands: do_sensors manages its own port for
        // resilience against transient SP disconnections.
        None => do_sensors(
            &args.port,
            args.baud,
            &mut 1u64,
            5.0,
            false,
            true,
            args.debug,
        ),

        Some(Command::Sensors {
            interval,
            once,
            no_handshake,
        }) => do_sensors(
            &args.port,
            args.baud,
            &mut 1u64,
            interval,
            once,
            !no_handshake,
            args.debug,
        ),

        // One-shot commands: open port once, fail fast.
        ref cmd => {
            let port = RawSerial::open(&args.port, args.baud)?;
            let mut sequence: u64 = 1;
            match cmd {
                Some(Command::Status) => {
                    do_status(&port, &mut sequence, args.debug)
                }
                Some(Command::Ping) => {
                    do_ping(&port, &mut sequence, args.debug)
                }
                Some(Command::Identity) => {
                    do_identity(&port, &mut sequence, args.debug)
                }
                Some(Command::Inventory) => {
                    do_inventory(&port, &mut sequence, args.debug)
                }
                Some(Command::Panic { ref message }) => {
                    do_panic(&port, &mut sequence, message, args.debug)
                }
                Some(Command::BootFailure {
                    reason,
                    ref message,
                }) => do_boot_failure(
                    &port,
                    &mut sequence,
                    *reason,
                    message,
                    args.debug,
                ),
                // Sensors/None already handled above
                _ => unreachable!(),
            }
        }
    }
}
