use crate::{UsbDeviceDescriptor, UsbDeviceSpeed};
use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const USBIP_VERSION: u16 = 0x0111;
pub const OP_REQ_IMPORT: u16 = 0x8003;
pub const OP_REP_IMPORT: u16 = 0x0003;
pub const OP_STATUS_OK: u32 = 0;
pub const OP_STATUS_NODEV: u32 = 4;
pub const USBIP_DEV_PATH_MAX: usize = 256;
pub const USBIP_BUS_ID_SIZE: usize = 32;

pub const USBIP_CMD_SUBMIT: u32 = 0x0000_0001;
pub const USBIP_CMD_UNLINK: u32 = 0x0000_0002;
pub const USBIP_RET_SUBMIT: u32 = 0x0000_0003;
pub const USBIP_RET_UNLINK: u32 = 0x0000_0004;

pub const USBIP_DIR_OUT: u32 = 0;
pub const USBIP_DIR_IN: u32 = 1;

pub const USBIP_HEADER_LEN: usize = 48;
pub const USBIP_ISO_DESC_LEN: usize = 16;

/// Hard upper bound for a single URB transfer buffer (4 MiB) to prevent OOM DoS.
pub const MAX_URB_TRANSFER_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound for isochronous packet descriptors per URB.
pub const MAX_ISO_PACKETS: u32 = 1024;

/// Linux USB/IP encodes non-ISO transfers with `number_of_packets = 0xFFFF_FFFF` (-1) or `0`.
pub const USBIP_NON_ISO_PACKETS: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbIpHeaderBasic {
    pub command: u32,
    pub seqnum: u32,
    pub devid: u32,
    pub direction: u32,
    pub ep: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoPacketDescriptor {
    pub offset: u32,
    pub length: u32,
    pub actual_length: u32,
    pub status: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdSubmit {
    pub header: UsbIpHeaderBasic,
    pub transfer_flags: u32,
    pub transfer_buffer_length: u32,
    pub start_frame: u32,
    pub number_of_packets: u32,
    pub interval: u32,
    pub setup: [u8; 8],
    pub transfer_buffer: Bytes,
    pub iso_descriptors: Vec<IsoPacketDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetSubmit {
    pub header: UsbIpHeaderBasic,
    pub status: i32,
    pub actual_length: u32,
    pub start_frame: u32,
    pub number_of_packets: u32,
    pub error_count: u32,
    pub transfer_buffer: Bytes,
    pub iso_descriptors: Vec<IsoPacketDescriptor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdUnlink {
    pub header: UsbIpHeaderBasic,
    pub unlink_seqnum: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetUnlink {
    pub header: UsbIpHeaderBasic,
    pub status: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbIpPacket {
    CmdSubmit(CmdSubmit),
    RetSubmit(RetSubmit),
    CmdUnlink(CmdUnlink),
    RetUnlink(RetUnlink),
}

fn normalized_iso_count(number_of_packets: u32) -> Result<usize> {
    if number_of_packets == 0 || number_of_packets == USBIP_NON_ISO_PACKETS {
        return Ok(0);
    }
    if number_of_packets > MAX_ISO_PACKETS {
        bail!(
            "USB/IP ISO packet count {} exceeds limit {}",
            number_of_packets,
            MAX_ISO_PACKETS
        );
    }
    Ok(number_of_packets as usize)
}

fn validate_direction(direction: u32) -> Result<()> {
    if direction != USBIP_DIR_OUT && direction != USBIP_DIR_IN {
        bail!("Invalid USB/IP direction: {}", direction);
    }
    Ok(())
}

fn write_basic(out: &mut BytesMut, h: &UsbIpHeaderBasic) {
    out.put_u32(h.command);
    out.put_u32(h.seqnum);
    out.put_u32(h.devid);
    out.put_u32(h.direction);
    out.put_u32(h.ep);
}

fn read_basic(buf: &[u8]) -> Result<UsbIpHeaderBasic> {
    if buf.len() < 20 {
        bail!("Short USB/IP basic header");
    }
    let command = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let seqnum = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let devid = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let direction = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let ep = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
    validate_direction(direction)?;
    Ok(UsbIpHeaderBasic {
        command,
        seqnum,
        devid,
        direction,
        ep,
    })
}

fn write_iso_descriptors(out: &mut BytesMut, descs: &[IsoPacketDescriptor]) {
    for d in descs {
        out.put_u32(d.offset);
        out.put_u32(d.length);
        out.put_u32(d.actual_length);
        out.put_u32(d.status);
    }
}

fn read_iso_descriptors(mut slice: &[u8], count: usize) -> Result<Vec<IsoPacketDescriptor>> {
    if slice.len() < count * USBIP_ISO_DESC_LEN {
        bail!("Truncated USB/IP ISO descriptors");
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = slice.get_u32();
        let length = slice.get_u32();
        let actual_length = slice.get_u32();
        let status = slice.get_u32();
        out.push(IsoPacketDescriptor {
            offset,
            length,
            actual_length,
            status,
        });
    }
    Ok(out)
}

impl UsbIpPacket {
    pub fn seqnum(&self) -> u32 {
        match self {
            Self::CmdSubmit(p) => p.header.seqnum,
            Self::RetSubmit(p) => p.header.seqnum,
            Self::CmdUnlink(p) => p.header.seqnum,
            Self::RetUnlink(p) => p.header.seqnum,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) -> Result<()> {
        match self {
            Self::CmdSubmit(cmd) => {
                validate_direction(cmd.header.direction)?;
                let iso_count = normalized_iso_count(cmd.number_of_packets)?;
                if cmd.iso_descriptors.len() != iso_count {
                    bail!(
                        "CMD_SUBMIT iso_descriptors len {} != number_of_packets {}",
                        cmd.iso_descriptors.len(),
                        iso_count
                    );
                }
                let transfer_len = cmd.transfer_buffer_length as usize;
                if transfer_len > MAX_URB_TRANSFER_BYTES {
                    bail!(
                        "CMD_SUBMIT transfer_buffer_length {} exceeds limit {}",
                        transfer_len,
                        MAX_URB_TRANSFER_BYTES
                    );
                }
                let payload_len = if cmd.header.direction == USBIP_DIR_OUT {
                    if cmd.transfer_buffer.len() != transfer_len {
                        bail!(
                            "CMD_SUBMIT OUT transfer_buffer len {} != transfer_buffer_length {}",
                            cmd.transfer_buffer.len(),
                            transfer_len
                        );
                    }
                    transfer_len
                } else {
                    0
                };
                out.reserve(USBIP_HEADER_LEN + payload_len + iso_count * USBIP_ISO_DESC_LEN);
                let mut basic = cmd.header;
                basic.command = USBIP_CMD_SUBMIT;
                write_basic(out, &basic);
                out.put_u32(cmd.transfer_flags);
                out.put_u32(cmd.transfer_buffer_length);
                out.put_u32(cmd.start_frame);
                out.put_u32(cmd.number_of_packets);
                out.put_u32(cmd.interval);
                out.put_slice(&cmd.setup);
                if payload_len > 0 {
                    out.put_slice(&cmd.transfer_buffer);
                }
                write_iso_descriptors(out, &cmd.iso_descriptors);
                Ok(())
            }
            Self::RetSubmit(ret) => {
                validate_direction(ret.header.direction)?;
                let iso_count = normalized_iso_count(ret.number_of_packets)?;
                if ret.iso_descriptors.len() != iso_count {
                    bail!(
                        "RET_SUBMIT iso_descriptors len {} != number_of_packets {}",
                        ret.iso_descriptors.len(),
                        iso_count
                    );
                }
                let actual_len = ret.actual_length as usize;
                if actual_len > MAX_URB_TRANSFER_BYTES {
                    bail!(
                        "RET_SUBMIT actual_length {} exceeds limit {}",
                        actual_len,
                        MAX_URB_TRANSFER_BYTES
                    );
                }
                // For IN transfers, the wire payload carries `transfer_buffer` (matching
                // `actual_length` for non-ISO, or packed ISO payload for ISO). For OUT transfers,
                // no payload travels back on the wire.
                let payload_len = if ret.header.direction == USBIP_DIR_IN {
                    if iso_count == 0 && ret.transfer_buffer.len() != actual_len {
                        bail!(
                            "RET_SUBMIT IN transfer_buffer len {} != actual_length {}",
                            ret.transfer_buffer.len(),
                            actual_len
                        );
                    }
                    ret.transfer_buffer.len()
                } else {
                    0
                };
                out.reserve(USBIP_HEADER_LEN + payload_len + iso_count * USBIP_ISO_DESC_LEN);
                let mut basic = ret.header;
                basic.command = USBIP_RET_SUBMIT;
                write_basic(out, &basic);
                out.put_i32(ret.status);
                out.put_u32(ret.actual_length);
                out.put_u32(ret.start_frame);
                out.put_u32(ret.number_of_packets);
                out.put_u32(ret.error_count);
                out.put_slice(&[0u8; 8]);
                if payload_len > 0 {
                    out.put_slice(&ret.transfer_buffer);
                }
                write_iso_descriptors(out, &ret.iso_descriptors);
                Ok(())
            }
            Self::CmdUnlink(cmd) => {
                validate_direction(cmd.header.direction)?;
                out.reserve(USBIP_HEADER_LEN);
                let mut basic = cmd.header;
                basic.command = USBIP_CMD_UNLINK;
                write_basic(out, &basic);
                out.put_u32(cmd.unlink_seqnum);
                out.put_slice(&[0u8; 24]);
                Ok(())
            }
            Self::RetUnlink(ret) => {
                validate_direction(ret.header.direction)?;
                out.reserve(USBIP_HEADER_LEN);
                let mut basic = ret.header;
                basic.command = USBIP_RET_UNLINK;
                write_basic(out, &basic);
                out.put_i32(ret.status);
                out.put_slice(&[0u8; 24]);
                Ok(())
            }
        }
    }

    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let mut buf = BytesMut::new();
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }
}

/// Incremental USB/IP v1.1.1 stream decoder.
///
/// Tracks `seqnum -> direction` for in-flight `CMD_SUBMIT`s when requested so that
/// `RET_SUBMIT` packets whose wire header zeroes `direction` (as Linux kernel `usbip-host`
/// does) still parse accurately.
#[derive(Debug, Default)]
pub struct UsbIpDecoder {
    inflight_directions: HashMap<u32, u32>,
}

impl UsbIpDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the direction of an outbound `CMD_SUBMIT` so a subsequent `RET_SUBMIT`
    /// with a zeroed header direction still knows whether to expect a wire payload.
    pub fn record_inflight_direction(&mut self, seqnum: u32, direction: u32) {
        if self.inflight_directions.len() >= 512 {
            self.inflight_directions.clear();
        }
        self.inflight_directions.insert(seqnum, direction);
    }

    pub fn forget_inflight(&mut self, seqnum: u32) {
        self.inflight_directions.remove(&seqnum);
    }

    /// Attempts to decode one complete `UsbIpPacket` from the front of `src`.
    /// Returns `Ok(None)` when more bytes are needed.
    pub fn decode(&mut self, src: &mut BytesMut) -> Result<Option<UsbIpPacket>> {
        if src.len() < USBIP_HEADER_LEN {
            return Ok(None);
        }

        let mut basic = read_basic(&src[..20])?;
        let w5 = u32::from_be_bytes([src[20], src[21], src[22], src[23]]);
        let w6 = u32::from_be_bytes([src[24], src[25], src[26], src[27]]);
        let w7 = u32::from_be_bytes([src[28], src[29], src[30], src[31]]);
        let w8 = u32::from_be_bytes([src[32], src[33], src[34], src[35]]);
        let w9 = u32::from_be_bytes([src[36], src[37], src[38], src[39]]);

        match basic.command {
            USBIP_CMD_SUBMIT => {
                let transfer_buffer_length = w6;
                if transfer_buffer_length as usize > MAX_URB_TRANSFER_BYTES {
                    bail!(
                        "Incoming CMD_SUBMIT transfer_buffer_length {} exceeds limit {}",
                        transfer_buffer_length,
                        MAX_URB_TRANSFER_BYTES
                    );
                }
                let iso_count = normalized_iso_count(w8)?;
                let payload_len = if basic.direction == USBIP_DIR_OUT {
                    transfer_buffer_length as usize
                } else {
                    0
                };
                let iso_bytes = iso_count
                    .checked_mul(USBIP_ISO_DESC_LEN)
                    .ok_or_else(|| anyhow::anyhow!("ISO byte length overflow"))?;
                let total_len = USBIP_HEADER_LEN
                    .checked_add(payload_len)
                    .and_then(|v| v.checked_add(iso_bytes))
                    .ok_or_else(|| anyhow::anyhow!("CMD_SUBMIT frame length overflow"))?;
                if src.len() < total_len {
                    return Ok(None);
                }

                let mut setup = [0u8; 8];
                setup.copy_from_slice(&src[40..48]);
                src.advance(USBIP_HEADER_LEN);
                let transfer_buffer = if payload_len > 0 {
                    src.split_to(payload_len).freeze()
                } else {
                    Bytes::new()
                };
                let iso_descriptors = if iso_bytes > 0 {
                    let raw = src.split_to(iso_bytes);
                    read_iso_descriptors(&raw, iso_count)?
                } else {
                    Vec::new()
                };
                Ok(Some(UsbIpPacket::CmdSubmit(CmdSubmit {
                    header: basic,
                    transfer_flags: w5,
                    transfer_buffer_length,
                    start_frame: w7,
                    number_of_packets: w8,
                    interval: w9,
                    setup,
                    transfer_buffer,
                    iso_descriptors,
                })))
            }
            USBIP_RET_SUBMIT => {
                let status = w5 as i32;
                let actual_length = w6;
                if actual_length as usize > MAX_URB_TRANSFER_BYTES {
                    bail!(
                        "Incoming RET_SUBMIT actual_length {} exceeds limit {}",
                        actual_length,
                        MAX_URB_TRANSFER_BYTES
                    );
                }
                let iso_count = normalized_iso_count(w8)?;
                let effective_dir = self
                    .inflight_directions
                    .get(&basic.seqnum)
                    .copied()
                    .unwrap_or(basic.direction);
                basic.direction = effective_dir;

                let payload_len = if effective_dir == USBIP_DIR_IN {
                    actual_length as usize
                } else {
                    0
                };
                let iso_bytes = iso_count
                    .checked_mul(USBIP_ISO_DESC_LEN)
                    .ok_or_else(|| anyhow::anyhow!("ISO byte length overflow"))?;
                let total_len = USBIP_HEADER_LEN
                    .checked_add(payload_len)
                    .and_then(|v| v.checked_add(iso_bytes))
                    .ok_or_else(|| anyhow::anyhow!("RET_SUBMIT frame length overflow"))?;
                if src.len() < total_len {
                    return Ok(None);
                }

                self.inflight_directions.remove(&basic.seqnum);
                src.advance(USBIP_HEADER_LEN);
                let transfer_buffer = if payload_len > 0 {
                    src.split_to(payload_len).freeze()
                } else {
                    Bytes::new()
                };
                let iso_descriptors = if iso_bytes > 0 {
                    let raw = src.split_to(iso_bytes);
                    read_iso_descriptors(&raw, iso_count)?
                } else {
                    Vec::new()
                };
                Ok(Some(UsbIpPacket::RetSubmit(RetSubmit {
                    header: basic,
                    status,
                    actual_length,
                    start_frame: w7,
                    number_of_packets: w8,
                    error_count: w9,
                    transfer_buffer,
                    iso_descriptors,
                })))
            }
            USBIP_CMD_UNLINK => {
                src.advance(USBIP_HEADER_LEN);
                Ok(Some(UsbIpPacket::CmdUnlink(CmdUnlink {
                    header: basic,
                    unlink_seqnum: w5,
                })))
            }
            USBIP_RET_UNLINK => {
                src.advance(USBIP_HEADER_LEN);
                Ok(Some(UsbIpPacket::RetUnlink(RetUnlink {
                    header: basic,
                    status: w5 as i32,
                })))
            }
            other => bail!("Unknown USB/IP command: 0x{:08x}", other),
        }
    }
}

pub async fn read_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut UsbIpDecoder,
    buf: &mut BytesMut,
) -> Result<Option<UsbIpPacket>> {
    loop {
        if let Some(pkt) = decoder.decode(buf)? {
            return Ok(Some(pkt));
        }
        let n = reader.read_buf(buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("EOF with {} trailing bytes in USB/IP stream", buf.len());
        }
    }
}

pub async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &UsbIpPacket,
) -> Result<()> {
    let mut buf = BytesMut::new();
    pkt.encode(&mut buf)?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Returns a non-zero Linux/USB-IP speed code (`Unknown` falls back to `High` = 3 so kernel
/// `vhci_hcd` / `usbip-win2` never reject `speed == 0` with `EINVAL`).
pub fn effective_usbip_speed(speed: UsbDeviceSpeed) -> u32 {
    match speed {
        UsbDeviceSpeed::Unknown => UsbDeviceSpeed::High.to_linux_usbip_code(),
        other => other.to_linux_usbip_code(),
    }
}

fn write_padded_cstr(out: &mut BytesMut, s: &str, fixed_len: usize) {
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(fixed_len.saturating_sub(1));
    out.put_slice(&bytes[..copy_len]);
    let pad = fixed_len - copy_len;
    for _ in 0..pad {
        out.put_u8(0);
    }
}

/// Encodes a USB/IP v1.1.1 `OP_REP_IMPORT` reply (8-byte `op_common` + 312-byte big-endian
/// `usbip_usb_device` when `status == OP_STATUS_OK`).
pub fn encode_op_import_reply(dev: &UsbDeviceDescriptor, status: u32) -> Bytes {
    let mut out = BytesMut::with_capacity(if status == OP_STATUS_OK { 320 } else { 8 });
    out.put_u16(USBIP_VERSION);
    out.put_u16(OP_REP_IMPORT);
    out.put_u32(status);
    if status == OP_STATUS_OK {
        let sysfs_path = format!("/sys/devices/usb/{}", dev.bus_id);
        write_padded_cstr(&mut out, &sysfs_path, USBIP_DEV_PATH_MAX);
        write_padded_cstr(&mut out, &dev.bus_id, USBIP_BUS_ID_SIZE);
        out.put_u32(dev.busnum.max(1));
        out.put_u32(dev.devnum.max(1));
        out.put_u32(effective_usbip_speed(dev.speed));
        out.put_u16(dev.vendor_id);
        out.put_u16(dev.product_id);
        out.put_u16(dev.bcd_device);
        out.put_u8(dev.device_class);
        out.put_u8(dev.device_subclass);
        out.put_u8(dev.device_protocol);
        out.put_u8(dev.configuration_value.max(1));
        out.put_u8(dev.num_configurations.max(1));
        out.put_u8(dev.num_interfaces.max(1));
    }
    out.freeze()
}

/// Serves one USB/IP v1.1.1 `OP_REQ_IMPORT` -> `OP_REP_IMPORT` handshake over a local loopback
/// TCP stream (used by Windows `usbip-win2` kernel WSK clients).
pub async fn serve_import_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    dev: &UsbDeviceDescriptor,
) -> Result<()> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let version = u16::from_be_bytes([header[0], header[1]]);
    let code = u16::from_be_bytes([header[2], header[3]]);
    if version != USBIP_VERSION || code != OP_REQ_IMPORT {
        bail!(
            "Unexpected USB/IP management handshake: version=0x{:04x}, code=0x{:04x}",
            version,
            code
        );
    }
    let mut busid_buf = [0u8; USBIP_BUS_ID_SIZE];
    stream.read_exact(&mut busid_buf).await?;
    let reply = encode_op_import_reply(dev, OP_STATUS_OK);
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cmd_and_ret_submit_and_unlink() {
        let mut dec = UsbIpDecoder::new();
        let mut wire = BytesMut::new();

        let cmd_out = UsbIpPacket::CmdSubmit(CmdSubmit {
            header: UsbIpHeaderBasic {
                command: USBIP_CMD_SUBMIT,
                seqnum: 7,
                devid: 0x0001_0002,
                direction: USBIP_DIR_OUT,
                ep: 2,
            },
            transfer_flags: 0,
            transfer_buffer_length: 5,
            start_frame: 0,
            number_of_packets: USBIP_NON_ISO_PACKETS,
            interval: 0,
            setup: [0; 8],
            transfer_buffer: Bytes::from_static(b"hello"),
            iso_descriptors: Vec::new(),
        });
        let ret_in = UsbIpPacket::RetSubmit(RetSubmit {
            header: UsbIpHeaderBasic {
                command: USBIP_RET_SUBMIT,
                seqnum: 8,
                devid: 0x0001_0002,
                direction: USBIP_DIR_IN,
                ep: 1,
            },
            status: 0,
            actual_length: 4,
            start_frame: 0,
            number_of_packets: 0,
            error_count: 0,
            transfer_buffer: Bytes::from_static(b"pong"),
            iso_descriptors: Vec::new(),
        });
        let unlink = UsbIpPacket::CmdUnlink(CmdUnlink {
            header: UsbIpHeaderBasic {
                command: USBIP_CMD_UNLINK,
                seqnum: 9,
                devid: 0x0001_0002,
                direction: USBIP_DIR_OUT,
                ep: 0,
            },
            unlink_seqnum: 7,
        });
        let ret_unlink = UsbIpPacket::RetUnlink(RetUnlink {
            header: UsbIpHeaderBasic {
                command: USBIP_RET_UNLINK,
                seqnum: 9,
                devid: 0x0001_0002,
                direction: USBIP_DIR_OUT,
                ep: 0,
            },
            status: -104,
        });

        cmd_out.encode(&mut wire).unwrap();
        ret_in.encode(&mut wire).unwrap();
        unlink.encode(&mut wire).unwrap();
        ret_unlink.encode(&mut wire).unwrap();

        // Feed byte-by-byte to prove incremental reassembly works across arbitrary chunk splits.
        let all = wire.freeze();
        let mut partial = BytesMut::new();
        let mut decoded = Vec::new();
        for b in all.iter().copied() {
            partial.put_u8(b);
            while let Some(pkt) = dec.decode(&mut partial).unwrap() {
                decoded.push(pkt);
            }
        }
        assert!(partial.is_empty());
        assert_eq!(decoded, vec![cmd_out, ret_in, unlink, ret_unlink]);
    }

    #[test]
    fn rejects_oversized_urb_and_invalid_command() {
        let mut dec = UsbIpDecoder::new();
        let mut bad = BytesMut::new();
        bad.put_u32(USBIP_CMD_SUBMIT);
        bad.put_u32(1);
        bad.put_u32(1);
        bad.put_u32(USBIP_DIR_OUT);
        bad.put_u32(1);
        bad.put_u32(0);
        bad.put_u32((MAX_URB_TRANSFER_BYTES + 1) as u32);
        bad.put_slice(&[0u8; 20]);
        assert!(dec.decode(&mut bad).is_err());

        let mut bad_cmd = BytesMut::new();
        bad_cmd.put_u32(0xDEAD_BEEF);
        bad_cmd.put_slice(&[0u8; 44]);
        assert!(dec.decode(&mut bad_cmd).is_err());
    }

    #[tokio::test]
    async fn op_import_handshake_encodes_exact_320_byte_reply() {
        let dev = UsbDeviceDescriptor {
            bus_id: "1-2".to_owned(),
            busnum: 1,
            devnum: 2,
            speed: UsbDeviceSpeed::Unknown,
            vendor_id: 0x18D1,
            product_id: 0x4EE7,
            bcd_device: 0x0400,
            device_class: 0,
            device_subclass: 0,
            device_protocol: 0,
            configuration_value: 0,
            num_configurations: 0,
            num_interfaces: 0,
            interfaces: Vec::new(),
            manufacturer: String::new(),
            product: String::new(),
            serial_number: String::new(),
        };
        let (mut client, mut server) = tokio::io::duplex(1024);
        let srv = tokio::spawn(async move { serve_import_handshake(&mut server, &dev).await });

        let mut req = BytesMut::with_capacity(40);
        req.put_u16(USBIP_VERSION);
        req.put_u16(OP_REQ_IMPORT);
        req.put_u32(0);
        write_padded_cstr(&mut req, "1-2", USBIP_BUS_ID_SIZE);
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 320];
        client.read_exact(&mut rep).await.unwrap();
        srv.await.unwrap().unwrap();

        assert_eq!(u16::from_be_bytes([rep[0], rep[1]]), USBIP_VERSION);
        assert_eq!(u16::from_be_bytes([rep[2], rep[3]]), OP_REP_IMPORT);
        assert_eq!(u32::from_be_bytes([rep[4], rep[5], rep[6], rep[7]]), OP_STATUS_OK);
        // speed at offset 8 + 256 + 32 + 4 + 4 = 304 must be clamped from Unknown -> High (3).
        assert_eq!(u32::from_be_bytes([rep[304], rep[305], rep[306], rep[307]]), 3);
        assert_eq!(u16::from_be_bytes([rep[308], rep[309]]), 0x18D1);
        assert_eq!(u16::from_be_bytes([rep[310], rep[311]]), 0x4EE7);
    }
}
