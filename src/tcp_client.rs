// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! This file provides a TCP requester backend. It connects to an existing
//! SPDM responder listening on a TCP socket and exchanges messages framed
//! with the spdm-emu socket header:
//!
//!     [ spdm_command : u32 BE ]
//!     [ transport_type : u32 BE ]
//!     [ payload_size : u32 BE ]
//!     [ payload bytes (payload_size) ]
//!
//! The chosen SPDM transport (DOE / MCTP / Storage) is set via
//! `--spdm-transport-protocol` and is encoded in the `transport_type` field.
//!
//! Both directions support chunked I/O: the header carries the payload
//! length, and the body is then read or written in a loop until that many
//! bytes have crossed the socket. This avoids assuming a single TCP read
//! returns a whole SPDM message.
//!
//! SAFETY: This file includes a lot of unsafe Rust.
//! If libspdm behaves in a manor we don't expect this will be very bad,
//! so we are trusting libspdm here.

use crate::*;
use core::ffi::c_void;
use libspdm::spdm::{LIBSPDM_MAX_SPDM_MSG_SIZE, TransportLayer};
use once_cell::sync::Lazy;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::slice::{from_raw_parts, from_raw_parts_mut};
use std::sync::Mutex;
use std::time::Duration;

const SEND_RECEIVE_BUFFER_LEN: usize = LIBSPDM_MAX_SPDM_MSG_SIZE as usize;

const SOCKET_SPDM_COMMAND_NORMAL: u32 = 0x01;

const SOCKET_TRANSPORT_TYPE_MCTP: u32 = 0x01;
const SOCKET_TRANSPORT_TYPE_PCI_DOE: u32 = 0x02;
const SOCKET_TRANSPORT_TYPE_SCSI: u32 = 0x03;

const SPDM_EMU_HEADER_LEN: usize = 12;
// Upper bound for a single read()/write() syscall on the SPDM payload. The
// total message is moved across the socket as a sequence of these chunks.
const TCP_CHUNK_SIZE: usize = 4096;

static CLIENT_CONNECTION: Lazy<Mutex<Option<TcpStream>>> = Lazy::new(|| Mutex::new(None));
static SOCKET_TRANSPORT: Lazy<Mutex<u32>> =
    Lazy::new(|| Mutex::new(SOCKET_TRANSPORT_TYPE_PCI_DOE));

fn transport_layer_to_socket_type(t: TransportLayer) -> u32 {
    match t {
        TransportLayer::Doe => SOCKET_TRANSPORT_TYPE_PCI_DOE,
        TransportLayer::Mctp => SOCKET_TRANSPORT_TYPE_MCTP,
        TransportLayer::Storage => SOCKET_TRANSPORT_TYPE_SCSI,
    }
}

/// Write `buf` to the stream in `TCP_CHUNK_SIZE` slices, retrying until every
/// byte is delivered.
fn write_chunked(stream: &mut TcpStream, buf: &[u8]) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let end = (offset + TCP_CHUNK_SIZE).min(buf.len());
        stream.write_all(&buf[offset..end])?;
        offset = end;
    }
    Ok(())
}

/// Read exactly `buf.len()` bytes from the stream, looping over short reads
/// in `TCP_CHUNK_SIZE` slices.
fn read_chunked(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let end = (offset + TCP_CHUNK_SIZE).min(buf.len());
        stream.read_exact(&mut buf[offset..end])?;
        offset = end;
    }
    Ok(())
}

/// # Summary
///
/// Sends a transport-framed SPDM message to the remote TCP responder,
/// prefixed with the spdm-emu socket header. The payload is then streamed
/// out in `TCP_CHUNK_SIZE` chunks so arbitrarily-large messages cross the
/// socket safely.
///
/// # Parameter
///
/// * `_context`: The SPDM context
/// * `message_size`: Number of elements in `message_ptr` to send
/// * `message_ptr`: A pointer to the data buffer to be sent
/// * `timeout`: Transaction timeout in microseconds (0 = no timeout)
///
/// # Returns
///
/// (0) on success
///
/// # Panics
///
/// Panics if the buffers passed in are invalid or for any other point of
/// failure.
#[unsafe(no_mangle)]
unsafe extern "C" fn tclient_send_message(
    _context: *mut c_void,
    message_size: usize,
    message_ptr: *const c_void,
    timeout: u64,
) -> u32 {
    match &mut *CLIENT_CONNECTION.lock().unwrap() {
        Some(stream) => {
            let message = message_ptr as *const u8;
            let msg_buf = unsafe { from_raw_parts(message, message_size) };

            if timeout == 0 {
                stream
                    .set_write_timeout(None)
                    .expect("Couldn't set write timeout");
            } else {
                stream
                    .set_write_timeout(Some(Duration::from_micros(timeout)))
                    .expect("Couldn't set write timeout");
            }

            let spdm_command: u32 = SOCKET_SPDM_COMMAND_NORMAL;
            let spdm_transport: u32 = *SOCKET_TRANSPORT.lock().unwrap();
            let payload_size: u32 = u32::try_from(message_size).unwrap();

            let mut header = [0u8; SPDM_EMU_HEADER_LEN];
            header[0..4].copy_from_slice(&spdm_command.to_be_bytes());
            header[4..8].copy_from_slice(&spdm_transport.to_be_bytes());
            header[8..12].copy_from_slice(&payload_size.to_be_bytes());

            stream.write_all(&header).expect("Failed to write header");
            write_chunked(stream, msg_buf).expect("Failed to write payload");
            stream.flush().unwrap();
        }
        None => {
            unreachable!("TCP stream lost")
        }
    }
    0
}

/// # Summary
///
/// Receives a transport-framed SPDM message from the remote TCP responder.
///
/// First reads the 12-byte spdm-emu header to learn the payload length, then
/// loops `read_exact` calls in `TCP_CHUNK_SIZE` slices until the entire
/// payload has been pulled off the socket. This handles fragmented TCP
/// reads that the previous single-read implementation could not.
///
/// # Parameter
///
/// * `_context`: The SPDM context
/// * `message_size`: Returns the number of bytes received in this transaction
/// * `msg_buf_ptr`: A pointer to a data buffer of a minimum size of
///                 `SEND_RECEIVE_BUFFER_LEN` to capture the received bytes.
/// * `timeout`: Transaction timeout in microseconds (0 = no timeout)
///
/// # Returns
///
/// (0) on success
///
/// # Panics
///
/// Panics if the buffers passed in are invalid or for any other point of
/// failure.
#[unsafe(no_mangle)]
unsafe extern "C" fn tclient_receive_message(
    _context: *mut c_void,
    message_size: *mut usize,
    msg_buf_ptr: *mut *mut c_void,
    timeout: u64,
) -> u32 {
    match &mut *CLIENT_CONNECTION.lock().unwrap() {
        Some(stream) => {
            let message = unsafe { *msg_buf_ptr as *mut u8 };
            let msg_buf = unsafe { from_raw_parts_mut(message, SEND_RECEIVE_BUFFER_LEN) };

            if timeout == 0 {
                stream
                    .set_read_timeout(None)
                    .expect("Couldn't set read timeout");
            } else {
                stream
                    .set_read_timeout(Some(Duration::from_micros(timeout)))
                    .expect("Couldn't set read timeout");
            }

            let mut header = [0u8; SPDM_EMU_HEADER_LEN];
            if let Err(e) = stream.read_exact(&mut header) {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    warn!("Connection dropped to TCP responder, exiting...");
                    std::process::exit(0);
                }
                panic!("Failed to read spdm-emu header: {e}");
            }

            let spdm_command = u32::from_be_bytes(header[0..4].try_into().unwrap());
            let spdm_transport = u32::from_be_bytes(header[4..8].try_into().unwrap());
            let payload_size = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;

            assert_eq!(
                spdm_command, SOCKET_SPDM_COMMAND_NORMAL,
                "Unexpected spdm-emu command from responder: {spdm_command:#x}"
            );
            let expected_transport = *SOCKET_TRANSPORT.lock().unwrap();
            assert_eq!(
                spdm_transport, expected_transport,
                "Responder transport {spdm_transport:#x} does not match \
                 requester transport {expected_transport:#x}"
            );
            assert!(
                payload_size <= msg_buf.len(),
                "spdm-emu payload size {payload_size} exceeds receive buffer {}",
                msg_buf.len()
            );

            if let Err(e) = read_chunked(stream, &mut msg_buf[..payload_size]) {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    warn!("Connection dropped to TCP responder, exiting...");
                    std::process::exit(0);
                }
                panic!("Failed to read spdm-emu payload: {e}");
            }

            unsafe { *message_size = payload_size };
        }
        None => {
            unreachable!("TCP stream lost")
        }
    }

    0
}

/// # Summary
///
/// Connects to the remote responder at `addr` and registers the SPDM
/// `context` for the TCP requester backend.
///
/// # Parameter
///
/// * `context`: The SPDM context
/// * `addr`: The remote address in `host:port` form, e.g. `127.0.0.1:5555`.
/// * `transport`: The SPDM transport whose value is encoded into the
///                spdm-emu header on every send and validated on receive.
///
/// # Returns
///
/// Ok(()) on success
pub fn register_device(
    context: *mut c_void,
    addr: &str,
    transport: TransportLayer,
) -> Result<(), ()> {
    let stream = TcpStream::connect(addr).map_err(|e| {
        error!("Failed to connect to TCP responder at {addr}: {e}");
    })?;

    if let Err(e) = stream.set_nodelay(true) {
        warn!("Could not set TCP_NODELAY on stream: {e}");
    }

    *(CLIENT_CONNECTION.lock().unwrap()) = Some(stream);
    *(SOCKET_TRANSPORT.lock().unwrap()) = transport_layer_to_socket_type(transport);
    info!("Connected to TCP responder at {addr}");

    unsafe {
        libspdm_register_device_io_func(
            context,
            Some(tclient_send_message),
            Some(tclient_receive_message),
        );
        io_buffers::libspdm_setup_io_buffers(
            context,
            SEND_RECEIVE_BUFFER_LEN,
            SEND_RECEIVE_BUFFER_LEN,
        )?;
    }

    Ok(())
}
