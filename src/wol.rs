//! Wake-on-LAN 102-byte magic packet builder and UDP broadcast sender.
//! Supports optional Linux `SO_BINDTODEVICE` (for multi-homed routers and hosts
//! with multiple bridges/interfaces such as `br-lan`) and optional local bind IP.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

pub const MAGIC_PACKET_LEN: usize = 102;

/// Build standard 102-byte Wake-on-LAN magic packet: 6x 0xFF + 16x 6-byte MAC.
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; MAGIC_PACKET_LEN] {
    let mut pkt = [0u8; MAGIC_PACKET_LEN];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&mac);
    }
    pkt
}

#[derive(Debug, Clone, Default)]
pub struct WolOptions {
    /// Optional local IPv4 address to bind the UDP socket to (e.g. `10.0.0.1`).
    pub bind_ip: Option<Ipv4Addr>,
    /// Optional Linux network interface name (e.g. `br-lan`) bound via `SO_BINDTODEVICE`.
    pub interface: Option<String>,
    /// Number of times to transmit the 102-byte datagram (default 1, clamped 1..=5).
    pub repeat: u8,
}

impl WolOptions {
    pub fn effective_repeat(&self) -> u8 {
        self.repeat.clamp(1, 5)
    }
}

pub trait WolSender {
    /// The MAC is already embedded in the magic packet; no separate argument is needed.
    fn send_wol(
        &self,
        broadcast_ipv4: Ipv4Addr,
        port: u16,
        packet: &[u8; MAGIC_PACKET_LEN],
    ) -> Result<(), io::Error>;
}

#[derive(Debug, Clone, Default)]
pub struct UdpWolSender {
    pub options: WolOptions,
}

impl UdpWolSender {
    pub fn new(options: WolOptions) -> Self {
        Self { options }
    }
}

impl WolSender for UdpWolSender {
    fn send_wol(
        &self,
        broadcast_ipv4: Ipv4Addr,
        port: u16,
        packet: &[u8; MAGIC_PACKET_LEN],
    ) -> Result<(), io::Error> {
        let bind_ip = self.options.bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0))?;
        sock.set_broadcast(true)?;

        if let Some(ref iface) = self.options.interface {
            bind_socket_to_device(&sock, iface)?;
        }

        let target = SocketAddrV4::new(broadcast_ipv4, port);
        let count = self.options.effective_repeat();
        for _ in 0..count {
            let sent = sock.send_to(packet, target)?;
            if sent != MAGIC_PACKET_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short UDP send: {sent} != {MAGIC_PACKET_LEN}"),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn bind_socket_to_device(sock: &UdpSocket, iface: &str) -> Result<(), io::Error> {
    use std::os::unix::io::AsRawFd;

    let bytes = iface.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid network interface name: {iface}"),
        ));
    }

    let mut name = [0u8; libc::IFNAMSIZ];
    name[..bytes.len()].copy_from_slice(bytes);

    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr() as *const libc::c_void,
            (bytes.len() + 1) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn bind_socket_to_device(_sock: &UdpSocket, _iface: &str) -> Result<(), io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_BINDTODEVICE is only supported on Linux",
    ))
}
