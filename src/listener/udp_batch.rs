//! High-performance UDP I/O using recvmmsg/sendmmsg on Linux via the
//! safe `nix` wrappers. Falls back to standard recv_from/send_to on
//! other platforms.
//!
//! This module is `#![forbid(unsafe_code)]` — every syscall goes
//! through an audited `nix` wrapper.

#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::net::{SocketAddrV4, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;

/// Maximum packets to receive/send in a single syscall
const BATCH_SIZE: usize = 64;
/// Maximum DNS UDP packet size
const PKT_SIZE: usize = 4096;

/// A received UDP packet with its source address and length.
pub struct RecvPacket {
    pub buf: [u8; PKT_SIZE],
    pub len: usize,
    pub src: SocketAddr,
    /// The address the packet was sent to; `None` when the socket is bound to
    /// one address, or when the reply cannot come from it (multicast).
    pub local: Option<IpAddr>,
}

/// A response to send.
pub struct SendPacket {
    pub data: Vec<u8>,
    pub dest: SocketAddr,
    /// Source address of the reply (RFC 2181 §4.1); `None` leaves the choice
    /// to the kernel.
    pub local: Option<IpAddr>,
}

/// Ask the kernel for the destination address of each packet received on a
/// socket bound to the wildcard address, so that the reply can leave from it
/// (RFC 2181 §4.1).
#[cfg(target_os = "linux")]
pub fn receive_destination_address(socket: &impl AsFd, bound: IpAddr) -> io::Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};
    if !bound.is_unspecified() {
        return Ok(());
    }
    match bound {
        IpAddr::V4(_) => setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?,
        // Also covers the IPv4 packets of a dual-stack socket, whose
        // addresses arrive in the IPv4-mapped form.
        IpAddr::V6(_) => setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?,
    }
    Ok(())
}

/// The packet information that makes `local` the source address.
#[cfg(target_os = "linux")]
enum SourceAddress {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

#[cfg(target_os = "linux")]
impl SourceAddress {
    fn new(local: IpAddr) -> Self {
        match local {
            IpAddr::V4(address) => Self::V4(libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            }),
            IpAddr::V6(address) => Self::V6(libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: address.octets(),
                },
                ipi6_ifindex: 0,
            }),
        }
    }

    fn control_message(&self) -> nix::sys::socket::ControlMessage<'_> {
        use nix::sys::socket::ControlMessage;
        match self {
            Self::V4(info) => ControlMessage::Ipv4PacketInfo(info),
            Self::V6(info) => ControlMessage::Ipv6PacketInfo(info),
        }
    }
}

/// The address a reply to this packet has to come from.
#[cfg(target_os = "linux")]
fn destination_address(message: &nix::sys::socket::ControlMessageOwned) -> Option<IpAddr> {
    use nix::sys::socket::ControlMessageOwned;
    let address = match message {
        // `ipi_spec_dst` is the local address even for a broadcast packet.
        ControlMessageOwned::Ipv4PacketInfo(info) => {
            IpAddr::from(info.ipi_spec_dst.s_addr.to_ne_bytes())
        }
        ControlMessageOwned::Ipv6PacketInfo(info) => IpAddr::from(info.ipi6_addr.s6_addr),
        _ => return None,
    };
    (!address.is_multicast() && !address.is_unspecified()).then_some(address)
}

/// Send one reply from the address its query was sent to.
#[cfg(target_os = "linux")]
pub async fn send_reply(
    socket: &tokio::net::UdpSocket,
    data: &[u8],
    dest: SocketAddr,
    local: Option<IpAddr>,
) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, SockaddrStorage, sendmsg};
    use std::os::fd::AsRawFd;
    let Some(local) = local else {
        return socket.send_to(data, dest).await;
    };
    let source = SourceAddress::new(local);
    let dest = SockaddrStorage::from(dest);
    socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            sendmsg(
                socket.as_raw_fd(),
                &[io::IoSlice::new(data)],
                &[source.control_message()],
                MsgFlags::empty(),
                Some(&dest),
            )
            .map_err(io::Error::from)
        })
        .await
}

/// Batch-receive UDP packets using recvmmsg (Linux only).
/// Returns the number of packets received.
#[cfg(target_os = "linux")]
pub fn recvmmsg_batch(fd: i32, packets: &mut [RecvPacket]) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg};
    use std::io::IoSliceMut;

    let batch = packets.len().min(BATCH_SIZE);
    if batch == 0 {
        return Ok(0);
    }

    let mut headers: MultiHeaders<SockaddrStorage> =
        MultiHeaders::preallocate(batch, Some(nix::cmsg_space!(libc::in6_pktinfo)));

    // Collect the lengths and addresses inside this scope so the iovec
    // borrows from `packets` are released before we mutate `packets` below.
    let collected: Vec<(usize, Option<SockaddrStorage>, Option<IpAddr>)> = {
        let mut slice_groups: Vec<[IoSliceMut<'_>; 1]> = packets[..batch]
            .iter_mut()
            .map(|p| [IoSliceMut::new(&mut p.buf[..])])
            .collect();

        recvmmsg(
            fd,
            &mut headers,
            slice_groups.iter_mut(),
            MsgFlags::MSG_WAITFORONE,
            None,
        )
        .map_err(io::Error::from)?
        .map(|r| {
            let local = r
                .cmsgs()
                .ok()
                .and_then(|mut messages| messages.find_map(|m| destination_address(&m)));
            (r.bytes, r.address, local)
        })
        .collect()
    };

    let count = collected.len();
    for (i, (bytes, addr, local)) in collected.into_iter().enumerate() {
        packets[i].len = bytes;
        packets[i].local = local;
        if let Some(addr) = addr {
            packets[i].src = sockaddr_storage_to_socketaddr(&addr);
        }
    }

    Ok(count)
}

/// Batch-send UDP packets using sendmmsg (Linux only). Sends the leading
/// packets that share one source address, and returns how many were sent.
#[cfg(target_os = "linux")]
pub fn sendmmsg_batch(fd: i32, packets: &[SendPacket]) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, sendmmsg};
    use std::io::IoSlice;

    let Some(first) = packets.first() else {
        return Ok(0);
    };
    let batch = packets
        .iter()
        .take(BATCH_SIZE)
        .take_while(|packet| packet.local == first.local)
        .count();
    let source = first.local.map(SourceAddress::new);
    let control: Vec<_> = source.iter().map(SourceAddress::control_message).collect();
    let control_space = source.as_ref().map(|source| match source {
        SourceAddress::V4(_) => nix::cmsg_space!(libc::in_pktinfo),
        SourceAddress::V6(_) => nix::cmsg_space!(libc::in6_pktinfo),
    });

    let mut headers: MultiHeaders<SockaddrStorage> =
        MultiHeaders::preallocate(batch, control_space);

    let slice_groups: Vec<[IoSlice<'_>; 1]> = packets[..batch]
        .iter()
        .map(|p| [IoSlice::new(&p.data)])
        .collect();

    let addrs: Vec<Option<SockaddrStorage>> = packets[..batch]
        .iter()
        .map(|p| Some(SockaddrStorage::from(p.dest)))
        .collect();

    let results = sendmmsg(
        fd,
        &mut headers,
        slice_groups.iter(),
        &addrs,
        &control,
        MsgFlags::empty(),
    )
    .map_err(io::Error::from)?;

    Ok(results.count())
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_socketaddr(ss: &nix::sys::socket::SockaddrStorage) -> SocketAddr {
    if let Some(sa4) = ss.as_sockaddr_in() {
        SocketAddr::V4(SocketAddrV4::new(sa4.ip(), sa4.port()))
    } else if let Some(sa6) = ss.as_sockaddr_in6() {
        SocketAddr::V6(SocketAddrV6::new(
            sa6.ip(),
            sa6.port(),
            sa6.flowinfo(),
            sa6.scope_id(),
        ))
    } else {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    }
}

// Non-Linux stubs
#[cfg(not(target_os = "linux"))]
pub fn recvmmsg_batch(_fd: i32, _packets: &mut [RecvPacket]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "recvmmsg not available",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn sendmmsg_batch(_fd: i32, _packets: &[SendPacket]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sendmmsg not available",
    ))
}

/// Create pre-allocated receive packet batch.
pub fn alloc_recv_batch(count: usize) -> Vec<RecvPacket> {
    (0..count)
        .map(|_| RecvPacket {
            buf: [0u8; PKT_SIZE],
            len: 0,
            src: SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            local: None,
        })
        .collect()
}
