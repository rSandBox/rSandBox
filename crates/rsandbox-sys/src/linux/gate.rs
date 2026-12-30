// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The calls of the gate: the one way a cell reaches the network through the
//! launcher.
//!
//! A cell that may reach the network keeps a network namespace of its own,
//! where there is no route to anywhere. The launcher stands outside that
//! namespace and must stay there: it has no right over it. So the stage,
//! which is inside for as long as the cell is built, makes the sockets the
//! gate listens on and hands them to the launcher across a socket pair: a
//! socket belongs to the namespace it was made in, whoever holds it. These
//! are the calls that hand a descriptor over, that start a connection
//! without waiting for it, that say whether it was made, and that wait for
//! many descriptors at once.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::{last_error, owned};

/// What a descriptor is waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    /// Until it can be read from, has nothing more to say, or has failed.
    ToRead,
    /// Until it can be written to, or will never be written to again.
    ToWrite,
}

/// One descriptor waited for, as [`signal::wait_with`](super::signal::wait_with)
/// takes many at once.
#[derive(Debug)]
pub struct Wait<'a> {
    descriptor: BorrowedFd<'a>,
    wanted: libc::c_short,
    ready: libc::c_short,
}

impl<'a> Wait<'a> {
    /// Wait for `descriptor` to be `wanted`.
    pub fn new(descriptor: impl Into<BorrowedFd<'a>>, wanted: Wanted) -> Self {
        Self {
            descriptor: descriptor.into(),
            wanted: match wanted {
                Wanted::ToRead => libc::POLLIN,
                Wanted::ToWrite => libc::POLLOUT,
            },
            ready: 0,
        }
    }

    /// Whether it can be read from, has nothing more to say, or has failed:
    /// a read now will not wait.
    pub fn readable(&self) -> bool {
        self.ready & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
    }

    /// Whether it can be written to, or never will again: a write now will
    /// not wait.
    pub fn writable(&self) -> bool {
        self.ready & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0
    }

    /// Whether the descriptor failed, or is no longer open.
    pub fn failed(&self) -> bool {
        self.ready & (libc::POLLERR | libc::POLLNVAL) != 0
    }

    /// The descriptor and what is wanted of it, as the call that waits takes
    /// them.
    pub(super) fn asked(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.descriptor.as_raw_fd(),
            events: self.wanted,
            revents: 0,
        }
    }

    /// Note what the wait found ready.
    pub(super) fn note(&mut self, ready: libc::c_short) {
        self.ready = ready;
    }
}

/// A stream socket pair of the Unix family, whose ends close at `exec`.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [-1 as libc::c_int; 2];
    // SAFETY: `ends` is a valid, writable pair of integers; socketpair writes
    // two open descriptors into it, or none.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            ends.as_mut_ptr(),
        )
    } < 0
    {
        return Err(last_error());
    }
    // SAFETY: both descriptors are new and open.
    Ok((unsafe { OwnedFd::from_raw_fd(ends[0]) }, unsafe {
        OwnedFd::from_raw_fd(ends[1])
    }))
}

/// Say `bytes` into `socket`, as much of them as it takes, and answer how
/// many it took: with `waits`, when it has taken some; without, at once, with
/// an error where it takes none now. Where nobody holds the other end the
/// answer is an error, `EPIPE`, and no signal is raised, whatever this
/// process does with `SIGPIPE`.
pub fn say(socket: &impl AsFd, bytes: &[u8], waits: bool) -> io::Result<usize> {
    let flags = libc::MSG_NOSIGNAL | if waits { 0 } else { libc::MSG_DONTWAIT };
    // SAFETY: `socket` is an open descriptor, and the kernel reads at most
    // `bytes.len()` bytes from a slice that is that long.
    let said = unsafe {
        libc::send(
            socket.as_fd().as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            flags,
        )
    };
    usize::try_from(said).map_err(|_| last_error())
}

/// The room a control message takes that carries one descriptor, as the
/// kernel's `CMSG_SPACE` counts it: a header and the descriptor, each rounded
/// up to the length of a long, which is the alignment of a header.
fn room_for_one() -> usize {
    let line = std::mem::size_of::<libc::c_ulong>();
    let round = |bytes: usize| (bytes + line - 1) & !(line - 1);
    round(std::mem::size_of::<libc::cmsghdr>()) + round(std::mem::size_of::<libc::c_int>())
}

/// Hand `descriptor` to whoever holds the other end of `channel`, in one
/// message of its own. It arrives there as a descriptor of that process,
/// closing at its `exec`, and the copy on this side is untouched.
pub fn hand_over(channel: &impl AsFd, descriptor: &impl AsFd) -> io::Result<()> {
    let handed = descriptor.as_fd().as_raw_fd();
    let mut byte = [0u8; 1];
    let mut control = vec![0u8; room_for_one()];
    let mut vector = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // The header of a message: all zeros, and then the fields that matter.
    // The C library of musl keeps two padding fields of it private, so the
    // record cannot be written whole.
    // SAFETY: `msghdr` is a record of integers and pointers, and all zeros is
    // a valid value for it.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // The type of a length is the C library's, and not one type in every
    // library: usize with glibc, u32 with musl.
    message.msg_controllen = control.len() as _;
    // SAFETY: the message names `control`, which is as long as CMSG_SPACE
    // says one header and one descriptor need, so the header it starts with is
    // there. It is written field by field, with lengths the kernel defines,
    // and the descriptor is copied into the place CMSG_DATA names, which has
    // room for exactly one.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(&handed, libc::CMSG_DATA(header).cast::<libc::c_int>(), 1);
    }
    // SAFETY: `channel` is an open socket; every pointer in `message` is
    // valid for the length given with it, and the call reads only what they
    // point to, then writes the fields that say what it sent.
    if unsafe { libc::sendmsg(channel.as_fd().as_raw_fd(), &message, 0) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Take the descriptor handed over `channel` by [`hand_over`]. `None` once
/// the other end is closed and nothing more is coming. A message is waited
/// for: call it only where the other end is known to send, or to close.
pub fn take_over(channel: &impl AsFd) -> io::Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut control = vec![0u8; room_for_one()];
    let mut vector = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: `msghdr` is a record of integers and pointers, and all zeros is
    // a valid value for it.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // The type of a length is the C library's, and not one type in every
    // library: usize with glibc, u32 with musl.
    message.msg_controllen = control.len() as _;
    // SAFETY: `channel` is an open socket; every pointer in `message` is
    // valid for the length given with it. The call writes one byte into
    // `byte`, writes into `control` no more than its length, and fills in
    // the fields that say what it wrote. MSG_CMSG_CLOEXEC makes whatever it
    // hands over close at `exec`.
    let taken = unsafe {
        libc::recvmsg(
            channel.as_fd().as_raw_fd(),
            &mut message,
            libc::MSG_CMSG_CLOEXEC,
        )
    };
    if taken < 0 {
        return Err(last_error());
    }
    // The other end is closed.
    if taken == 0 {
        return Ok(None);
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other(
            "more was handed over the gate's channel than one descriptor, and it was cut",
        ));
    }
    let mut handed = None;
    // SAFETY: the kernel has just written the control messages into
    // `control`, within the length it left in `message`; CMSG_FIRSTHDR and
    // CMSG_NXTHDR walk exactly those. Each header's length is one the kernel
    // wrote, so the descriptors CMSG_DATA names are all within the buffer.
    // What is handed over is a new, open descriptor of this process, and
    // taken as its own; a second one in the same message, which the sender
    // never sends, is closed rather than left behind.
    unsafe {
        let mut at = libc::CMSG_FIRSTHDR(&message);
        while !at.is_null() {
            if (*at).cmsg_level == libc::SOL_SOCKET && (*at).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(at).cast::<libc::c_int>();
                // The type of each is the C library's, as above.
                let wrote: usize = (*at).cmsg_len as _;
                let header: usize = libc::CMSG_LEN(0) as _;
                let count = wrote.saturating_sub(header) / std::mem::size_of::<libc::c_int>();
                for which in 0..count {
                    let descriptor = *data.add(which);
                    if handed.is_none() {
                        handed = Some(OwnedFd::from_raw_fd(descriptor));
                    } else {
                        let _ = libc::close(descriptor);
                    }
                }
            }
            at = libc::CMSG_NXTHDR(&message, at);
        }
    }
    handed.map(Some).ok_or_else(|| {
        io::Error::other("a message came over the gate's channel with no descriptor in it")
    })
}

/// `address` as the calls take it: its family, its record, and how long.
pub(super) fn raw_address(
    address: &SocketAddr,
) -> (libc::c_int, libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: a zeroed `sockaddr_storage` is a valid value for the kernel to read.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let (family, length) = match address {
        SocketAddr::V4(four) => {
            // SAFETY: a `sockaddr_in` fits in a `sockaddr_storage` and is
            // written here field by field.
            let sin = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = four.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(four.ip().octets()),
            };
            (
                libc::AF_INET,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(six) => {
            // SAFETY: a `sockaddr_in6` fits in a `sockaddr_storage` and is
            // written here field by field.
            let sin = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin.sin6_port = six.port().to_be();
            sin.sin6_addr = libc::in6_addr {
                s6_addr: six.ip().octets(),
            };
            sin.sin6_flowinfo = six.flowinfo();
            sin.sin6_scope_id = six.scope_id();
            (
                libc::AF_INET6,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    };
    (family, storage, length)
}

/// Start a connection to `address` and return at once: the socket is made
/// and the connection is on its way. A [`Wait`] says when it can be written
/// to, and [`why_not_connected`] says whether it got there.
pub fn start_connection(address: SocketAddr) -> io::Result<OwnedFd> {
    let (family, storage, length) = raw_address(&address);
    // SAFETY: `socket` takes numbers only, and answers with a new descriptor
    // or -1.
    let socket = unsafe {
        libc::socket(
            family,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if socket < 0 {
        return Err(last_error());
    }
    // SAFETY: `socket` is an open stream socket of the address's family;
    // `storage` holds one address of that family, and `length` says how much
    // of it is to be read. The socket does not block, so the call returns at
    // once, with the connection on its way.
    let started = unsafe {
        libc::connect(
            socket,
            (&storage as *const libc::sockaddr_storage).cast(),
            length,
        )
    };
    if started < 0 {
        let error = last_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            // SAFETY: the plain number of a descriptor that is open.
            unsafe {
                libc::close(socket);
            }
            return Err(error);
        }
    }
    Ok(owned(socket))
}

/// Why the connection started in `socket` was not made, once a [`Wait`] says
/// the socket can be written to or has failed: `None` when it was made. The
/// kernel keeps the answer until it is read here.
pub fn why_not_connected(socket: &impl AsFd) -> io::Result<Option<io::Error>> {
    let mut code: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `socket` is an open descriptor; the option is read into `code`,
    // and the length passed says it has room for the answer.
    if unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut code as *mut libc::c_int).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok((code != 0).then(|| io::Error::from_raw_os_error(code)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    /// A descriptor handed over a pair arrives at the other end as the same
    /// thing, and the other end knows when nothing more is coming.
    #[test]
    fn a_descriptor_is_handed_over_as_itself() {
        let (mine, theirs) = pair().unwrap();
        let listeners: [TcpListener; 2] = [
            TcpListener::bind("127.0.0.1:0").unwrap(),
            TcpListener::bind("127.0.0.1:0").unwrap(),
        ];
        for listener in &listeners {
            hand_over(&mine, listener).unwrap();
        }
        drop(mine);
        let mut ports = Vec::new();
        while let Some(handed) = take_over(&theirs).unwrap() {
            ports.push(TcpListener::from(handed).local_addr().unwrap().port());
        }
        let mut wanted: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        wanted.sort_unstable();
        ports.sort_unstable();
        assert_eq!(ports, wanted);
    }

    /// A message with no descriptor in it is refused, and the descriptor
    /// is never taken for one.
    #[test]
    fn a_message_with_no_descriptor_says_so() {
        let (mine, theirs) = pair().unwrap();
        std::fs::File::from(mine).write_all(&[0]).unwrap();
        assert!(take_over(&theirs).is_err());
    }

    /// A connection started without waiting is known to be made, or to have
    /// been refused, once the socket can be written to.
    #[test]
    fn a_connection_started_without_waiting_is_known_to_be_made() {
        // The wait is the launcher's, and the launcher catches signals first.
        let caught = super::super::signal::catch(&[libc::SIGALRM]).unwrap();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        // A port nobody listens on.
        let nobody = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = probe.local_addr().unwrap();
            drop(probe);
            at
        };
        for (address, made) in [(server.local_addr().unwrap(), true), (nobody, false)] {
            let socket = start_connection(address).unwrap();
            let mut waits = [Wait::new(socket.as_fd(), Wanted::ToWrite)];
            assert!(
                !super::super::signal::wait_with(&mut waits, 5_000).unwrap(),
                "no signal was caught"
            );
            assert!(waits[0].writable(), "{address}");
            let refused = why_not_connected(&socket).unwrap();
            assert_eq!(refused.is_none(), made, "{address}: {refused:?}");
        }
        super::super::signal::restore(&caught);
    }
}
