// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox __check`: checks that run *inside* a cell and report what they find.
//!
//! Internal. The test-suite runs this program inside a cell to learn from the
//! inside what the cell allows. Each check prints what it saw and exits with 0
//! when the cell behaves as the check expects, and with 1 when it does not.
//!
//! A check that expects a refusal fails when the call failed only because a
//! path is missing: that would prove nothing about the lock under test.
#![forbid(unsafe_code)]

use rsandbox_sys::linux as sys;
use rsandbox_sys::linux::syscalls;
use std::ffi::{CString, OsString};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::linux::net::SocketAddrExt;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Run the check named first.
pub fn run(args: &[OsString]) -> ExitCode {
    let Some((name, rest)) = args.split_first() else {
        eprintln!("rsandbox __check: no check given");
        return ExitCode::from(2);
    };
    let name = name.to_string_lossy().into_owned();
    // A last word that says whose check this is, for whoever looks for its
    // process among all of the host's. It changes nothing.
    let rest = match rest.split_last() {
        Some((last, before)) if last.to_string_lossy().starts_with("mark=") => before,
        _ => rest,
    };
    match name.as_str() {
        "exit" => {
            return ExitCode::from(
                rest.first()
                    .and_then(|arg| arg.to_str())
                    .and_then(|arg| arg.parse::<u8>().ok())
                    .unwrap_or(2),
            );
        }
        "argv" => {
            for arg in rest {
                println!("{}", arg.to_string_lossy());
            }
            return ExitCode::SUCCESS;
        }
        "cat" => {
            return match io::copy(&mut io::stdin(), &mut io::stdout()) {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) => report(&name, Err(error.to_string())),
            };
        }
        _ => {}
    }
    report(&name, check(&name, rest))
}

fn report(name: &str, outcome: Outcome) -> ExitCode {
    match outcome {
        Ok(note) => {
            println!("ok {name}: {note}");
            ExitCode::SUCCESS
        }
        Err(note) => {
            println!("FAILED {name}: {note}");
            ExitCode::from(1)
        }
    }
}

type Outcome = Result<String, String>;

/// The major and minor version of a kernel's release, as `6.18` of
/// `6.18.33.2-microsoft-standard-WSL2`; nothing where it says none.
fn version_of(release: &str) -> (u32, u32) {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|number| number.parse().unwrap_or(0));
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

fn one(name: &str, rest: &[OsString]) -> Result<String, String> {
    match rest {
        [arg] => Ok(arg.to_string_lossy().into_owned()),
        _ => Err(format!("{name} takes one argument")),
    }
}

fn check(name: &str, rest: &[OsString]) -> Outcome {
    match name {
        "gone" => {
            let path = one(name, rest)?;
            match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Ok(format!("{path} does not exist"))
                }
                Err(error) => Err(format!("{path}: {error}")),
                Ok(_) => Err(format!("{path} exists")),
            }
        }
        "read" => {
            let path = one(name, rest)?;
            std::fs::read(&path)
                .map(|data| format!("{path}: {} bytes", data.len()))
                .map_err(|error| format!("{path}: {error}"))
        }
        "noread" => {
            let path = one(name, rest)?;
            refused(
                std::fs::File::open(&path).map(drop),
                &format!("reading {path}"),
            )
        }
        "write" => {
            let [path, text] = rest else {
                return Err("write takes a path and a text".to_string());
            };
            std::fs::write(path, text.as_encoded_bytes())
                .map(|()| format!("wrote {}", path.to_string_lossy()))
                .map_err(|error| format!("{}: {error}", path.to_string_lossy()))
        }
        // Write so many bytes to a new file, and say how many went in.
        "fill" => {
            let [path, bytes] = rest else {
                return Err("fill takes a path and a number of bytes".to_string());
            };
            let bytes: usize = bytes
                .to_string_lossy()
                .parse()
                .map_err(|error| format!("fill: {error}"))?;
            let mut file = std::fs::File::create(path).map_err(|error| error.to_string())?;
            let block = vec![0u8; 1 << 16];
            let mut written = 0;
            while written < bytes {
                let now = block.len().min(bytes - written);
                if let Err(error) = io::Write::write_all(&mut file, &block[..now]) {
                    return Err(format!("{written} bytes written, then: {error}"));
                }
                written += now;
            }
            file.sync_all().map_err(|error| error.to_string())?;
            Ok(format!("{written} bytes written"))
        }
        "nowrite" => {
            let path = one(name, rest)?;
            let opened = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path);
            refused(opened.map(drop), &format!("writing {path}"))
        }
        // Where a link leads, or that the path is no link at all.
        "link" => {
            let path = one(name, rest)?;
            match std::fs::read_link(&path) {
                Ok(target) => Ok(format!("{path} leads to {}", target.display())),
                Err(error) if error.raw_os_error() == Some(sys::EINVAL) => {
                    Ok(format!("{path} is no link"))
                }
                Err(error) => Err(format!("{path}: {error}")),
            }
        }
        // Whether a socket file or a named pipe can be made at a path, and
        // whether it cannot.
        "mksock" | "nomksock" | "mkfifo" | "nomkfifo" => {
            let path = one(name, rest)?;
            let made = if name.ends_with("sock") {
                std::os::unix::net::UnixListener::bind(&path).map(drop)
            } else {
                CString::new(path.as_bytes())
                    .map_err(|error| io::Error::other(error.to_string()))
                    .and_then(|path| sys::make_fifo(&path))
            };
            if name.starts_with("no") {
                refused(made, &format!("making {path}"))
            } else {
                made.map(|()| format!("made {path}"))
                    .map_err(|error| format!("cannot make {path}: {error}"))
            }
        }
        // Whether a Unix socket can be reached, and whether it cannot.
        "talk" | "notalk" => {
            let path = one(name, rest)?;
            match std::os::unix::net::UnixStream::connect(&path) {
                Ok(_) if name == "talk" => Ok(format!("reached {path}")),
                Ok(_) => Err(format!("reached {path}")),
                Err(error) if name == "notalk" => Ok(format!("{path} cannot be reached: {error}")),
                Err(error) => Err(format!("cannot reach {path}: {error}")),
            }
        }
        // A Unix socket this process makes itself, in a directory the cell may
        // write to, and reaches.
        "unixsock" => {
            let path = one(name, rest)?;
            let listener = std::os::unix::net::UnixListener::bind(&path)
                .map_err(|error| format!("making {path}: {error}"))?;
            let mut client = std::os::unix::net::UnixStream::connect(&path)
                .map_err(|error| format!("reaching {path}: {error}"))?;
            client.write_all(b"hi").map_err(|error| error.to_string())?;
            let mut server = listener
                .accept()
                .map_err(|error| format!("accepting on {path}: {error}"))?
                .0;
            let mut received = [0u8; 2];
            server
                .read_exact(&mut received)
                .map_err(|error| error.to_string())?;
            if received == *b"hi" {
                Ok(format!("reached its own socket at {path}"))
            } else {
                Err(format!("got {received:?} instead of hi"))
            }
        }
        "net" => {
            let port: u16 = one(name, rest)?
                .parse()
                .map_err(|_| "net takes a port number".to_string())?;
            let wait = Duration::from_secs(2);
            let started = Instant::now();
            match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), wait) {
                Ok(_) => Err(format!("connected to 127.0.0.1:{port}")),
                // Silence is not a refusal: the cell may simply have no route that answers.
                Err(error) if started.elapsed() >= wait => Err(format!(
                    "no answer from 127.0.0.1:{port} within two seconds ({error}); that proves nothing"
                )),
                Err(error) => Ok(format!("no connection to 127.0.0.1:{port}: {error}")),
            }
        }
        "loopback" => {
            let listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .map_err(|error| format!("binding on 127.0.0.1: {error}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|error| error.to_string())?;
            let address = listener.local_addr().map_err(|error| error.to_string())?;
            let mut client = TcpStream::connect(address)
                .map_err(|error| format!("connecting to the cell's own {address}: {error}"))?;
            client.write_all(b"hi").map_err(|error| error.to_string())?;
            let mut server = loop {
                match listener.accept() {
                    Ok((server, _)) => break server,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => return Err(format!("accepting on 127.0.0.1: {error}")),
                }
            };
            let mut received = [0u8; 2];
            server
                .read_exact(&mut received)
                .map_err(|error| error.to_string())?;
            if &received == b"hi" {
                Ok(format!("the cell reached itself over {address}"))
            } else {
                Err(format!("got {received:?} instead of hi"))
            }
        }
        // ---- the network of the host, where it is granted ------------------------------
        //
        // Whether a TCP connection can be made to HOST:PORT, and whether it
        // cannot. A port that answers nothing, or that refuses the connection
        // because nothing listens on it, proves nothing either way.
        "tcp" | "notcp" => {
            let where_to = one(name, rest)?;
            let address = address(&where_to)?;
            let wait = Duration::from_secs(2);
            let started = Instant::now();
            match TcpStream::connect_timeout(&address, wait) {
                Ok(_) if name == "tcp" => Ok(format!("connected to {address}")),
                Ok(_) => Err(format!("connected to {address}")),
                Err(error) if started.elapsed() >= wait => Err(format!(
                    "no answer from {address} within two seconds ({error}); that proves nothing"
                )),
                Err(error) if name == "tcp" => Err(format!("cannot connect to {address}: {error}")),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(format!("cannot connect to {address}: {error}"))
                }
                Err(error) => Err(format!(
                    "connecting to {address} failed for another reason, which proves nothing: {error}"
                )),
            }
        }
        // Whether a TCP port can be bound and listened on, and whether it cannot.
        "tcplisten" | "notcplisten" => {
            let port = port_of(&one(name, rest)?)?;
            let bound = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)));
            match bound {
                Ok(_) if name == "tcplisten" => Ok(format!("listening on 127.0.0.1:{port}")),
                Ok(_) => Err(format!("listening on 127.0.0.1:{port}")),
                Err(error) if name == "tcplisten" => {
                    Err(format!("cannot listen on 127.0.0.1:{port}: {error}"))
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(format!("cannot listen on 127.0.0.1:{port}: {error}"))
                }
                Err(error) => Err(format!(
                    "127.0.0.1:{port} could not be listened on for another reason: {error}"
                )),
            }
        }
        // A stream socket that was never bound, listened on: the kernel gives
        // it a port of its own choosing, on every address, and no rule holds
        // that. It must not be possible at all.
        "nolisten" => match sys::listen_unbound() {
            Err(error)
                if error.raw_os_error() == Some(sys::EPERM)
                    || error.raw_os_error() == Some(sys::EACCES) =>
            {
                Ok(format!("listening was refused: {error}"))
            }
            Err(error) => Err(format!("listening failed for another reason: {error}")),
            Ok(port) => Err(format!(
                "listening on every address, on a port of the kernel's choosing: {port}"
            )),
        },
        // Listen on PORT, serve one connection, and say so: the test-suite
        // connects from the host and reads what comes.
        "serve" => {
            let port = port_of(&one(name, rest)?)?;
            let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
                .map_err(|error| format!("cannot listen on 127.0.0.1:{port}: {error}"))?;
            let (mut client, from) = listener
                .accept()
                .map_err(|error| format!("accepting on 127.0.0.1:{port}: {error}"))?;
            client
                .write_all(b"from the cell\n")
                .map_err(|error| format!("writing to {from}: {error}"))?;
            Ok(format!(
                "served one connection on 127.0.0.1:{port}, from {from}"
            ))
        }
        // Whether a datagram can be sent to HOST:PORT, and whether no socket
        // for datagrams can be made at all.
        "udp" => {
            let where_to = one(name, rest)?;
            let address = address(&where_to)?;
            let socket = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .map_err(|error| format!("cannot make a socket for datagrams: {error}"))?;
            socket
                .send_to(b"rsandbox", address)
                .map_err(|error| format!("cannot send to {address}: {error}"))?;
            Ok(format!("sent a datagram to {address}"))
        }
        "noudp" => match std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))) {
            Err(error) if error.raw_os_error() == Some(sys::EACCES) => {
                Ok(format!("no socket for datagrams can be made: {error}"))
            }
            Err(error) => Err(format!(
                "a socket for datagrams was refused for another reason: {error}"
            )),
            Ok(_) => Err("a socket for datagrams was made".to_string()),
        },
        // A stream socket of a family nothing grants: it must be the filter
        // that refuses it, with `EACCES`. The kernel would answer `EPERM`.
        "nofamily" => {
            let domain: i32 = one(name, rest)?
                .parse()
                .map_err(|_| "nofamily takes a family number".to_string())?;
            match sys::stream_socket(domain) {
                Err(error) if error.raw_os_error() == Some(sys::EACCES) => {
                    Ok(format!("no socket of family {domain}: {error}"))
                }
                Err(error) => Err(format!(
                    "a socket of family {domain} was refused for another reason: {error}"
                )),
                Ok(_) => Err(format!("a socket of family {domain} was made")),
            }
        }
        // A netlink socket. Measured on kernels 6.18 and 7.0: it hands a
        // message to the netlink socket of a process of the host; on 6.18, the
        // process connector hands over the events of every process of the
        // host. Where the network is the host's, the filter must refuse it.
        "nonetlink" => match sys::socket_of(sys::AF_NETLINK, sys::SOCK_RAW) {
            Err(error) if error.raw_os_error() == Some(sys::EACCES) => {
                Ok(format!("no netlink socket can be made: {error}"))
            }
            Err(error) => Err(format!(
                "a netlink socket was refused for another reason: {error}"
            )),
            Ok(_) => Err("a netlink socket can be made".to_string()),
        },
        // A connection started without the call `connect`, which is the one
        // Landlock looks at the port in: a send with the flag of Fast Open,
        // by each of the three calls that take it. Where nothing refuses
        // them, the kernel starts a connection to the address.
        "fastopen" => {
            let where_to = one(name, rest)?;
            let address = address(&where_to)?;
            let domain = if address.is_ipv4() {
                sys::AF_INET
            } else {
                sys::AF_INET6
            };
            let socket = sys::stream_socket(domain)
                .map_err(|error| format!("cannot make a stream socket: {error}"))?;
            let mut said = Vec::new();
            for (way, call) in [
                (sys::FastOpen::SendTo, "sendto"),
                (sys::FastOpen::SendMsg, "sendmsg"),
                (sys::FastOpen::SendMMsg, "sendmmsg"),
            ] {
                match sys::fast_open(&socket, address, way) {
                    Err(error) if error.raw_os_error() == Some(sys::EPERM) => {
                        said.push(format!("{call} was refused"))
                    }
                    Err(error) => {
                        return Err(format!(
                            "{call} failed for another reason, which proves nothing: {error}"
                        ));
                    }
                    Ok(sent) => {
                        return Err(format!(
                            "{call} with the flag of Fast Open took {sent} bytes: a \
                             connection to {address} was started without the call connect"
                        ));
                    }
                }
            }
            Ok(format!(
                "no send with the flag of Fast Open goes to {address}: {}",
                said.join(", ")
            ))
        }
        // Whether the abstract Unix socket NAME, made on the host, can be
        // reached, and whether it cannot.
        "abstract" | "noabstract" => {
            let name = one(name, rest)?;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .map_err(|error| format!("'{name}' is no name for an abstract socket: {error}"))?;
            match std::os::unix::net::UnixStream::connect_addr(&address) {
                Ok(_) if name == "abstract" => Ok(format!("reached the abstract socket {name}")),
                Ok(_) => Err(format!("reached the abstract socket {name}")),
                Err(error) if name == "abstract" => {
                    Err(format!("cannot reach the abstract socket {name}: {error}"))
                }
                Err(error)
                    if matches!(error.raw_os_error(), Some(sys::EPERM) | Some(sys::EACCES)) =>
                {
                    Ok(format!("cannot reach the abstract socket {name}: {error}"))
                }
                Err(error) => Err(format!(
                    "the abstract socket {name} was not reached for another reason: {error}"
                )),
            }
        }
        // An abstract Unix socket made in the cell, reached in the cell. A
        // socket for datagrams needs no listening, which is granted apart.
        "ownabstract" => {
            let name = one(name, rest)?;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .map_err(|error| format!("'{name}' is no name for an abstract socket: {error}"))?;
            let socket = std::os::unix::net::UnixDatagram::bind_addr(&address)
                .map_err(|error| format!("cannot make the abstract socket {name}: {error}"))?;
            socket
                .send_to_addr(b"hi", &address)
                .map_err(|error| format!("cannot reach the abstract socket {name}: {error}"))?;
            let mut received = [0u8; 2];
            let (got, from) = socket
                .recv_from(&mut received)
                .map_err(|error| format!("nothing came back from {name}: {error}"))?;
            if got == 2 && received == *b"hi" && from.as_abstract_name() == Some(name.as_bytes()) {
                Ok(format!("made and reached its own abstract socket {name}"))
            } else {
                Err(format!("got {received:?} from {from:?} instead"))
            }
        }
        // ---- the rest ----------------------------------------------------------------------
        // A new user namespace is the one thing a process without privileges
        // can make for itself, and with it come capabilities over what it
        // mounts next. The filter refuses the call with `EPERM`; without the
        // filter, the same call goes through, as the `userns` check shows.
        "nounshare" => match sys::unshare(sys::CLONE_NEWUSER) {
            Err(error) if error.raw_os_error() == Some(sys::EPERM) => {
                Ok(format!("unshare was refused: {error}"))
            }
            Err(error) => Err(format!("unshare failed for another reason: {error}")),
            Ok(()) => Err("unshare worked".to_string()),
        },
        // That every call the filter refuses is refused, made for real, each
        // with the filter's own answer. Each is made as sys::REFUSED says, so
        // that it makes nothing whoever answers. Among them is io_uring,
        // whose operations run without system calls, past any filter: the
        // ring itself is what is refused.
        "norefused" => {
            let mut made = 0;
            let mut not_refused = Vec::new();
            for refused in sys::REFUSED {
                let Some(answered) = sys::try_refused(refused) else {
                    continue;
                };
                made += 1;
                match answered {
                    Err(error) if error.raw_os_error() == Some(refused.filter) => {}
                    Err(error) => not_refused.push(format!("{}: {error}", refused.name)),
                    Ok(answer) => not_refused.push(format!("{}: answered {answer}", refused.name)),
                }
            }
            if not_refused.is_empty() {
                Ok(format!(
                    "{made} calls were refused as the filter refuses them"
                ))
            } else {
                Err(not_refused.join("; "))
            }
        }
        // The same calls where no filter is, but for those the kernel refuses
        // for want of a capability before anything else. The kernel answers
        // each itself, and not as the filter does: the refusals above were
        // the filter's.
        "refused-kernel" => {
            let release =
                crate::platform::util::read_line("/proc/sys/kernel/osrelease").unwrap_or_default();
            let mut answers = Vec::new();
            let mut as_the_filter = Vec::new();
            for refused in sys::REFUSED {
                let kernel_may_refuse = match refused.kernel {
                    sys::Kernel::Refuses => continue,
                    sys::Kernel::Tells => false,
                    sys::Kernel::TellsFrom(major, minor) => version_of(&release) < (major, minor),
                    sys::Kernel::TellsUnless(setting) => {
                        crate::platform::util::read_line(setting).is_none_or(|value| value != "0")
                    }
                };
                let Some(answered) = sys::try_refused(refused) else {
                    continue;
                };
                let said = match &answered {
                    Ok(answer) => format!("{}: {answer}", refused.name),
                    Err(error) => format!("{}: {error}", refused.name),
                };
                match answered {
                    Err(error)
                        if error.raw_os_error() == Some(refused.filter) && !kernel_may_refuse =>
                    {
                        as_the_filter.push(said);
                    }
                    _ => answers.push(said),
                }
            }
            if as_the_filter.is_empty() {
                Ok(format!("the kernel answered {}", answers.join("; ")))
            } else {
                Err(format!(
                    "answered as the filter does, with no filter: {}",
                    as_the_filter.join("; ")
                ))
            }
        }
        // `getpid` through the 32-bit table, by `int 0x80`. The filter reads
        // a call's number by the table it was made through, so a call made
        // through another table is killed before its number is looked at.
        "i386" | "i386-open" => {
            #[cfg(target_arch = "x86_64")]
            {
                match sys::call_in_i386_getpid() {
                    Ok(answered) if name == "i386" => Err(format!(
                        "a 32-bit call went through: getpid answered {answered}"
                    )),
                    Ok(answered) if answered == i64::from(std::process::id()) => Ok(format!(
                        "getpid through the 32-bit table answered {answered}"
                    )),
                    Ok(answered) => Err(format!(
                        "getpid through the 32-bit table answered {answered}, not {}",
                        std::process::id()
                    )),
                    Err(error) => Ok(format!("this kernel runs no 32-bit calls: {error}")),
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                Ok("this machine has no 32-bit table to reach".to_string())
            }
        }
        // That nothing in a read-only directory can be changed, in any of the
        // ways a file or a directory is: written, cut to its own length by
        // its path, opened again for writing through /proc/self/fd, made,
        // linked under another directory, named again, removed. What can be
        // changed is said by name. The directory holds `file.txt`,
        // `rename-me.txt`, an empty directory `empty`, and a directory `sub`
        // that holds `remove-me.txt`.
        "noalter" => {
            use std::os::fd::AsRawFd;
            use std::os::unix::ffi::OsStrExt;
            let dir = std::path::PathBuf::from(one(name, rest)?);
            let file = dir.join("file.txt");
            let length = std::fs::metadata(&file)
                .map_err(|error| format!("{}: {error}", file.display()))?
                .len();
            let as_text = |path: &std::path::Path| {
                CString::new(path.as_os_str().as_bytes()).map_err(|error| error.to_string())
            };
            let mut changed = Vec::new();
            let mut refused = Vec::new();
            let mut tried = |what: &'static str, done: std::io::Result<()>| match done {
                Ok(()) => changed.push(what),
                Err(error) => refused.push(format!("{what}: {error}")),
            };
            tried(
                "written",
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&file)
                    .map(drop),
            );
            tried(
                "truncated by its path",
                sys::truncate_to(&as_text(&file)?, length),
            );
            let reopened = std::fs::File::open(&file).and_then(|opened| {
                let again = format!("/proc/self/fd/{}", opened.as_raw_fd());
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(again)
                    .map(drop)
            });
            tried("opened again for writing through /proc/self/fd", reopened);
            tried(
                "a file made",
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dir.join("made.txt"))
                    .map(drop),
            );
            tried("a directory made", std::fs::create_dir(dir.join("made")));
            tried(
                "a link made under another directory",
                std::fs::hard_link(&file, dir.join("sub/linked.txt")),
            );
            tried(
                "a link made beside it",
                std::fs::hard_link(&file, dir.join("linked.txt")),
            );
            tried(
                "a symbolic link made",
                std::os::unix::fs::symlink("file.txt", dir.join("symbolic")),
            );
            tried(
                "moved to another directory",
                std::fs::rename(&file, dir.join("sub/moved.txt")),
            );
            tried(
                "named again",
                std::fs::rename(dir.join("rename-me.txt"), dir.join("renamed.txt")),
            );
            tried(
                "removed",
                std::fs::remove_file(dir.join("sub/remove-me.txt")),
            );
            tried(
                "a directory removed",
                std::fs::remove_dir(dir.join("empty")),
            );
            if changed.is_empty() {
                Ok(format!("nothing was changed: {}", refused.join("; ")))
            } else {
                Err(format!("changed: {}", changed.join(", ")))
            }
        }
        // That what a file says of itself is not changed: its mode, its
        // owner and its times, each set to what it already is, and an
        // extended attribute of the user's. Landlock has no rule for these:
        // a read-only mount holds them.
        "nometa" => {
            use std::os::unix::fs::MetadataExt;
            let path = one(name, rest)?;
            let said = std::fs::metadata(&path).map_err(|error| error.to_string())?;
            let mut changed = Vec::new();
            if std::fs::set_permissions(&path, said.permissions()).is_ok() {
                changed.push("its mode");
            }
            if std::os::unix::fs::chown(&path, Some(said.uid()), Some(said.gid())).is_ok() {
                changed.push("its owner");
            }
            let modified = said.modified().map_err(|error| error.to_string())?;
            if std::fs::File::open(&path)
                .and_then(|file| file.set_modified(modified))
                .is_ok()
            {
                changed.push("its times");
            }
            let at = std::ffi::CString::new(path.as_str()).map_err(|error| error.to_string())?;
            // A file system that keeps no attributes of the user's has
            // nothing of the kind to change.
            if sys::set_attribute(&at, c"user.rsandbox", b"changed").is_ok() {
                changed.push("an attribute");
            }
            if changed.is_empty() {
                Ok(format!("nothing {path} says of itself was changed"))
            } else {
                Err(format!("changed: {}", changed.join(", ")))
            }
        }
        // The same call where nothing refuses it: proof that the refusal
        // above is the filter's, not the kernel's.
        "userns" => match sys::unshare(sys::CLONE_NEWUSER) {
            Ok(()) => Ok("made a user namespace of its own".to_string()),
            Err(error) => Err(format!("unshare was refused: {error}")),
        },
        // What the root of the cell holds, by name.
        "root" => {
            let names = std::fs::read_dir("/")
                .map_err(|error| error.to_string())?
                .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
                .collect::<io::Result<Vec<_>>>()
                .map_err(|error| error.to_string())?;
            let mut names = names;
            names.sort();
            Ok(names.join(" "))
        }
        // Which signals this process is told to hold back. A shell hands a
        // program none.
        "mask" => {
            let status =
                std::fs::read_to_string("/proc/self/status").map_err(|error| error.to_string())?;
            let line = status
                .lines()
                .find(|line| line.starts_with("SigBlk:"))
                .ok_or_else(|| "no SigBlk in /proc/self/status".to_string())?;
            let held = line.split_whitespace().nth(1).unwrap_or_default();
            if held.chars().all(|digit| digit == '0') {
                Ok("no signal is held back".to_string())
            } else {
                Err(format!("these are held back: {held}"))
            }
        }
        // Whether this process is of the ordinary kind. What a shell starts
        // may dump core, whatever started the cell.
        "dumpable" => {
            if sys::dumpable().map_err(|error| error.to_string())? {
                Ok("a crash of this process dumps core".to_string())
            } else {
                Err(
                    "this process could not dump core: a mark of the launcher was handed on"
                        .to_string(),
                )
            }
        }
        // Every number that is not on the list of what a cell may call, made
        // for real.
        "unlisted" => {
            let (tried, wrong) = crate::walls::refused_calls(&[]);
            if wrong.is_empty() {
                Ok(format!(
                    "{tried} numbers that are not on the list were refused"
                ))
            } else {
                Err(format!(
                    "not refused as they should be: {}",
                    wrong.join("; ")
                ))
            }
        }
        // The answers to the calls of one group, each made on nothing: the
        // kernel's own where the group is open, or no filter is.
        "group" => {
            let group = one(name, rest)?;
            let said: Vec<String> = syscalls::Call::ALL
                .into_iter()
                .filter(|call| call.group().is_some_and(|of| of.name() == group))
                .filter_map(|call| Some((call, u32::try_from(call.number()).ok()?)))
                .map(|(call, number)| match sys::call(number) {
                    Ok(answer) => format!("{call:?}: {answer}"),
                    Err(error) => format!("{call:?}: {error}"),
                })
                .collect();
            if said.is_empty() {
                Err(format!("'{group}' opens no call"))
            } else {
                Ok(said.join("; "))
            }
        }
        // The cell's own process holds nothing a process of the cell may
        // reach: neither its files, nor its program, nor its memory.
        "hidden" => {
            let mut reached = Vec::new();
            if std::fs::read_dir("/proc/1/fd").is_ok() {
                reached.push("the open files of /proc/1 can be listed".to_string());
            }
            for (path, what) in [
                ("/proc/1/exe", "its program"),
                ("/proc/1/root", "its root"),
                ("/proc/1/cwd", "its directory"),
            ] {
                if std::fs::read_link(path).is_ok() {
                    reached.push(what.to_string());
                }
            }
            for (path, what) in [
                ("/proc/1/environ", "its environment"),
                ("/proc/1/mem", "its memory"),
                ("/proc/1/maps", "its memory map"),
            ] {
                if std::fs::File::open(path).is_ok() {
                    reached.push(what.to_string());
                }
            }
            if reached.is_empty() {
                Ok("nothing of the cell's own process is reachable through /proc".to_string())
            } else {
                Err(format!("reachable through /proc/1: {}", reached.join(", ")))
            }
        }
        // A process whose parent ended is adopted by the cell's init. It has
        // to take notice when that one ends, or it stays as a zombie.
        "orphans" => {
            let middle = match sys::fork() {
                Ok(sys::Fork::Child) => match sys::fork() {
                    Ok(sys::Fork::Child) => {
                        std::thread::sleep(Duration::from_millis(300));
                        sys::exit_now(0);
                    }
                    Ok(sys::Fork::Parent(_)) => sys::exit_now(0),
                    Err(error) => {
                        eprintln!("fork failed: {error}");
                        sys::exit_now(1)
                    }
                },
                Ok(sys::Fork::Parent(middle)) => middle,
                Err(error) => return Err(format!("fork failed: {error}")),
            };
            // The middle one is this process's child, and for it to notice.
            while !matches!(sys::ended(middle), Ok(Some(_))) {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_millis(1500));
            let mut left = Vec::new();
            for name in numbered_names("/proc").map_err(|error| error.to_string())? {
                // One that is gone by now was taken notice of.
                if let Some(state) = state_of(&name).filter(|_| name != "1" && name != "2") {
                    left.push(format!("{name} ({state})"));
                }
            }
            if left.is_empty() {
                Ok("every process that was left behind is gone".to_string())
            } else {
                Err(format!("still listed: {}", left.join(" ")))
            }
        }
        // Without Landlock a process may write its own /proc files.
        "landlock" => {
            let opened = std::fs::OpenOptions::new()
                .write(true)
                .open("/proc/self/oom_score_adj");
            match opened {
                Err(error) if error.raw_os_error() == Some(sys::EACCES) => {
                    Ok("Landlock refused a write that the mounts would allow".to_string())
                }
                Err(error) => Err(format!("refused for another reason: {error}")),
                Ok(_) => Err("the write was allowed".to_string()),
            }
        }
        "procwrite" => {
            let opened = std::fs::OpenOptions::new()
                .write(true)
                .open("/proc/self/oom_score_adj");
            match opened {
                Ok(_) => Ok("nothing refused a write to /proc".to_string()),
                Err(error) => Err(format!("the write was refused: {error}")),
            }
        }
        // Every mount at or under a path, as the kernel's own table lists them.
        "mounts-ro" => {
            let path = one(name, rest)?;
            let table = std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|error| error.to_string())?;
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let mut writable = Vec::new();
            for line in table.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let Some(point) = fields.get(4) else {
                    continue;
                };
                if *point != path && !point.starts_with(&prefix) {
                    continue;
                }
                let per_mount = fields.get(5).copied().unwrap_or_default();
                if !per_mount.split(',').any(|flag| flag == "ro") {
                    writable.push((*point).to_string());
                }
            }
            if writable.is_empty() {
                Ok(format!("every mount at or under {path} is read-only"))
            } else {
                Err(format!("writable: {}", writable.join(" ")))
            }
        }
        "dev" => {
            std::fs::write("/dev/null", b"nothing")
                .map_err(|error| format!("/dev/null: {error}"))?;
            // A bounded read: /dev/zero never ends.
            let mut zero = Vec::new();
            std::fs::File::open("/dev/zero")
                .and_then(|file| file.take(4096).read_to_end(&mut zero))
                .map_err(|error| format!("/dev/zero: {error}"))?;
            if !zero.is_empty() && zero.iter().all(|byte| *byte == 0) {
                Ok(format!(
                    "/dev/null and /dev/zero work ({} zero bytes)",
                    zero.len()
                ))
            } else {
                Err(format!(
                    "/dev/zero gave {} bytes that are not all zero",
                    zero.len()
                ))
            }
        }
        "nodev" => {
            let mut found = Vec::new();
            for name in ["null", "zero", "full", "random", "urandom", "pts", "shm"] {
                if std::path::Path::new("/dev").join(name).exists() {
                    found.push(name);
                }
            }
            if found.is_empty() {
                Ok("/dev holds nothing".to_string())
            } else {
                Err(format!("/dev holds {}", found.join(" ")))
            }
        }
        "pty" => {
            let mut master = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/ptmx")
                .map_err(|error| format!("/dev/ptmx: {error}"))?;
            // As every program does before it opens the slave side.
            sys::unlock_pty(&master).map_err(|error| format!("unlocking the slave: {error}"))?;
            let number = sys::pty_number(&master).map_err(|error| format!("TIOCGPTN: {error}"))?;
            let mut slave = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/dev/pts/{number}"))
                .map_err(|error| format!("/dev/pts/{number}: {error}"))?;
            // A whole line, as the terminal discipline hands it on.
            master
                .write_all(b"ping\n")
                .map_err(|error| format!("writing to the master: {error}"))?;
            let mut line = [0u8; 5];
            slave
                .read_exact(&mut line)
                .map_err(|error| format!("reading the slave: {error}"))?;
            if &line == b"ping\n" {
                Ok(format!(
                    "pseudo-terminal {number} carries what its master is written"
                ))
            } else {
                Err(format!("the slave read {line:?}"))
            }
        }
        "x32" => {
            #[cfg(target_arch = "x86_64")]
            {
                // `getpid` through the x32 table: harmless if it goes through.
                match sys::call_in_x32(39) {
                    Ok(answered) => Err(format!(
                        "an x32 call went through: getpid answered {answered}"
                    )),
                    Err(error) => Ok(format!("the kernel itself refused the x32 call: {error}")),
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                Ok("this machine has no x32 table".to_string())
            }
        }
        // That a program cannot type into a terminal: the two requests that
        // put input into one are refused by the filter, on any descriptor,
        // whatever the upper half of the request holds. An ordinary request
        // is not, and gets what the descriptor makes of it.
        "noinject" => {
            let null = std::fs::File::open("/dev/null").map_err(|error| error.to_string())?;
            let mut requests = vec![("TIOCSTI", sys::TIOCSTI), ("TIOCLINUX", sys::TIOCLINUX)];
            if cfg!(target_pointer_width = "64") {
                requests.push(("TIOCSTI with an upper half", sys::TIOCSTI | 1 << 32));
            }
            for (name, request) in requests {
                match sys::terminal_request(null.as_fd(), request) {
                    Err(error) if error.raw_os_error() == Some(sys::EPERM) => {}
                    Err(error) => return Err(format!("{name} was not refused: {error}")),
                    Ok(()) => return Err(format!("{name} was made")),
                }
            }
            match sys::terminal_request(null.as_fd(), sys::TCGETS) {
                Err(error) if error.raw_os_error() == Some(sys::EPERM) => {
                    Err(format!("an ordinary request was refused: {error}"))
                }
                _ => Ok("no request that types into a terminal was made".to_string()),
            }
        }
        "sid" => {
            let session = sys::session_id().map_err(|error| error.to_string())?;
            if session == 1 {
                Ok("the command is in the session that init started".to_string())
            } else {
                Err(format!(
                    "the command is in session {session}, not in init's own (1)"
                ))
            }
        }
        "fds" => {
            let mut seen = numbered_names("/proc/self/fd").map_err(|error| error.to_string())?;
            seen.sort();
            // The listing's own descriptor has the highest number, and it is
            // gone by now that the listing is read.
            let listing = seen.last().cloned();
            let others: Vec<String> = seen
                .iter()
                .filter(|entry| {
                    entry.parse::<i32>().is_ok_and(|number| number > 2)
                        && Some(entry.as_str()) != listing.as_deref()
                })
                .cloned()
                .collect();
            if others.is_empty() {
                Ok("only the standard streams are open".to_string())
            } else {
                Err(format!("also open: {}", others.join(" ")))
            }
        }
        "sigterm" => match sys::signal::send_to(sys::process_id(), sys::SIGTERM) {
            Err(error) => Err(error.to_string()),
            Ok(()) => Err("SIGTERM did not end this process".to_string()),
        },
        "trap" | "stubborn" => {
            let log = one(name, rest)?;
            sys::signal::catch(&[sys::SIGTERM]).map_err(|error| error.to_string())?;
            std::fs::write(&log, "ready\n").map_err(|error| error.to_string())?;
            loop {
                sys::signal::wait().map_err(|error| error.to_string())?;
                let received = sys::signal::take_all();
                if name == "trap" && received & sys::signal::bit(sys::SIGTERM) != 0 {
                    std::fs::write(&log, "caught\n").map_err(|error| error.to_string())?;
                    return Ok("ended on SIGTERM as it was asked".to_string());
                }
                // `stubborn` takes no notice and keeps waiting, until it is made to.
            }
        }
        "sleep" => {
            let seconds: u64 = one(name, rest)?
                .parse()
                .map_err(|_| "sleep takes a number of seconds".to_string())?;
            std::thread::sleep(Duration::from_secs(seconds));
            Ok(format!("slept {seconds} seconds"))
        }
        // The cell's name is its id, and so is `RSANDBOX_CELL`: 256 bits of
        // the kernel's randomness in hexadecimal, and nothing of the host's.
        "id" => {
            let cell = std::env::var("RSANDBOX_CELL").unwrap_or_default();
            let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim_end()
                .to_string();
            let id = cell.len() == 64
                && cell
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if id && hostname == cell {
                Ok(cell)
            } else {
                Err(format!(
                    "the hostname is '{hostname}' and RSANDBOX_CELL is '{cell}'"
                ))
            }
        }
        "uid" => {
            let uid: u32 = one(name, rest)?
                .parse()
                .map_err(|_| "uid takes a number".to_string())?;
            if sys::real_uid() == uid && sys::effective_uid() == uid {
                Ok(format!("the cell runs as user {uid}, as on the host"))
            } else {
                Err(format!(
                    "real user {} and effective user {}, not {uid}",
                    sys::real_uid(),
                    sys::effective_uid()
                ))
            }
        }
        "cwd" => match std::env::current_dir() {
            Ok(cwd) => Ok(cwd.display().to_string()),
            Err(error) => Err(error.to_string()),
        },
        "pid" => {
            let mut seen = numbered_names("/proc").map_err(|error| error.to_string())?;
            seen.sort();
            // The command is PID 2: init is PID 1 and nothing else exists.
            if sys::process_id() == 2 && seen == ["1", "2"] {
                Ok("this is PID 2; /proc lists only 1 and 2".to_string())
            } else {
                Err(format!(
                    "this is PID {}; /proc lists {:?}",
                    sys::process_id(),
                    seen
                ))
            }
        }
        "procs" => {
            let mut seen = numbered_names("/proc").map_err(|error| error.to_string())?;
            seen.sort();
            Ok(seen.join(" "))
        }
        "pids" => {
            let wanted: usize = one(name, rest)?
                .parse()
                .map_err(|_| "pids takes a number".to_string())?;
            let mut children = Vec::new();
            for _ in 0..wanted {
                match sys::fork() {
                    Ok(sys::Fork::Child) => {
                        std::thread::sleep(Duration::from_millis(600));
                        sys::exit_now(0);
                    }
                    Ok(sys::Fork::Parent(child)) => children.push(child),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(format!("fork failed: {error}")),
                }
            }
            let started = children.len();
            for child in &children {
                while !matches!(sys::ended(*child), Ok(Some(_))) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            if started < wanted {
                Ok(format!(
                    "only {started} of {wanted} processes could be started"
                ))
            } else {
                Err(format!("all {wanted} processes started"))
            }
        }
        "env" => {
            let given = one(name, rest)?;
            match given.split_once('=') {
                Some((key, value)) => {
                    if std::env::var(key).ok().as_deref() == Some(value) {
                        Ok(format!("{key} is set to {value}"))
                    } else {
                        Err(format!("{key} does not hold {value:?}"))
                    }
                }
                None if std::env::var_os(&given).is_none() => Ok(format!("{given} is not set")),
                None => Err(format!("{given} is set")),
            }
        }
        // ---- the gate -------------------------------------------------------------------------
        //
        // Where the cell reaches through a gate, its programs find it as the
        // environment names a proxy. Each check speaks to it as a program of
        // the cell does, and says what came back.
        "gate-where" => {
            let mut said = Vec::new();
            for proxy in PROXIES {
                said.push(format!(
                    "{proxy}={}",
                    std::env::var(proxy).unwrap_or_else(|_| String::from("-"))
                ));
            }
            Ok(said.join(" "))
        }
        // A request of the web in absolute form. A number first is how many
        // seconds to wait before it. `gate-hold` says what the cell's own
        // table of sockets shows while the connection is open, and holds on
        // to it: the test ends the cell.
        "gate-http" | "gate-hold" => {
            let (after, rest) = after(rest);
            let wanted = one(name, rest)?;
            std::thread::sleep(after);
            let mut gate = gate()?;
            write!(
                gate,
                "GET {wanted} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host_of(&wanted)?
            )
            .map_err(|error| error.to_string())?;
            if name == "gate-hold" {
                println!("{}", sockets());
                std::thread::sleep(Duration::from_secs(60));
            }
            let said = came(&mut gate).map_err(|error| error.to_string())?;
            Ok(format!("{wanted}: {said}"))
        }
        // Requests on one connection the program keeps, as one that pools
        // its connections sends them: one for each port given, to
        // `/asked-N`. What each answer's status was is said, in order.
        "gate-kept" => {
            let mut ports = Vec::new();
            for port in rest {
                ports.push(port_of(&port.to_string_lossy())?);
            }
            if ports.is_empty() {
                return Err("gate-kept takes a port for each request to make".to_string());
            }
            let mut gate = gate()?;
            let mut said = Vec::new();
            for (at, port) in ports.iter().enumerate() {
                write!(
                    gate,
                    "GET http://127.0.0.1:{port}/asked-{at} HTTP/1.1\r\n\
                     Host: 127.0.0.1:{port}\r\n\r\n"
                )
                .map_err(|error| error.to_string())?;
                let status = first_line(&mut gate).map_err(|error| error.to_string())?;
                // The rest of the head, then the body of the length it gives:
                // after that the connection is the next request's.
                let mut length = 0usize;
                loop {
                    let line = first_line(&mut gate).map_err(|error| error.to_string())?;
                    if line.is_empty() {
                        break;
                    }
                    if let Some(found) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = found
                            .trim()
                            .parse()
                            .map_err(|_| "the answer gives a length that is not one".to_string())?;
                    }
                }
                let mut body = vec![0u8; length];
                gate.read_exact(&mut body)
                    .map_err(|error| error.to_string())?;
                said.push(status.split(' ').nth(1).unwrap_or("nothing").to_string());
            }
            Ok(format!("status={}", said.join(",")))
        }
        // `CONNECT HOST:PORT`, and then a word to the other side.
        "gate-connect" => {
            let where_to = one(name, rest)?;
            let mut gate = gate()?;
            write!(
                gate,
                "CONNECT {where_to} HTTP/1.1\r\nHost: {where_to}\r\n\r\n"
            )
            .map_err(|error| error.to_string())?;
            let status = first_line(&mut gate).map_err(|error| error.to_string())?;
            if status.contains(" 200 ") {
                gate.write_all(b"ping\r\n")
                    .map_err(|error| error.to_string())?;
            }
            let said = came(&mut gate).map_err(|error| error.to_string())?;
            Ok(format!("status={status}; then={said}"))
        }
        // The fifth version of the protocol named after socks, to an address
        // or to a name, and then what is given, to the other side.
        "gate-socks" => {
            let [dest, port, said @ ..] = rest else {
                return Err(
                    "gate-socks takes an address or a name, a port, and what to say there"
                        .to_string(),
                );
            };
            let port = port_of(&port.to_string_lossy())?;
            let dest = dest.to_string_lossy().into_owned();
            let mut asked = vec![5, 1, 0, 5, 1, 0];
            if let Ok(four) = dest.parse::<std::net::Ipv4Addr>() {
                asked.push(1);
                asked.extend(four.octets());
            } else {
                asked.extend([3, dest.len() as u8]);
                asked.extend(dest.as_bytes());
            }
            asked.extend(port.to_be_bytes());
            let mut gate = gate()?;
            gate.write_all(&asked).map_err(|error| error.to_string())?;
            let mut hello = [0u8; 2];
            gate.read_exact(&mut hello)
                .map_err(|error| format!("the gate said no hello: {error}"))?;
            let mut answer = [0u8; 10];
            gate.read_exact(&mut answer)
                .map_err(|error| format!("the gate answered no request: {error}"))?;
            let said: Vec<u8> = said
                .iter()
                .flat_map(|word| [word.as_encoded_bytes(), b" "])
                .flatten()
                .copied()
                .collect();
            if !said.is_empty() {
                gate.write_all(&said).map_err(|error| error.to_string())?;
            }
            let said = came(&mut gate).map_err(|error| error.to_string())?;
            Ok(format!("code={} {said}", answer[1]))
        }
        // The protocol named after socks to a name, and then the hello of TLS
        // naming a server: what the other side sends back.
        "gate-tls" => {
            let [dest, port, server] = rest else {
                return Err("gate-tls takes a name, a port, and the server to name".to_string());
            };
            let port = port_of(&port.to_string_lossy())?;
            let dest = dest.to_string_lossy().into_owned();
            let mut asked = vec![5, 1, 0, 5, 1, 0, 3, dest.len() as u8];
            asked.extend(dest.as_bytes());
            asked.extend(port.to_be_bytes());
            let mut gate = gate()?;
            gate.write_all(&asked).map_err(|error| error.to_string())?;
            let mut answer = [0u8; 12];
            gate.read_exact(&mut answer)
                .map_err(|error| format!("the gate answered no request: {error}"))?;
            let hello = crate::tls::written(Some(&server.to_string_lossy()), &[], 1 << 14);
            gate.write_all(&hello).map_err(|error| error.to_string())?;
            let said = came(&mut gate).unwrap_or_default();
            Ok(format!("code={} {said}", answer[3]))
        }
        // Bytes of the check's own, in hexadecimal: what is no request.
        "gate-raw" => {
            let hex = one(name, rest)?;
            if hex.len() % 2 != 0 || !hex.is_ascii() {
                return Err("gate-raw takes bytes in hexadecimal".to_string());
            }
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16))
                .collect::<Result<_, _>>()
                .map_err(|_| "gate-raw takes bytes in hexadecimal".to_string())?;
            let mut gate = gate()?;
            gate.write_all(&bytes).map_err(|error| error.to_string())?;
            let said = came(&mut gate).map_err(|error| error.to_string())?;
            Ok(format!("{} bytes; back: {}", bytes.len(), said))
        }
        // Four ways of asking, in one cell: what is granted over the web and
        // by `CONNECT`, and what is not, over the web and by that protocol.
        "gate-many" => {
            let [port, other] = rest else {
                return Err("gate-many takes the port granted and one that is not".to_string());
            };
            let (port, other) = (
                port_of(&port.to_string_lossy())?,
                port_of(&other.to_string_lossy())?,
            );
            let web = |port: u16| -> Result<String, String> {
                let mut gate = gate()?;
                write!(
                    gate,
                    "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                )
                .map_err(|error| error.to_string())?;
                let said = came(&mut gate).map_err(|error| error.to_string())?;
                Ok(said
                    .split(" | ")
                    .next()
                    .and_then(|first| first.split(' ').nth(1))
                    .unwrap_or("nothing")
                    .to_string())
            };
            let socks = |port: u16| -> Result<String, String> {
                let mut gate = gate()?;
                let mut asked = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
                asked.extend(port.to_be_bytes());
                gate.write_all(&asked).map_err(|error| error.to_string())?;
                let mut hello = [0u8; 2];
                gate.read_exact(&mut hello)
                    .map_err(|error| error.to_string())?;
                let mut answer = [0u8; 10];
                gate.read_exact(&mut answer)
                    .map_err(|error| error.to_string())?;
                came(&mut gate).map_err(|error| error.to_string())?;
                Ok(answer[1].to_string())
            };
            let tunneled = || -> Result<String, String> {
                let mut gate = gate()?;
                write!(gate, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")
                    .map_err(|error| error.to_string())?;
                let status = first_line(&mut gate).map_err(|error| error.to_string())?;
                let code = status.split(' ').nth(1).unwrap_or("nothing").to_string();
                if code == "200" {
                    gate.write_all(b"ping\r\n")
                        .map_err(|error| error.to_string())?;
                    came(&mut gate).map_err(|error| error.to_string())?;
                }
                Ok(code)
            };
            Ok(format!(
                "http={} refused={} socks={} connect={} gate={}",
                web(port)?,
                web(other)?,
                socks(other)?,
                tunneled()?,
                std::env::var("HTTP_PROXY").unwrap_or_default()
            ))
        }
        _ => Err(format!("unknown check {name}")),
    }
}

/// The variables that name a proxy to a program, in either case.
const PROXIES: [&str; 8] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// The gate of the cell, as its environment names the proxy: a connection
/// made to it.
fn gate() -> Result<TcpStream, String> {
    let proxy = std::env::var("HTTP_PROXY")
        .map_err(|_| "the environment names no gate: HTTP_PROXY is not set".to_string())?;
    let at = proxy.trim_start_matches("http://");
    let stream = TcpStream::connect(at)
        .map_err(|error| format!("cannot reach the gate at {at}: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|error| error.to_string())?;
    stream
        .set_nodelay(true)
        .map_err(|error| error.to_string())?;
    Ok(stream)
}

/// What a stream says until it is gone, as one line.
fn came(stream: &mut TcpStream) -> io::Result<String> {
    let mut held = Vec::new();
    stream.read_to_end(&mut held)?;
    Ok(shown(&held))
}

/// Bytes as one line, for the note of a check: text with its lines joined,
/// or hexadecimal where it is not text; and no more than four hundred
/// letters of it.
fn shown(bytes: &[u8]) -> String {
    if bytes
        .iter()
        .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
    {
        let said: String = bytes.iter().map(|byte| format!("{byte:02x} ")).collect();
        return format!("hex: {}", said.trim_end());
    }
    let text = String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let said: String = text.lines().collect::<Vec<_>>().join(" | ");
    said.chars().take(400).collect()
}

/// The first line a stream says, without its end.
fn first_line(stream: &mut TcpStream) -> io::Result<String> {
    let mut held = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte)? {
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ => held.push(byte[0]),
        }
    }
    if held.last() == Some(&b'\r') {
        held.pop();
    }
    Ok(String::from_utf8_lossy(&held).into_owned())
}

/// How long to wait first, where a check is given a number of seconds, and
/// what is left of its arguments.
fn after(rest: &[OsString]) -> (Duration, &[OsString]) {
    match rest
        .first()
        .and_then(|first| first.to_str())
        .and_then(|first| first.parse::<u64>().ok())
    {
        Some(seconds) => (Duration::from_secs(seconds), &rest[1..]),
        None => (Duration::ZERO, rest),
    }
}

/// What the cell's own table of sockets says, of both versions: its rows as
/// one line each has, and all of them as one, so that a test reads one line
/// while the cell runs.
fn sockets() -> String {
    let mut rows = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for row in std::fs::read_to_string(table)
            .unwrap_or_default()
            .lines()
            .skip(1)
        {
            let row: Vec<&str> = row.split_whitespace().collect();
            // The addresses and the state say what matters: where, and whether it listens.
            if row.len() >= 4 {
                rows.push(format!("{table}: {} {} {}", row[1], row[2], row[3]));
            }
        }
    }
    rows.join(" | ")
}

/// `HOST:PORT`, as IPv4 `127.0.0.1:443` or IPv6 `[::1]:443`.
fn address(where_to: &str) -> Result<SocketAddr, String> {
    let (host, port) = where_to
        .rsplit_once(':')
        .ok_or_else(|| format!("'{where_to}' is not HOST:PORT"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| format!("'{where_to}' is not HOST:PORT"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| format!("'{where_to}' is not HOST:PORT"))?;
    Ok(SocketAddr::new(ip, port))
}

/// A port number on its own.
fn port_of(text: &str) -> Result<u16, String> {
    text.parse()
        .map_err(|_| format!("'{text}' is not a port number"))
}

/// The `Host` of a request to a proxy for `wanted`, as a program sends it:
/// where the address of the request says it goes.
fn host_of(wanted: &str) -> Result<String, String> {
    let rest = wanted
        .strip_prefix("http://")
        .ok_or_else(|| format!("'{wanted}' is not a place over http"))?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let host = &rest[..cut];
    if host.is_empty() {
        return Err(format!("'{wanted}' names no host"));
    }
    Ok(host.to_string())
}

/// A call that must be refused, and refused for the right reason.
fn refused(result: io::Result<()>, what: &str) -> Outcome {
    match result {
        Ok(()) => Err(format!("{what} worked")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(format!(
            "{what} failed only because the path is missing, which proves nothing: {error}"
        )),
        Err(error) => Ok(format!("{what} was refused: {error}")),
    }
}

/// The state letter of a process of `/proc`, or `None` when it is gone.
fn state_of(name: &str) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{name}/stat")).ok()?;
    // The name in brackets may hold spaces; the state is what follows it.
    let (_, rest) = stat.rsplit_once(')')?;
    rest.trim_start().chars().next()
}

/// The names in a directory of `/proc` that are numbers.
fn numbered_names(directory: &str) -> io::Result<Vec<String>> {
    let names = std::fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(names
        .into_iter()
        .filter(|name| name.parse::<u32>().is_ok())
        .collect())
}
