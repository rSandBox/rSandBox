// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Being told about a signal instead of being ended by it.
//!
//! A handler may do almost nothing. This one stores the signal's number and
//! writes one byte into a pipe. Whoever waits, waits on that pipe: so a signal
//! that arrives before the wait begins is not lost, and one that arrives
//! during it ends the wait. Every process that forks a child it has to look
//! after uses this to be woken when the child ends.

use std::io;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

/// A bit for each signal that arrived and was not taken yet.
static RECEIVED: AtomicU32 = AtomicU32::new(0);

/// The two ends of the pipe the handler writes into, or -1 before [`catch`].
static READER: AtomicI32 = AtomicI32::new(-1);
static WRITER: AtomicI32 = AtomicI32::new(-1);

extern "C" fn receive(signal: libc::c_int) {
    if (1..32).contains(&signal) {
        RECEIVED.fetch_or(1 << signal, Ordering::SeqCst);
    }
    let byte = [signal as u8];
    // SAFETY: a handler may call write. The descriptor is the write end of a
    // non-blocking pipe once `catch` has run, and -1 before that, which only
    // makes the call fail. The buffer holds one readable byte.
    unsafe {
        libc::write(WRITER.load(Ordering::SeqCst), byte.as_ptr().cast(), 1);
    }
}

/// The signal dispositions that were in place before [`catch`], to put back.
pub struct Saved(Vec<(libc::c_int, libc::sigaction)>);

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(signal, _)| signal))
            .finish()
    }
}

/// A pipe that closes on `exec` and never blocks neither writer nor reader.
fn fresh_pipe() -> io::Result<(libc::c_int, libc::c_int)> {
    let mut ends = [-1 as libc::c_int; 2];
    // SAFETY: `ends` is a valid, writable pair of integers; pipe2 writes two
    // open descriptors into it, or none.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ends[0], ends[1]))
}

/// Be told about each of `signals` instead of being ended by it. The calling
/// process must have one thread: the disposition is set for that thread only.
///
/// An `exec` resets the dispositions and closes the pipe. A forked child
/// inherits both, and must call [`renew`] first thing.
pub fn catch(signals: &[libc::c_int]) -> io::Result<Saved> {
    // The pipe comes first: a handler that fires from now on always has it.
    if READER.load(Ordering::SeqCst) < 0 {
        let (reader, writer) = fresh_pipe()?;
        WRITER.store(writer, Ordering::SeqCst);
        READER.store(reader, Ordering::SeqCst);
    }
    install(signals, receive as *const () as libc::sighandler_t)
}

/// Be let alone by each of `signals`: a call that would raise one answers
/// with an error instead, as a write into a pipe or a socket that nobody
/// reads answers `EPIPE`. What was in place is returned, for [`restore`].
/// The calling process must have one thread, as with [`catch`].
pub fn ignore(signals: &[libc::c_int]) -> io::Result<Saved> {
    install(signals, libc::SIG_IGN)
}

/// Give each of `signals` the disposition `how`, and say what was in place.
fn install(signals: &[libc::c_int], how: libc::sighandler_t) -> io::Result<Saved> {
    let mut saved = Vec::with_capacity(signals.len());
    for &signal in signals {
        // SAFETY: a zeroed sigaction is a valid value: no flags, an empty mask.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = how;
        // SAFETY: the mask of a valid, writable sigaction is a valid signal set.
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        // SAFETY: a zeroed sigaction is a valid value for the kernel to fill.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are valid structs of the right kind; sigaction
        // reads the first and writes the second.
        if unsafe { libc::sigaction(signal, &action, &mut previous) } < 0 {
            return Err(io::Error::last_os_error());
        }
        saved.push((signal, previous));
    }
    Ok(Saved(saved))
}

/// Put back the dispositions that were in place before [`catch`].
pub fn restore(saved: &Saved) {
    for (signal, previous) in &saved.0 {
        // SAFETY: `previous` is what sigaction itself wrote; the last pointer
        // is null, which sigaction accepts.
        unsafe {
            libc::sigaction(*signal, previous, std::ptr::null_mut());
        }
    }
}

/// Give the calling process a pipe of its own. Call it first thing in every
/// forked child that waits: on the parent's pipe, one waiter would drain the
/// bytes that woke the other, and the other would sleep through its own.
pub fn renew() -> io::Result<()> {
    let (reader, writer) = fresh_pipe()?;
    let (old_reader, old_writer) = (
        READER.swap(reader, Ordering::SeqCst),
        WRITER.swap(writer, Ordering::SeqCst),
    );
    for descriptor in [old_reader, old_writer] {
        if descriptor >= 0 {
            // SAFETY: plain numbers of the descriptors this process inherited.
            let _ = unsafe { libc::close(descriptor) };
        }
    }
    // A signal that came in before the swap, or while it was made, left its
    // mark in the mask but its byte in the old pipe: carry the mark over.
    if RECEIVED.load(Ordering::SeqCst) != 0 {
        // SAFETY: the write end of a pipe nobody has read, so it has room, and
        // one readable byte.
        let _ = unsafe { libc::write(writer, [0u8].as_ptr().cast(), 1) };
    }
    Ok(())
}

/// The default disposition of one signal again, as a fresh program expects it.
///
/// `SIGKILL` and `SIGSTOP` cannot be any other way, and the kernel refuses to
/// hear of a change: there is nothing to do for them.
pub fn set_default(signal: libc::c_int) -> io::Result<()> {
    if signal == libc::SIGKILL || signal == libc::SIGSTOP {
        return Ok(());
    }
    // SAFETY: a zeroed sigaction is the default disposition.
    let action: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers throughout; nothing is written back.
    if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A signal set holding `signals`, or every signal with `None`.
fn signal_set(signals: Option<&[libc::c_int]>) -> io::Result<libc::sigset_t> {
    // SAFETY: a zeroed signal set is a valid, writable set.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is valid and writable; sigfillset and sigemptyset only touch it.
    unsafe {
        if signals.is_none() {
            libc::sigfillset(&mut set);
            return Ok(set);
        }
        libc::sigemptyset(&mut set);
    }
    for &signal in signals.unwrap_or_default() {
        // SAFETY: `set` is a valid set and the signal number is checked.
        if unsafe { libc::sigaddset(&mut set, signal) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(set)
}

/// Change the mask of the calling thread by `how`, one of `SIG_BLOCK` and
/// `SIG_UNBLOCK`, with `signals`, or with every signal when `None`.
fn mask(how: libc::c_int, signals: Option<&[libc::c_int]>) -> io::Result<()> {
    let set = signal_set(signals)?;
    // SAFETY: `set` is a valid, readable set and the last pointer is null.
    if unsafe { libc::pthread_sigmask(how, &set, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Block `signals`, for the calling thread and for every process it starts.
pub fn block(signals: &[libc::c_int]) -> io::Result<()> {
    mask(libc::SIG_BLOCK, Some(signals))
}

/// Let `signals` through again, for the calling thread and for every process
/// it starts. Whatever started this process may have blocked them: a blocked
/// signal never reaches a handler, however it is set.
pub fn unblock(signals: &[libc::c_int]) -> io::Result<()> {
    mask(libc::SIG_UNBLOCK, Some(signals))
}

/// Let every signal through again: the mask a program gets from a shell.
pub fn unblock_all() -> io::Result<()> {
    mask(libc::SIG_UNBLOCK, None)
}

/// Wait until at least one caught signal has arrived, then forget them all.
pub fn wait() -> io::Result<()> {
    let reader = caught_pipe()?;
    let mut poller = libc::pollfd {
        fd: reader,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `poller` is one valid pollfd, as the count says. The wait has
        // no timeout: a caught signal ends it.
        if unsafe { libc::poll(&mut poller, 1, -1) } >= 0 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    drain();
    Ok(())
}

/// Wait until a caught signal arrives, or any of `waits` is ready, for
/// `timeout` milliseconds at the most, or for good with `-1`. Each of `waits`
/// says afterwards what is ready for it, and the answer says whether to look
/// at the signals, which [`take_all`] names.
///
/// A signal that arrives while nothing else is ready ends the wait as it does
/// for [`wait`], and its byte is read off the pipe here in the same way. A
/// caller that has no other descriptor to wait for wants [`wait`].
pub fn wait_with(waits: &mut [super::gate::Wait<'_>], timeout: i32) -> io::Result<bool> {
    let reader = caught_pipe()?;
    let mut pollers: Vec<libc::pollfd> = std::iter::once(libc::pollfd {
        fd: reader,
        events: libc::POLLIN,
        revents: 0,
    })
    .chain(waits.iter().map(super::gate::Wait::asked))
    .collect();
    // SAFETY: `pollers` holds exactly as many valid pollfd as the count
    // says. The call writes one revents to each and reads the rest.
    let ready = unsafe { libc::poll(pollers.as_mut_ptr(), pollers.len() as libc::nfds_t, timeout) };
    let arrived = if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        // A caught signal ended the wait: its handler has written its byte
        // by the time the call gives up, and set its bit in the mask.
        true
    } else {
        pollers[0].revents & libc::POLLIN != 0
    };
    for (wait, poller) in waits.iter_mut().zip(pollers.iter().skip(1)) {
        wait.note(poller.revents);
    }
    if arrived {
        drain();
    }
    Ok(arrived)
}

/// The read end of the pipe of caught signals, for the calls that wait on
/// it. It stays open for as long as this process does.
fn caught_pipe() -> io::Result<libc::c_int> {
    let reader = READER.load(Ordering::SeqCst);
    if reader < 0 {
        return Err(io::Error::other(
            "no signal was caught before waiting for one",
        ));
    }
    Ok(reader)
}

/// Read the pipe of caught signals empty, so that it never fills and what a
/// handler writes is never held up: what arrived is kept in the mask that
/// [`take_all`] gives, and never in the bytes.
fn drain() {
    let reader = READER.load(Ordering::SeqCst);
    let mut sink = [0u8; 256];
    // SAFETY: `sink` is a valid, writable buffer and the descriptor is the
    // read end of a non-blocking pipe, so the loop ends at the last byte.
    while unsafe { libc::read(reader, sink.as_mut_ptr().cast(), sink.len()) } > 0 {}
}

/// The bit of `signal` in the mask [`take_all`] gives.
pub fn bit(signal: libc::c_int) -> u32 {
    1 << signal
}

/// Every signal that arrived and was not taken yet, as a mask; then forget them.
pub fn take_all() -> u32 {
    RECEIVED.swap(0, Ordering::SeqCst)
}

/// Send `signal` to one process the caller may signal.
pub fn send_to(process: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: plain integers; kill only reports failure.
    if unsafe { libc::kill(process, signal) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Send `signal` to every process of the caller's PID namespace but the caller
/// itself. Call it only from the first process of a PID namespace, where
/// "every process" means "the cell".
pub fn send_to_the_whole_namespace(signal: libc::c_int) -> io::Result<()> {
    // SAFETY: plain integers; kill only reports failure.
    if unsafe { libc::kill(-1, signal) } < 0 {
        // Nothing left to signal is not a failure for the caller.
        if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Ask for `SIGALRM` after `seconds`. Asking again moves the moment.
pub fn alarm_after(seconds: u32) {
    // SAFETY: alarm takes a count of seconds and cannot fail.
    unsafe { libc::alarm(seconds) };
}
