//! FreeBSD readiness for the TUN worker. Registration happens once per socket.
//! If a driver refuses a filter, the worker can switch back to poll in place.
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

fn watch(fd: RawFd, filter: i16, edge: bool) -> libc::kevent {
    let mut e: libc::kevent = unsafe { std::mem::zeroed() };
    e.ident = fd as _;
    e.filter = filter;
    e.flags = libc::EV_ADD | if edge { libc::EV_CLEAR } else { 0 };
    e
}

// A flow can move only within its own shard. The queue never holds a
// pointer into a Vec that could be reallocated by a new connection.
pub(super) type Slot = (usize, usize);

pub(super) struct ReadyQueue {
    queue: OwnedFd,
    tun: RawFd,
    direct_turns: u8,
    wake: RawFd,
    positions: HashMap<RawFd, Slot>,
    events: Vec<libc::kevent>,
}
impl ReadyQueue {
    pub fn new(tun: RawFd, wake: RawFd) -> io::Result<Self> {
        // poll silently ignores negative descriptors.
        if tun < 0 || wake < 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: kqueue returned a new descriptor owned exclusively by the worker.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let this = Self {
            queue,
            tun,
            direct_turns: 0,
            wake,
            positions: HashMap::with_capacity(128),
            events: vec![unsafe { std::mem::zeroed() }; 256],
        };
        this.change(&[
            watch(tun, libc::EVFILT_READ, false),
            watch(wake, libc::EVFILT_READ, false),
        ])?;
        Ok(this)
    }

    fn change(&self, events: &[libc::kevent]) -> io::Result<()> {
        // SAFETY: all changes are initialized. nchanges is at most two, no output is requested.
        let rc = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                events.as_ptr(),
                events.len() as _,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    fn write_once(fd: RawFd) -> libc::kevent {
        let mut e = watch(fd, libc::EVFILT_WRITE, false);
        e.flags |= libc::EV_ONESHOT;
        e
    }
    pub fn insert(&mut self, fd: RawFd, slot: Slot, need_write: bool) -> io::Result<()> {
        let changes = [watch(fd, libc::EVFILT_READ, true), Self::write_once(fd)];
        self.change(&changes[..if need_write { 2 } else { 1 }])?;
        self.positions.insert(fd, slot);
        Ok(())
    }
    pub fn writable(&self, fd: RawFd) -> io::Result<()> {
        self.change(&[Self::write_once(fd)])
    }
    pub fn moved(&mut self, fd: RawFd, slot: Slot) {
        self.positions.insert(fd, slot);
    }
    pub fn remove(&mut self, fd: RawFd) {
        // close() removes this socket's filters. No pointer to a movable flow is stored.
        self.positions.remove(&fd);
    }
    // Keep a single kevent wait on sparse and interactive traffic. During
    // sustained transfers, take TUN off the knote list: every incoming
    // packet would otherwise re-activate the same read notification. Still
    // watch all bridges through kqueue and restore the filter after a short
    // quiet interval. The worker owns both descriptors across this switch.
    const HOLD: u8 = 24;
    pub fn upload_activity(&mut self, active: bool) -> io::Result<()> {
        let next = if active {
            Self::HOLD
        } else {
            self.direct_turns.saturating_sub(1)
        };
        if (next > 0) != (self.direct_turns > 0) {
            let mut filter = watch(self.tun, libc::EVFILT_READ, false);
            if next > 0 {
                filter.flags = libc::EV_DELETE;
            }
            self.change(&[filter])?;
        }
        self.direct_turns = next;
        Ok(())
    }
    fn wait_upload(&self, timeout_ms: i32) -> io::Result<(i16, bool)> {
        let mut fds = [
            libc::pollfd {
                fd: self.tun,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.queue.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: both initialized descriptors live for the duration of poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if fds[1].revents & (libc::POLLHUP | libc::POLLNVAL | libc::POLLERR) != 0 {
            return Err(io::Error::other("bridge queue unavailable"));
        }
        Ok((fds[0].revents, fds[1].revents & libc::POLLIN != 0))
    }
    pub fn wait(
        &mut self,
        timeout_ms: i32,
        mut notify: impl FnMut(Slot, i16),
    ) -> io::Result<(i16, i16, usize)> {
        let (mut tun, mut pending, timeout_ms) = if self.direct_turns > 0 {
            let (mask, queued) = self.wait_upload(timeout_ms)?;
            // The live nonblocking queue is drained up to the worker budget.
            // With no bridge event there is no need for a second syscall.
            if !queued {
                return Ok((mask, 0, usize::MAX));
            }
            (mask, usize::MAX, 0)
        } else {
            (0, 0, timeout_ms)
        };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: (timeout_ms as libc::c_long) * 1_000_000,
        };
        // SAFETY: the initialized event array stays exclusively borrowed throughout kevent().
        let n = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                std::ptr::null(),
                0,
                self.events.as_mut_ptr(),
                self.events.len() as _,
                &timeout,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut wake = 0;
        for ev in &self.events[..n as usize] {
            let fd = ev.ident as RawFd;
            if ev.flags & libc::EV_ERROR != 0 {
                return Err(io::Error::from_raw_os_error(ev.data as i32));
            }
            if fd == self.tun {
                // FreeBSD if_tuntap reports if_snd.ifq_len, not a byte count.
                // This filter is level triggered: later arrivals stay readable.
                pending = ev.data.max(1) as usize;
                tun = if ev.flags & libc::EV_EOF != 0 {
                    libc::POLLHUP
                } else {
                    libc::POLLIN
                };
            } else if fd == self.wake {
                wake = libc::POLLIN;
            } else if let Some(&slot) = self.positions.get(&fd) {
                let mut ready = if ev.filter == libc::EVFILT_READ {
                    libc::POLLIN
                } else {
                    libc::POLLOUT
                };
                if ev.flags & libc::EV_EOF != 0 {
                    ready |= libc::POLLHUP;
                }
                notify(slot, ready);
            }
        }
        Ok((tun, wake, pending))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    #[test]
    fn changing_wait_modes_keeps_queued_data_and_notifications() {
        let (tun, client) = UnixDatagram::pair().unwrap();
        let (wake, sender) = UnixDatagram::pair().unwrap();
        let mut q = ReadyQueue::new(tun.as_raw_fd(), wake.as_raw_fd()).unwrap();
        let unexpected = |_, _| panic!("spurious socket notification");
        assert_eq!(q.wait(0, unexpected).unwrap(), (0, 0, 0));
        for i in 0..3 {
            client.send(&[1]).unwrap();
            q.upload_activity(true).unwrap();
            assert!(q.direct_turns > 0);
            let (t, w, n) = q.wait(10, unexpected).unwrap();
            assert_eq!((t, w, n), (libc::POLLIN, 0, usize::MAX));
            sender.send(&[i]).unwrap();
            let (t, w, _) = q.wait(10, unexpected).unwrap();
            assert_eq!((t, w), (libc::POLLIN, libc::POLLIN));
            let mut v = [0];
            wake.recv(&mut v).unwrap();
            assert_eq!(v, [i]);
            q.upload_activity(false).unwrap();
            assert!(q.direct_turns > 0);
            for _ in 1..ReadyQueue::HOLD {
                assert!(q.direct_turns > 0);
                q.upload_activity(false).unwrap();
            }
            assert_eq!(q.direct_turns, 0);
            let (t, w, n) = q.wait(10, unexpected).unwrap();
            assert_eq!((t, w), (libc::POLLIN, 0));
            assert!(n >= 1);
            tun.recv(&mut v).unwrap();
            assert_eq!(q.wait(0, unexpected).unwrap(), (0, 0, 0));
        }
        assert!(ReadyQueue::new(tun.as_raw_fd(), -1).is_err());
    }
    #[test]
    fn events_follow_moved_flow_and_signal_fd() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let (c, d) = UnixDatagram::pair().unwrap();
        let (e, f) = UnixDatagram::pair().unwrap();
        let mut q = ReadyQueue::new(a.as_raw_fd(), c.as_raw_fd()).unwrap();
        q.insert(e.as_raw_fd(), (7, 13), true).unwrap();
        q.moved(e.as_raw_fd(), (7, 3));
        for tx in [&b, &d, &f] {
            tx.send(&[1]).unwrap();
        }
        let mut mask = 0;
        let (tun, wake, pending) = q
            .wait(10, |slot, events| {
                assert_eq!(slot, (7, 3));
                mask |= events;
            })
            .unwrap();
        assert_ne!(tun & libc::POLLIN, 0);
        assert_ne!(wake & libc::POLLIN, 0);
        assert!(pending >= 1);
        assert_ne!(mask & libc::POLLIN, 0);
        q.remove(e.as_raw_fd());
        assert!(q.positions.is_empty());
        assert!(ReadyQueue::new(-1, c.as_raw_fd()).is_err());
    }
}
