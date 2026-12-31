//! Linux SCTP one-to-one sockets per RFC 6458. All addresses are loopback only.
use crate::{MAX_RECORD_BYTES, RanProtocol};
use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
    time::Duration,
};

const SCTP_INITMSG: i32 = 2;
const SCTP_EVENTS: i32 = 11;
const SCTP_SNDRCV: i32 = 1;
const MSG_NOTIFICATION: i32 = 0x8000;
const LEVEL: i32 = libc::IPPROTO_SCTP;

// Linux UAPI: struct sctp_sndrcvinfo, sctp_initmsg, sctp_event_subscribe.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SendRecvInfo {
    stream: u16,
    ssn: u16,
    flags: u16,
    ppid: u32,
    context: u32,
    timetolive: u32,
    tsn: u32,
    cumtsn: u32,
    assoc_id: i32,
}
#[repr(C)]
struct InitMsg {
    out: u16,
    incoming: u16,
    attempts: u16,
    timeout: u16,
}

/// Association policy. Only local isolated lab addresses are accepted.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub protocol: RanProtocol,
    pub max_record_bytes: usize,
    pub timeout: Duration,
}
impl Config {
    pub fn new(protocol: RanProtocol) -> Self {
        Self {
            protocol,
            max_record_bytes: MAX_RECORD_BYTES,
            timeout: Duration::from_secs(5),
        }
    }
    fn validate(self) -> io::Result<()> {
        if self.max_record_bytes == 0
            || self.max_record_bytes > MAX_RECORD_BYTES
            || self.timeout < Duration::from_millis(1)
            || self.timeout > Duration::from_secs(60)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record limit or timeout out of range",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub stream: u16,
    pub payload: Vec<u8>,
}

fn cvt(n: libc::c_int) -> io::Result<libc::c_int> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}
fn check_addr(addr: SocketAddrV4) -> io::Result<libc::sockaddr_in> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SCTP lab permits only loopback",
        ));
    }
    // SAFETY: zero is valid for sockaddr_in, fields below are initialized.
    let mut out: libc::sockaddr_in = unsafe { zeroed() };
    out.sin_family = libc::AF_INET as libc::sa_family_t;
    out.sin_port = addr.port().to_be();
    out.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
    Ok(out)
}
fn setopt<T>(fd: &OwnedFd, level: i32, opt: i32, value: &T) -> io::Result<()> {
    // SAFETY: pointer and size describe a live value during setsockopt.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            ptr::from_ref(value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    })?;
    Ok(())
}
fn configure_io(fd: &OwnedFd, cfg: Config) -> io::Result<()> {
    // Only data-I/O ancillary metadata. Kernel accepts short legacy event mask.
    setopt(fd, LEVEL, SCTP_EVENTS, &[1u8])?;
    let timeout = libc::timeval {
        tv_sec: cfg.timeout.as_secs() as _,
        tv_usec: cfg.timeout.subsec_micros() as _,
    };
    setopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &timeout)?;
    setopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &timeout)
}
fn new_socket(cfg: Config) -> io::Result<OwnedFd> {
    cfg.validate()?;
    // SAFETY: socket returns a new owned fd, or -1. CLOEXEC avoids fd inheritance.
    let raw =
        cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, LEVEL) })?;
    // SAFETY: new fd ownership transferred exactly once.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    configure_io(&fd, cfg)?;
    setopt(
        &fd,
        LEVEL,
        SCTP_INITMSG,
        &InitMsg {
            out: 8,
            incoming: 8,
            attempts: 2,
            timeout: 1000,
        },
    )?;
    Ok(fd)
}

pub struct Listener {
    fd: OwnedFd,
    cfg: Config,
}
impl Listener {
    pub fn bind(addr: SocketAddrV4, cfg: Config) -> io::Result<Self> {
        let sa = check_addr(addr)?;
        let fd = new_socket(cfg)?;
        // SAFETY: sockaddr pointer/length valid for call; fd open.
        cvt(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                ptr::from_ref(&sa).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        })?;
        // SAFETY: fd open; bounded backlog.
        cvt(unsafe { libc::listen(fd.as_raw_fd(), 8) })?;
        Ok(Self { fd, cfg })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddrV4> {
        // SAFETY: sockaddr initialized to zero, used as writable output.
        let mut sa: libc::sockaddr_in = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        cvt(unsafe {
            libc::getsockname(self.fd.as_raw_fd(), ptr::from_mut(&mut sa).cast(), &mut len)
        })?;
        if len as usize != size_of::<libc::sockaddr_in>() || sa.sin_family != libc::AF_INET as _ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected socket address",
            ));
        }
        Ok(SocketAddrV4::new(
            Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes()),
            u16::from_be(sa.sin_port),
        ))
    }
    pub fn accept(&self) -> io::Result<Association> {
        // SAFETY: fd open and no peer-address output requested.
        let raw = cvt(unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        })?;
        // SAFETY: returned descriptor owns a new association.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        configure_io(&fd, self.cfg)?;
        Ok(Association {
            fd,
            cfg: self.cfg,
            poisoned: false,
        })
    }
}

/// Sequential record I/O. Any incomplete or unexpected receive poisons the association.
pub struct Association {
    fd: OwnedFd,
    cfg: Config,
    poisoned: bool,
}
impl Association {
    pub fn connect(addr: SocketAddrV4, cfg: Config) -> io::Result<Self> {
        let sa = check_addr(addr)?;
        let fd = new_socket(cfg)?;
        // SAFETY: sockaddr pointer/length valid for call; fd open.
        cvt(unsafe {
            libc::connect(
                fd.as_raw_fd(),
                ptr::from_ref(&sa).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        })?;
        Ok(Self {
            fd,
            cfg,
            poisoned: false,
        })
    }
    fn ensure_live(&self) -> io::Result<()> {
        if self.poisoned {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SCTP association is no longer usable",
            ))
        } else {
            Ok(())
        }
    }
    fn poison(&mut self) {
        self.poisoned = true;
        // SAFETY: fd open; shutdown discards subsequent traffic.
        unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR) };
    }
    pub fn send(&mut self, stream: u16, payload: &[u8]) -> io::Result<()> {
        self.ensure_live()?;
        if payload.is_empty() || payload.len() > self.cfg.max_record_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SCTP record size out of range",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let mut control = [0usize; 16];
        // SAFETY: all-zero msghdr valid; caller-owned buffers live throughout call.
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        // SAFETY: libc CMSG size helpers use a small fixed length.
        hdr.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<SendRecvInfo>() as _) } as _;
        assert!(hdr.msg_controllen <= size_of::<[usize; 16]>());
        // SAFETY: control is aligned and initialized, adequate for one cmsg and data.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&hdr);
            (*cmsg).cmsg_level = LEVEL;
            (*cmsg).cmsg_type = SCTP_SNDRCV;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<SendRecvInfo>() as _) as _;
            let info = SendRecvInfo {
                stream,
                ppid: self.cfg.protocol.ppid().to_be(),
                ..Default::default()
            };
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), info);
        }
        // SAFETY: hdr, iovec and metadata point to live buffers; no mutation of payload.
        let rc = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if rc as usize != payload.len() {
            self.poison();
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete SCTP send",
            ));
        }
        Ok(())
    }
    pub fn recv(&mut self) -> io::Result<Record> {
        self.ensure_live()?;
        let mut data = vec![0u8; self.cfg.max_record_bytes];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut control = [0usize; 16];
        // SAFETY: all-zero header valid; buffers live and writable for recvmsg.
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = size_of::<[usize; 16]>();
        // SAFETY: initialized header and allocated output buffers with exact capacities.
        let rc = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut hdr, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if rc == 0 {
            self.poison();
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "association ended",
            ));
        }
        if rc as usize > data.len()
            || hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC | MSG_NOTIFICATION) != 0
            || hdr.msg_flags & libc::MSG_EOR == 0
        {
            self.poison();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete or unexpected SCTP record",
            ));
        }
        let mut found = None;
        // SAFETY: kernel returned bounded control bytes; check cmsg dimensions before reading data.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
            let start = control.as_ptr() as usize;
            let end = start.saturating_add(hdr.msg_controllen.min(size_of::<[usize; 16]>()));
            while !cmsg.is_null() {
                let position = cmsg as usize;
                if position < start || position.saturating_add(size_of::<libc::cmsghdr>()) > end {
                    break;
                }
                let length = (*cmsg).cmsg_len;
                if length < libc::CMSG_LEN(0) as usize || position.saturating_add(length) > end {
                    break;
                }
                if (*cmsg).cmsg_level == LEVEL
                    && (*cmsg).cmsg_type == SCTP_SNDRCV
                    && length >= libc::CMSG_LEN(size_of::<SendRecvInfo>() as _) as usize
                {
                    found = Some(ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg).cast::<SendRecvInfo>(),
                    ));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
            }
        }
        let Some(info) = found else {
            self.poison();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCTP metadata",
            ));
        };
        if u32::from_be(info.ppid) != self.cfg.protocol.ppid() {
            self.poison();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SCTP PPID",
            ));
        }
        data.truncate(rc as usize);
        Ok(Record {
            stream: info.stream,
            payload: data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    fn addr() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    #[test]
    fn refuses_non_loopback() {
        let result = Listener::bind(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            Config::new(RanProtocol::Ngap),
        );
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    }
    #[test]
    fn two_records_and_streams_both_directions() {
        for protocol in [RanProtocol::Ngap, RanProtocol::S1ap] {
            let cfg = Config::new(protocol);
            let listener = Listener::bind(addr(), cfg).unwrap();
            let endpoint = listener.local_addr().unwrap();
            let worker = thread::spawn(move || {
                let mut peer = listener.accept().unwrap();
                for (stream, payload) in [(3, b"first".as_slice()), (3, b"second".as_slice())] {
                    assert_eq!(
                        peer.recv().unwrap(),
                        Record {
                            stream,
                            payload: payload.to_vec()
                        }
                    );
                }
                peer.send(1, b"reply").unwrap();
            });
            let mut client = Association::connect(endpoint, cfg).unwrap();
            client.send(3, b"first").unwrap();
            client.send(3, b"second").unwrap();
            assert_eq!(
                client.recv().unwrap(),
                Record {
                    stream: 1,
                    payload: b"reply".to_vec()
                }
            );
            worker.join().unwrap();
        }
    }
    #[test]
    fn unexpected_ppid_poisoned() {
        let server_cfg = Config::new(RanProtocol::Ngap);
        let listener = Listener::bind(addr(), server_cfg).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let mut peer = listener.accept().unwrap();
            assert_eq!(peer.recv().unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(peer.recv().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        });
        let mut client = Association::connect(endpoint, Config::new(RanProtocol::S1ap)).unwrap();
        client.send(0, b"wrong protocol").unwrap();
        worker.join().unwrap();
    }
    #[test]
    fn oversize_record_poisoned() {
        let listener = Listener::bind(
            addr(),
            Config {
                max_record_bytes: 16,
                ..Config::new(RanProtocol::Ngap)
            },
        )
        .unwrap();
        let endpoint = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let mut peer = listener.accept().unwrap();
            assert_eq!(peer.recv().unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(peer.recv().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        });
        let mut client = Association::connect(endpoint, Config::new(RanProtocol::Ngap)).unwrap();
        client.send(0, &[7u8; 128]).unwrap();
        worker.join().unwrap();
    }
}
