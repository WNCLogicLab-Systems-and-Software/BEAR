use std::collections::HashMap;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::runtime::event_bus::EventBus;
use crate::service::framing::{SurfaceFrameError, read_request_frame, write_response_frame};
use crate::service::protocol::{
    RESPONSE_CONTRACT, SurfaceProtocolError, SurfaceResponse, SurfaceResponseKind,
    SurfaceResponseStatus, decode_request, encode_response, rejected_response,
};
use crate::service::request_handler::handle_surface_chat;
use crate::service::runtime_host::RuntimeHost;
use crate::service::systemd_activation::{
    AcquiredSurfaceListener, ListenerOwnership, acquire_surface_listener_with_ownership,
};
use crate::service::unix_server::{
    OwnedDirectSocket, SocketCleanupOutcome, SurfaceSocketError, effective_uid, peer_credentials,
    pin_peer_identity, verify_peer_uid,
};
use crate::service::user_action::{
    RequesterEvidence, UserActionBoundary, response_for_boundary_error,
};
use crate::service::user_action_protocol::{
    IncomingRequestContract, RequestContractSelectionError, UserActionProtocolError,
    UserActionResponse, UserActionResponseStatus, decode_user_action_request,
    encode_user_action_response, select_request_contract, user_action_response,
    user_action_response_for,
};

const DEFAULT_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

static PROCESS_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static PROCESS_SHUTDOWN_SIGNAL: AtomicI32 = AtomicI32::new(0);
static PROCESS_WAKEUP_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(target_os = "linux")]
extern "C" fn handle_process_shutdown_signal(signo: libc::c_int) {
    let _ = PROCESS_SHUTDOWN_SIGNAL.compare_exchange(0, signo, Ordering::AcqRel, Ordering::Acquire);
    PROCESS_SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    let write_fd = PROCESS_WAKEUP_WRITE_FD.load(Ordering::Acquire);
    if write_fd >= 0 {
        let byte: [u8; 1] = [1];
        unsafe {
            let _ = libc::write(write_fd, byte.as_ptr().cast::<libc::c_void>(), 1);
        }
    }
}

#[cfg(target_os = "linux")]
fn create_nonblocking_wakeup_pipe() -> Result<(OwnedFd, OwnedFd), io::Error> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

#[cfg(target_os = "linux")]
fn signal_name_from_code(code: i32) -> &'static str {
    match code {
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        0 => "none",
        _ => "signal",
    }
}

#[cfg(not(target_os = "linux"))]
fn signal_name_from_code(code: i32) -> &'static str {
    let _ = code;
    "signal"
}

pub struct ProcessShutdownSignals {
    #[cfg(target_os = "linux")]
    read_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    _write_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    prev_sigterm: libc::sigaction,
    #[cfg(target_os = "linux")]
    prev_sigint: libc::sigaction,
}

impl ProcessShutdownSignals {
    #[cfg(target_os = "linux")]
    pub fn install() -> Result<Self, io::Error> {
        let (read_fd, write_fd) = create_nonblocking_wakeup_pipe()?;
        PROCESS_SHUTDOWN_SIGNAL.store(0, Ordering::Release);
        PROCESS_SHUTDOWN_REQUESTED.store(false, Ordering::Release);
        PROCESS_WAKEUP_WRITE_FD.store(write_fd.as_raw_fd(), Ordering::Release);

        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_process_shutdown_signal as *const () as usize;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        action.sa_flags = 0;

        let mut prev_sigterm: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGTERM, &action, &mut prev_sigterm) } != 0 {
            PROCESS_WAKEUP_WRITE_FD.store(-1, Ordering::Release);
            return Err(io::Error::last_os_error());
        }

        let mut prev_sigint: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGINT, &action, &mut prev_sigint) } != 0 {
            unsafe {
                let _ = libc::sigaction(libc::SIGTERM, &prev_sigterm, std::ptr::null_mut());
            }
            PROCESS_WAKEUP_WRITE_FD.store(-1, Ordering::Release);
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            read_fd,
            _write_fd: write_fd,
            prev_sigterm,
            prev_sigint,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn install() -> Result<Self, io::Error> {
        Ok(Self {})
    }

    pub fn waiter(&self) -> ShutdownWaiter<'_> {
        ShutdownWaiter {
            source: ShutdownSource::ProcessSignal,
            #[cfg(target_os = "linux")]
            wakeup_fd: Some(self.read_fd.as_raw_fd()),
            _marker: std::marker::PhantomData,
        }
    }
}

impl Drop for ProcessShutdownSignals {
    fn drop(&mut self) {
        PROCESS_WAKEUP_WRITE_FD.store(-1, Ordering::Release);
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::sigaction(libc::SIGTERM, &self.prev_sigterm, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &self.prev_sigint, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
pub(crate) struct ShutdownTrigger {
    requested: Arc<AtomicBool>,
    signal: Arc<AtomicI32>,
    #[cfg(target_os = "linux")]
    read_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    write_fd: OwnedFd,
}

#[cfg(test)]
impl ShutdownTrigger {
    #[cfg(target_os = "linux")]
    pub(crate) fn new() -> Result<Self, io::Error> {
        let (read_fd, write_fd) = create_nonblocking_wakeup_pipe()?;
        Ok(Self {
            requested: Arc::new(AtomicBool::new(false)),
            signal: Arc::new(AtomicI32::new(0)),
            read_fd,
            write_fd,
        })
    }

    pub(crate) fn trigger(&self, signal_code: i32) {
        let _ = self
            .signal
            .compare_exchange(0, signal_code, Ordering::AcqRel, Ordering::Acquire);
        self.requested.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        {
            let byte: [u8; 1] = [1];
            unsafe {
                let _ = libc::write(
                    self.write_fd.as_raw_fd(),
                    byte.as_ptr().cast::<libc::c_void>(),
                    1,
                );
            }
        }
    }

    pub(crate) fn waiter(&self) -> ShutdownWaiter<'_> {
        ShutdownWaiter {
            source: ShutdownSource::LocalTrigger {
                requested: self.requested.as_ref(),
                signal: self.signal.as_ref(),
            },
            #[cfg(target_os = "linux")]
            wakeup_fd: Some(self.read_fd.as_raw_fd()),
            _marker: std::marker::PhantomData,
        }
    }
}

#[derive(Clone, Copy)]
enum ShutdownSource<'a> {
    Never,
    ProcessSignal,
    #[cfg(not(test))]
    #[allow(dead_code)]
    Phantom(std::marker::PhantomData<&'a ()>),
    #[cfg(test)]
    LocalTrigger {
        requested: &'a AtomicBool,
        signal: &'a AtomicI32,
    },
}

#[derive(Clone, Copy)]
pub struct ShutdownWaiter<'a> {
    source: ShutdownSource<'a>,
    #[cfg(target_os = "linux")]
    wakeup_fd: Option<RawFd>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> ShutdownWaiter<'a> {
    pub const fn never() -> Self {
        Self {
            source: ShutdownSource::Never,
            #[cfg(target_os = "linux")]
            wakeup_fd: None,
            _marker: std::marker::PhantomData,
        }
    }

    pub fn is_requested(&self) -> bool {
        match self.source {
            ShutdownSource::Never => false,
            ShutdownSource::ProcessSignal => PROCESS_SHUTDOWN_REQUESTED.load(Ordering::Acquire),
            #[cfg(not(test))]
            ShutdownSource::Phantom(_) => false,
            #[cfg(test)]
            ShutdownSource::LocalTrigger { requested, .. } => requested.load(Ordering::Acquire),
        }
    }

    pub fn signal_name(&self) -> &'static str {
        let code = match self.source {
            ShutdownSource::Never => 0,
            ShutdownSource::ProcessSignal => PROCESS_SHUTDOWN_SIGNAL.load(Ordering::Acquire),
            #[cfg(not(test))]
            ShutdownSource::Phantom(_) => 0,
            #[cfg(test)]
            ShutdownSource::LocalTrigger { signal, .. } => signal.load(Ordering::Acquire),
        };
        signal_name_from_code(code)
    }

    #[cfg(target_os = "linux")]
    fn wakeup_fd(&self) -> Option<RawFd> {
        self.wakeup_fd
    }
}

pub struct SurfaceServer {
    listener: Option<UnixListener>,
    owned_socket: Option<OwnedDirectSocket>,
    user_action: Mutex<UserActionBoundary>,
    client_read_timeout: Duration,
}

#[derive(Debug)]
pub enum SurfaceServerError {
    Socket(SurfaceSocketError),
    Io(io::Error),
}

impl std::fmt::Display for SurfaceServerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(error) => error.fmt(formatter),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for SurfaceServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Socket(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl From<SurfaceSocketError> for SurfaceServerError {
    fn from(error: SurfaceSocketError) -> Self {
        Self::Socket(error)
    }
}

impl From<io::Error> for SurfaceServerError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl SurfaceServer {
    pub fn bind_default(event_bus: Arc<EventBus>) -> Result<Self, SurfaceServerError> {
        let env = std::env::vars().collect::<HashMap<_, _>>();
        let acquired = acquire_surface_listener_with_ownership(&env)?;
        Ok(Self::from_acquired(
            acquired,
            UserActionBoundary::production_configured(event_bus),
        ))
    }

    fn from_acquired(acquired: AcquiredSurfaceListener, user_action: UserActionBoundary) -> Self {
        let owned_socket = match acquired.ownership {
            ListenerOwnership::Direct(owned) => Some(owned),
            ListenerOwnership::SystemdActivated => None,
        };
        Self {
            listener: Some(acquired.listener),
            owned_socket,
            user_action: Mutex::new(user_action),
            client_read_timeout: DEFAULT_CLIENT_READ_TIMEOUT,
        }
    }

    pub fn shutdown_socket(&mut self) -> SocketCleanupOutcome {
        let _ = self.listener.take();
        let outcome = match self.owned_socket.take() {
            Some(owned) => owned.cleanup(),
            None => SocketCleanupOutcome::ExternalOwner,
        };
        eprintln!("event=socket.cleanup outcome={}", outcome.as_str());
        outcome
    }

    pub fn serve(&self, host: &mut RuntimeHost) -> Result<(), SurfaceServerError> {
        let waiter = ShutdownWaiter::never();
        self.serve_with_shutdown(host, &waiter)
    }

    pub fn serve_with_shutdown(
        &self,
        host: &mut RuntimeHost,
        shutdown: &ShutdownWaiter<'_>,
    ) -> Result<(), SurfaceServerError> {
        let listener = self.listener.as_ref().ok_or_else(|| {
            SurfaceServerError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "Surface listener is already closed",
            ))
        })?;
        listener.set_nonblocking(true)?;
        eprintln!("event=service.ready");

        loop {
            if shutdown.is_requested() {
                eprintln!(
                    "event=service.shutdown_requested signal={}",
                    shutdown.signal_name()
                );
                return Ok(());
            }

            #[cfg(target_os = "linux")]
            match wait_for_fd_or_shutdown(listener.as_raw_fd(), shutdown.wakeup_fd(), -1) {
                Ok(PollOutcome::Shutdown) => {
                    eprintln!(
                        "event=service.shutdown_requested signal={}",
                        shutdown.signal_name()
                    );
                    return Ok(());
                }
                Ok(PollOutcome::Ready) | Ok(PollOutcome::TimedOut) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }

            if shutdown.is_requested() {
                eprintln!(
                    "event=service.shutdown_requested signal={}",
                    shutdown.signal_name()
                );
                return Ok(());
            }

            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };

            if shutdown.is_requested() {
                drop(stream);
                eprintln!(
                    "event=service.shutdown_requested signal={}",
                    shutdown.signal_name()
                );
                return Ok(());
            }

            self.serve_one_with_shutdown(host, stream, shutdown)?;
        }
    }

    fn serve_one_with_shutdown(
        &self,
        host: &mut RuntimeHost,
        mut stream: UnixStream,
        shutdown: &ShutdownWaiter<'_>,
    ) -> Result<(), SurfaceServerError> {
        let credentials = match peer_credentials(&stream) {
            Ok(credentials) => credentials,
            Err(error) => {
                eprintln!(
                    "event=socket.peer_rejected error={}",
                    surface_socket_code(&error)
                );
                return Ok(());
            }
        };
        if let Err(error) = verify_peer_uid(credentials.uid(), effective_uid()) {
            eprintln!(
                "event=socket.peer_rejected error={}",
                surface_socket_code(&error)
            );
            return Ok(());
        }

        let pinned_peer = pin_peer_identity(credentials);
        if let Err(error) = &pinned_peer {
            eprintln!(
                "event=socket.peer_pin_failed error={}",
                surface_socket_code(error)
            );
        }

        stream.set_nonblocking(true)?;
        let deadline = Instant::now() + self.client_read_timeout;
        let frame = {
            let mut reader = ShutdownAwareStreamReader {
                stream: &mut stream,
                shutdown,
                deadline,
            };
            read_request_frame(&mut reader)
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(DEFAULT_CLIENT_WRITE_TIMEOUT));

        let frame = match frame {
            Ok(frame) => frame,
            Err(SurfaceFrameError::Io(ref error)) if error.kind() == io::ErrorKind::Interrupted => {
                eprintln!("event=socket.request_aborted reason=shutdown");
                return Ok(());
            }
            Err(SurfaceFrameError::Io(ref error)) if error.kind() == io::ErrorKind::TimedOut => {
                eprintln!("event=socket.invalid_frame error=timeout");
                let _ =
                    write_rejection(&mut stream, "request_timeout", "Surface request timed out.");
                return Ok(());
            }
            Err(error) => {
                if !matches!(error, SurfaceFrameError::Truncated) {
                    eprintln!(
                        "event=socket.invalid_frame error={}",
                        surface_frame_code(&error)
                    );
                    let _ = write_rejection(&mut stream, "invalid_frame", "Invalid Surface frame.");
                }
                return Ok(());
            }
        };

        match select_request_contract(&frame) {
            Ok(IncomingRequestContract::Surface) => {
                self.serve_surface_frame(host, &mut stream, &frame)
            }
            Ok(IncomingRequestContract::UserAction) => {
                self.serve_user_action_frame(&mut stream, &frame, pinned_peer)
            }
            Err(error) => {
                eprintln!(
                    "event=request.failed code={}",
                    contract_selection_code(error)
                );
                let _ = write_rejection(&mut stream, "invalid_request", "Invalid BEAR request.");
                Ok(())
            }
        }
    }

    fn serve_surface_frame(
        &self,
        host: &mut RuntimeHost,
        stream: &mut UnixStream,
        frame: &[u8],
    ) -> Result<(), SurfaceServerError> {
        let request = match decode_request(frame) {
            Ok(request) => request,
            Err(error) => {
                eprintln!(
                    "event=request.failed code={}",
                    surface_protocol_code(&error)
                );
                let _ = write_rejection(stream, "invalid_request", "Invalid Surface request.");
                return Ok(());
            }
        };

        let response = handle_surface_chat(host, request);

        eprintln!(
            "event=socket.request_completed status={} kind={}",
            surface_status_label(response.status),
            surface_kind_label(response.kind)
        );

        if let Some(error) = response.error.as_deref() {
            eprintln!("event=request.failed code={error}");
        }

        write_response(stream, response);
        Ok(())
    }

    fn serve_user_action_frame(
        &self,
        stream: &mut UnixStream,
        frame: &[u8],
        pinned_peer: Result<crate::service::unix_server::PinnedPeerIdentity, SurfaceSocketError>,
    ) -> Result<(), SurfaceServerError> {
        let request = match decode_user_action_request(frame) {
            Ok(request) => request,
            Err(error) => {
                eprintln!(
                    "event=user_action.request_failed code={}",
                    user_action_protocol_code(error)
                );
                let response = user_action_response(
                    None,
                    UserActionResponseStatus::Rejected,
                    None,
                    Some(user_action_protocol_code(error).to_string()),
                );
                write_user_action_response(stream, response);
                return Ok(());
            }
        };

        let pinned_peer = match pinned_peer {
            Ok(peer) => peer,
            Err(_) => {
                let response = user_action_response_for(
                    &request.action,
                    Some(request.request_id.clone()),
                    UserActionResponseStatus::Rejected,
                    Some(request.application_id.clone()),
                    request.window_id.clone(),
                    Some("requester_identity_unavailable".to_string()),
                );
                write_user_action_response(stream, response);
                return Ok(());
            }
        };

        let evidence = RequesterEvidence {
            pid: pinned_peer.pid(),
            uid: pinned_peer.uid(),
            pinned: true,
            executable: pinned_peer.executable().to_path_buf(),
            cgroup: pinned_peer.cgroup().to_string(),
        };

        let mut boundary = match self.user_action.lock() {
            Ok(boundary) => boundary,
            Err(_) => {
                let response = user_action_response_for(
                    &request.action,
                    Some(request.request_id.clone()),
                    UserActionResponseStatus::Error,
                    Some(request.application_id.clone()),
                    request.window_id.clone(),
                    Some("user_action_boundary_unavailable".to_string()),
                );
                write_user_action_response(stream, response);
                return Ok(());
            }
        };

        let response = match boundary.authorize_and_execute(request.clone(), evidence) {
            Ok(response) => response,
            Err(error) => response_for_boundary_error(&request, error),
        };

        eprintln!(
            "event=user_action.request_completed status={}",
            user_action_status_label(response.status)
        );
        if let Some(error) = response.error.as_deref() {
            eprintln!("event=user_action.request_failed code={error}");
        }

        write_user_action_response(stream, response);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_listener_for_test(listener: UnixListener) -> Self {
        Self {
            listener: Some(listener),
            owned_socket: None,
            user_action: Mutex::new(UserActionBoundary::production_unavailable()),
            client_read_timeout: DEFAULT_CLIENT_READ_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_acquired_for_test(acquired: AcquiredSurfaceListener) -> Self {
        Self::from_acquired(acquired, UserActionBoundary::production_unavailable())
    }

    #[cfg(test)]
    pub(crate) fn from_listener_with_user_action_for_test(
        listener: UnixListener,
        user_action: UserActionBoundary,
    ) -> Self {
        Self {
            listener: Some(listener),
            owned_socket: None,
            user_action: Mutex::new(user_action),
            client_read_timeout: DEFAULT_CLIENT_READ_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_client_read_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.client_read_timeout = timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn serve_next_for_test(
        &self,
        host: &mut RuntimeHost,
    ) -> Result<(), SurfaceServerError> {
        let listener = self.listener.as_ref().ok_or_else(|| {
            SurfaceServerError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "Surface listener is already closed",
            ))
        })?;
        let (stream, _) = listener.accept()?;
        let waiter = ShutdownWaiter::never();
        self.serve_one_with_shutdown(host, stream, &waiter)
    }
}

impl Drop for SurfaceServer {
    fn drop(&mut self) {
        if self.owned_socket.is_some() {
            let _ = self.shutdown_socket();
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollOutcome {
    Ready,
    Shutdown,
    TimedOut,
}

#[cfg(target_os = "linux")]
fn wait_for_fd_or_shutdown(
    target_fd: RawFd,
    wakeup_fd: Option<RawFd>,
    timeout_ms: i32,
) -> Result<PollOutcome, io::Error> {
    let mut poll_fds = [
        libc::pollfd {
            fd: target_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wakeup_fd.unwrap_or(-1),
            events: if wakeup_fd.is_some() { libc::POLLIN } else { 0 },
            revents: 0,
        },
    ];
    let nfds: libc::nfds_t = if wakeup_fd.is_some() { 2 } else { 1 };
    let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), nfds, timeout_ms) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if rc == 0 {
        return Ok(PollOutcome::TimedOut);
    }
    if wakeup_fd.is_some() && (poll_fds[1].revents & libc::POLLIN) != 0 {
        return Ok(PollOutcome::Shutdown);
    }
    Ok(PollOutcome::Ready)
}

struct ShutdownAwareStreamReader<'a, 'b> {
    stream: &'a mut UnixStream,
    shutdown: &'b ShutdownWaiter<'b>,
    deadline: Instant,
}

impl Read for ShutdownAwareStreamReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.shutdown.is_requested() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown requested",
                ));
            }
            match self.stream.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= self.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client request timed out",
                        ));
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let remaining = self.deadline.saturating_duration_since(now);
                        let timeout_ms = i32::try_from(remaining.as_millis().min(i32::MAX as u128))
                            .unwrap_or(i32::MAX)
                            .max(1);
                        match wait_for_fd_or_shutdown(
                            self.stream.as_raw_fd(),
                            self.shutdown.wakeup_fd(),
                            timeout_ms,
                        ) {
                            Ok(PollOutcome::Shutdown) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "shutdown requested",
                                ));
                            }
                            Ok(PollOutcome::TimedOut) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "client request timed out",
                                ));
                            }
                            Ok(PollOutcome::Ready) => continue,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) => return Err(err),
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
}

fn write_rejection(
    stream: &mut UnixStream,
    code: &str,
    text: &str,
) -> Result<(), SurfaceFrameError> {
    let response = rejected_response(None, code, text);
    let encoded = encode_response(&response).map_err(|_| SurfaceFrameError::TooLarge)?;
    write_response_frame(stream, &encoded)
}

fn write_response(stream: &mut UnixStream, response: SurfaceResponse) {
    match encode_response(&response) {
        Ok(encoded) => {
            let _ = write_response_frame(stream, &encoded);
        }
        Err(_) => {
            let fallback = SurfaceResponse {
                contract: RESPONSE_CONTRACT,
                request_id: response.request_id,
                status: SurfaceResponseStatus::Error,
                kind: SurfaceResponseKind::Error,
                text: "Unable to encode Surface response.".to_string(),
                error: Some("response_encoding_failed".to_string()),
            };

            if let Ok(encoded) = encode_response(&fallback) {
                let _ = write_response_frame(stream, &encoded);
            }
        }
    }
}

fn write_user_action_response(stream: &mut UnixStream, response: UserActionResponse) {
    if let Ok(encoded) = encode_user_action_response(&response) {
        let _ = write_response_frame(stream, &encoded);
    }
}

fn contract_selection_code(error: RequestContractSelectionError) -> &'static str {
    match error {
        RequestContractSelectionError::InvalidUtf8 => "invalid_utf8",
        RequestContractSelectionError::InvalidJson => "invalid_json",
        RequestContractSelectionError::UnknownContract => "unknown_contract",
    }
}

fn surface_frame_code(error: &SurfaceFrameError) -> &'static str {
    match error {
        SurfaceFrameError::Io(_) => "io",
        SurfaceFrameError::Empty => "empty",
        SurfaceFrameError::TooLarge => "too_large",
        SurfaceFrameError::Truncated => "truncated",
    }
}

fn surface_protocol_code(error: &SurfaceProtocolError) -> &'static str {
    match error {
        SurfaceProtocolError::InvalidUtf8 => "invalid_utf8",
        SurfaceProtocolError::InvalidJson => "invalid_json",
        SurfaceProtocolError::InvalidContract => "invalid_contract",
        SurfaceProtocolError::InvalidRequestType => "invalid_request_type",
        SurfaceProtocolError::InvalidRequestId => "invalid_request_id",
        SurfaceProtocolError::InvalidQuery => "invalid_query",
        SurfaceProtocolError::InvalidScope => "invalid_scope",
        SurfaceProtocolError::UnexpectedField => "unexpected_field",
        SurfaceProtocolError::ResponseTooLarge => "response_too_large",
    }
}

fn user_action_protocol_code(error: UserActionProtocolError) -> &'static str {
    match error {
        UserActionProtocolError::InvalidUtf8 => "invalid_utf8",
        UserActionProtocolError::InvalidJson => "invalid_json",
        UserActionProtocolError::InvalidContract => "invalid_contract",
        UserActionProtocolError::InvalidAction => "invalid_action",
        UserActionProtocolError::InvalidRequestId => "invalid_request_id",
        UserActionProtocolError::InvalidApplicationId => "invalid_application_id",
        UserActionProtocolError::InvalidWindowId => "invalid_window_id",
        UserActionProtocolError::InvalidOriginalUserTurn => "invalid_original_user_turn",
        UserActionProtocolError::InvalidIssuedAt => "invalid_issued_at",
        UserActionProtocolError::UnexpectedField => "unexpected_field",
        UserActionProtocolError::FrameTooLarge => "frame_too_large",
        UserActionProtocolError::ResponseTooLarge => "response_too_large",
    }
}

fn surface_socket_code(error: &SurfaceSocketError) -> &'static str {
    match error {
        SurfaceSocketError::PeerUidMismatch { .. } => "peer_uid_mismatch",
        SurfaceSocketError::InvalidPeerPid => "invalid_peer_pid",
        SurfaceSocketError::PeerIdentityUnavailable => "peer_identity_unavailable",
        SurfaceSocketError::PeerCgroupTooLarge => "peer_cgroup_too_large",
        SurfaceSocketError::PidfdUnavailable(_) => "pidfd_unavailable",
        SurfaceSocketError::UnsupportedPlatform => "unsupported_platform",
        _ => "socket_error",
    }
}

fn surface_status_label(status: SurfaceResponseStatus) -> &'static str {
    match status {
        SurfaceResponseStatus::Ok => "ok",
        SurfaceResponseStatus::Unavailable => "unavailable",
        SurfaceResponseStatus::Rejected => "rejected",
        SurfaceResponseStatus::Error => "error",
    }
}

fn surface_kind_label(kind: SurfaceResponseKind) -> &'static str {
    match kind {
        SurfaceResponseKind::Handled => "handled",
        SurfaceResponseKind::Conversation => "conversation",
        SurfaceResponseKind::Goal => "goal",
        SurfaceResponseKind::HumanRequired => "human_required",
        SurfaceResponseKind::Blocked => "blocked",
        SurfaceResponseKind::Error => "error",
    }
}

fn user_action_status_label(status: UserActionResponseStatus) -> &'static str {
    match status {
        UserActionResponseStatus::Ok => "ok",
        UserActionResponseStatus::Rejected => "rejected",
        UserActionResponseStatus::Unavailable => "unavailable",
        UserActionResponseStatus::Error => "error",
    }
}
