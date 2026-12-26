//! Synchronous WinHTTP adapter. Call only from a worker thread or the updater.
use std::{
    ffi::c_void,
    io::{self, Read},
    mem::size_of_val,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use url::{Position, Url};
use windows_sys::{
    Win32::{Foundation::GetLastError, Networking::WinHttp::*},
    core::w,
};

use super::{Invalid, Response};
use crate::{CURRENT_VERSION, Status};

struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, Status> {
        if raw.is_null() {
            Err(last_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn header(&self, field: u32) -> Result<Option<String>, Status> {
        let name = if field == WINHTTP_QUERY_CUSTOM {
            w!("X-RateLimit-Remaining")
        } else {
            null()
        };
        // WinHTTP reports UTF-16 byte counts excluding the terminating NUL.
        let mut value = [0u16; 8192];
        let mut bytes = size_of_val(&value) as u32;
        // SAFETY: request is live, name is null or a static wide string and
        // value has the full declared capacity until the call returns.
        unsafe {
            if WinHttpQueryHeaders(
                self.0,
                field,
                name,
                value.as_mut_ptr().cast(),
                &mut bytes,
                null_mut(),
            ) == 0
            {
                return if GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND {
                    Ok(None)
                } else {
                    Err(Invalid)
                };
            }
        }
        let value = String::from_utf16(&value[..bytes as usize / 2]).map_err(|_| Invalid)?;
        Ok(Some(value))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: each non-null WinHTTP handle has exactly one owner.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn last_error() -> Status {
    // SAFETY: called immediately after a failed WinHTTP call on this thread.
    match unsafe { GetLastError() } {
        ERROR_WINHTTP_NAME_NOT_RESOLVED
        | ERROR_WINHTTP_CANNOT_CONNECT
        | ERROR_WINHTTP_CONNECTION_ERROR
        | ERROR_WINHTTP_TIMEOUT => Status::Offline,
        ERROR_WINHTTP_SECURE_FAILURE
        | ERROR_WINHTTP_SECURE_FAILURE_PROXY
        | ERROR_WINHTTP_SECURE_CHANNEL_ERROR => Invalid,
        _ => Status::Failed,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

// Fields drop in declaration order, closing the request before its parents.
pub(super) struct Body {
    request: Handle,
    _connection: Handle,
    _session: Handle,
    started: Instant,
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Limit slow trickles as well as individual blocking reads.
        if self.started.elapsed() > Duration::from_secs(300) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut n = 0;
        let size = buf.len().min(65536) as u32;
        // SAFETY: synchronous request, writable buffer covers size bytes.
        if unsafe { WinHttpReadData(self.request.0, buf.as_mut_ptr().cast(), size, &mut n) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

pub(super) fn open(url: &Url) -> Result<Response<Body>, Status> {
    let user_agent = wide(&format!("wch-ble-analyzer/{CURRENT_VERSION}"));
    let host = wide(url.host_str().ok_or(Invalid)?);
    let path = wide(&url[Position::BeforePath..Position::AfterQuery]);
    // SAFETY: WinHTTP runs synchronously. Strings stay alive throughout,
    // all handles are checked and each is retained until its children close.
    let (session, connection, request) = unsafe {
        let session = Handle::new(WinHttpOpen(
            user_agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        ))?;
        if WinHttpSetTimeouts(session.0, 30000, 30000, 30000, 30000) == 0 {
            return Err(last_error());
        }
        let connection = Handle::new(WinHttpConnect(session.0, host.as_ptr(), 443, 0))?;
        let request = Handle::new(WinHttpOpenRequest(
            connection.0,
            w!("GET"),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE | WINHTTP_FLAG_ESCAPE_DISABLE,
        ))?;
        let disable =
            WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        if WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&raw const disable).cast(),
            size_of_val(&disable) as u32,
        ) == 0
            || WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(request.0, null_mut()) == 0
        {
            return Err(last_error());
        }
        (session, connection, request)
    };
    let status = request
        .header(WINHTTP_QUERY_STATUS_CODE)?
        .ok_or(Invalid)?
        .parse()
        .map_err(|_| Invalid)?;
    Ok(Response {
        status,
        location: request.header(WINHTTP_QUERY_LOCATION)?,
        rate_limited: status == 403
            && (request.header(WINHTTP_QUERY_CUSTOM)?.as_deref() == Some("0")
                || request.header(WINHTTP_QUERY_RETRY_AFTER)?.is_some()),
        length: request
            .header(WINHTTP_QUERY_CONTENT_LENGTH)?
            .map(|n| n.parse())
            .transpose()
            .map_err(|_| Invalid)?,
        body: Body {
            request,
            _connection: connection,
            _session: session,
            started: Instant::now(),
        },
    })
}
