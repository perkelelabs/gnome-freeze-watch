//! Pure-`std` D-Bus session client for `org.gnome.Shell` `Peer.Ping` latency checks.

use std::env;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const MSG_METHOD_CALL: u8 = 1;
pub const MSG_METHOD_RETURN: u8 = 2;
pub const MSG_ERROR: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusMessageHeader {
    pub msg_type: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub error_name: Option<String>,
    pub body_len: u32,
}

#[derive(Debug)]
pub struct SessionBus {
    stream: UnixStream,
    next_serial: u32,
}

impl SessionBus {
    /// Connects to the session D-Bus socket, completes `AUTH EXTERNAL`, and calls `Hello`.
    pub fn connect(uid: u32, timeout: Duration) -> Result<Self, String> {
        let bus_path = resolve_session_bus_path(
            env::var("DBUS_SESSION_BUS_ADDRESS").ok().as_deref(),
            env::var("XDG_RUNTIME_DIR").ok().as_deref(),
            uid,
        );
        let mut stream = UnixStream::connect(&bus_path)
            .map_err(|err| format!("connect {} failed: {err}", bus_path.display()))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| format!("set read timeout failed: {err}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| format!("set write timeout failed: {err}"))?;

        let uid_hex = hex_encode_ascii(&uid.to_string());
        let auth_cmd = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
        stream
            .write_all(auth_cmd.as_bytes())
            .map_err(|err| format!("write AUTH EXTERNAL failed: {err}"))?;

        let auth_line = read_crlf_line(&mut stream)
            .map_err(|err| format!("read AUTH response failed: {err}"))?;
        if !auth_line.starts_with("OK ") {
            return Err(format!("D-Bus AUTH EXTERNAL rejected: {auth_line}"));
        }

        stream
            .write_all(b"BEGIN\r\n")
            .map_err(|err| format!("write BEGIN failed: {err}"))?;

        let mut bus = Self {
            stream,
            next_serial: 1,
        };
        let hello_serial = bus.allocate_serial();
        let hello = encode_method_call(
            hello_serial,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "org.freedesktop.DBus",
        );
        bus.stream
            .write_all(&hello)
            .map_err(|err| format!("write Hello failed: {err}"))?;

        let reply = bus.wait_for_reply(hello_serial)?;
        if reply.msg_type == MSG_ERROR {
            return Err(format!(
                "D-Bus Hello error: {}",
                reply.error_name.as_deref().unwrap_or("unknown")
            ));
        }

        Ok(bus)
    }

    /// Calls `org.freedesktop.DBus.Peer.Ping` on `org.gnome.Shell` and measures round-trip time.
    pub fn ping_gnome_shell(&mut self, timeout: Duration) -> Result<Duration, String> {
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| format!("set read timeout failed: {err}"))?;
        self.stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| format!("set write timeout failed: {err}"))?;

        let serial = self.allocate_serial();
        let call = encode_method_call(
            serial,
            "/org/gnome/Shell",
            "org.freedesktop.DBus.Peer",
            "Ping",
            "org.gnome.Shell",
        );

        let start = Instant::now();
        self.stream
            .write_all(&call)
            .map_err(|err| format!("write Ping failed: {err}"))?;

        let reply = self.wait_for_reply(serial)?;
        let elapsed = start.elapsed();
        if reply.msg_type == MSG_ERROR {
            return Err(format!(
                "D-Bus Ping error: {}",
                reply.error_name.as_deref().unwrap_or("unknown")
            ));
        }
        Ok(elapsed)
    }

    fn allocate_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.saturating_add(1).max(1);
        s
    }

    fn wait_for_reply(&mut self, target_serial: u32) -> Result<DbusMessageHeader, String> {
        loop {
            let hdr = read_message(&mut self.stream)
                .map_err(|err| format!("read D-Bus message failed: {err}"))?;
            if hdr.reply_serial == Some(target_serial)
                && (hdr.msg_type == MSG_METHOD_RETURN || hdr.msg_type == MSG_ERROR)
            {
                return Ok(hdr);
            }
        }
    }
}

/// Resolves the session D-Bus Unix socket path from `DBUS_SESSION_BUS_ADDRESS` or runtime dir.
pub fn resolve_session_bus_path(
    env_addr: Option<&str>,
    runtime_dir: Option<&str>,
    uid: u32,
) -> PathBuf {
    if let Some(addr) = env_addr {
        for entry in addr.split(';') {
            let trimmed = entry.trim();
            if let Some(rest) = trimmed.strip_prefix("unix:") {
                for kv in rest.split(',') {
                    if let Some(raw_path) = kv.strip_prefix("path=")
                        && !raw_path.is_empty()
                    {
                        return PathBuf::from(percent_decode(raw_path));
                    }
                }
            }
        }
    }
    if let Some(dir) = runtime_dir
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("bus");
    }
    PathBuf::from(format!("/run/user/{uid}/bus"))
}

pub fn hex_encode_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.as_bytes() {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte & 0x0f));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn read_crlf_line<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        reader.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            buf.push(byte[0]);
        }
        if buf.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SASL response line too long",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Encodes a zero-body little-endian D-Bus `METHOD_CALL` message.
pub fn encode_method_call(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    destination: &str,
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(128);
    push_header_string_field(&mut fields, 1, b'o', path);
    push_header_string_field(&mut fields, 2, b's', interface);
    push_header_string_field(&mut fields, 3, b's', member);
    push_header_string_field(&mut fields, 6, b's', destination);

    let fields_len = fields.len() as u32;
    let mut msg = Vec::with_capacity(16 + fields.len() + 8);
    msg.push(b'l');
    msg.push(MSG_METHOD_CALL);
    msg.push(0);
    msg.push(1);
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&fields_len.to_le_bytes());
    msg.extend_from_slice(&fields);
    while !msg.len().is_multiple_of(8) {
        msg.push(0);
    }
    msg
}

fn push_header_string_field(buf: &mut Vec<u8>, code: u8, sig: u8, value: &str) {
    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    buf.push(code);
    buf.push(1);
    buf.push(sig);
    buf.push(0);
    let len = value.len() as u32;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
}

/// Reads one full D-Bus message from `reader`, returning header metadata and draining body bytes.
pub fn read_message<R: Read>(reader: &mut R) -> io::Result<DbusMessageHeader> {
    let mut fixed = [0u8; 16];
    reader.read_exact(&mut fixed)?;

    let little_endian = match fixed[0] {
        b'l' => true,
        b'B' => false,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus endianness byte: {other:#x}"),
            ));
        }
    };

    let msg_type = fixed[1];
    let body_len = read_u32_slice(&fixed[4..8], little_endian);
    let serial = read_u32_slice(&fixed[8..12], little_endian);
    let fields_len = read_u32_slice(&fixed[12..16], little_endian) as usize;

    let pad_len = (8 - (fields_len % 8)) % 8;
    let total_fields_and_pad = fields_len + pad_len;
    if total_fields_and_pad > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus header fields too large",
        ));
    }

    let mut fields_buf = vec![0u8; total_fields_and_pad];
    reader.read_exact(&mut fields_buf)?;

    let (reply_serial, error_name) = parse_header_fields(&fields_buf[..fields_len], little_endian)?;

    if body_len > 0 {
        let mut remaining = body_len as usize;
        let mut sink = [0u8; 1024];
        while remaining > 0 {
            let chunk = remaining.min(sink.len());
            reader.read_exact(&mut sink[..chunk])?;
            remaining -= chunk;
        }
    }

    Ok(DbusMessageHeader {
        msg_type,
        serial,
        reply_serial,
        error_name,
        body_len,
    })
}

fn parse_header_fields(
    buf: &[u8],
    little_endian: bool,
) -> io::Result<(Option<u32>, Option<String>)> {
    let mut pos = 0usize;
    let mut reply_serial = None;
    let mut error_name = None;

    while pos < buf.len() {
        pos = align_up(pos, 8);
        if pos >= buf.len() {
            break;
        }
        if pos + 3 > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus header field",
            ));
        }
        let code = buf[pos];
        let sig_len = buf[pos + 1] as usize;
        pos += 2;
        if pos + sig_len + 1 > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus header signature",
            ));
        }
        let sig = &buf[pos..pos + sig_len];
        pos += sig_len + 1; // signature + NUL

        match sig {
            b"s" | b"o" => {
                pos = align_up(pos, 4);
                let slen = read_u32_at(buf, pos, little_endian)? as usize;
                pos += 4;
                if pos + slen + 1 > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus string field",
                    ));
                }
                if code == 4 {
                    error_name = Some(String::from_utf8_lossy(&buf[pos..pos + slen]).into_owned());
                }
                pos += slen + 1;
            }
            b"g" => {
                if pos >= buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus signature value",
                    ));
                }
                let slen = buf[pos] as usize;
                pos += 1 + slen + 1;
                if pos > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus signature bytes",
                    ));
                }
            }
            b"u" | b"i" | b"h" | b"b" => {
                pos = align_up(pos, 4);
                let val = read_u32_at(buf, pos, little_endian)?;
                if code == 5 && sig == b"u" {
                    reply_serial = Some(val);
                }
                pos += 4;
            }
            b"y" => {
                if pos >= buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus byte field",
                    ));
                }
                pos += 1;
            }
            b"n" | b"q" => {
                pos = align_up(pos, 2);
                if pos + 2 > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus u16 field",
                    ));
                }
                pos += 2;
            }
            b"x" | b"t" | b"d" => {
                pos = align_up(pos, 8);
                if pos + 8 > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated D-Bus u64 field",
                    ));
                }
                pos += 8;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported D-Bus header variant signature",
                ));
            }
        }
    }

    Ok((reply_serial, error_name))
}

fn align_up(pos: usize, align: usize) -> usize {
    let rem = pos % align;
    if rem == 0 { pos } else { pos + (align - rem) }
}

fn read_u32_at(buf: &[u8], pos: usize, little_endian: bool) -> io::Result<u32> {
    if pos + 4 > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated D-Bus u32",
        ));
    }
    Ok(read_u32_slice(&buf[pos..pos + 4], little_endian))
}

fn read_u32_slice(bytes: &[u8], little_endian: bool) -> u32 {
    let arr: [u8; 4] = bytes.try_into().unwrap_or([0; 4]);
    if little_endian {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn resolves_session_bus_address_and_fallbacks() {
        assert_eq!(
            resolve_session_bus_path(
                Some("unix:path=/run/user/1000/bus,guid=abc"),
                Some("/run/user/1000"),
                1000
            ),
            PathBuf::from("/run/user/1000/bus")
        );
        assert_eq!(
            resolve_session_bus_path(
                Some("unix:path=/tmp/my%20bus;tcp:host=127.0.0.1"),
                None,
                1000
            ),
            PathBuf::from("/tmp/my bus")
        );
        assert_eq!(
            resolve_session_bus_path(None, Some("/run/user/1001"), 1001),
            PathBuf::from("/run/user/1001/bus")
        );
        assert_eq!(
            resolve_session_bus_path(None, None, 1000),
            PathBuf::from("/run/user/1000/bus")
        );
    }

    #[test]
    fn hex_encodes_uid_for_sasl_external() {
        assert_eq!(hex_encode_ascii("1000"), "31303030");
        assert_eq!(hex_encode_ascii("0"), "30");
    }

    #[test]
    fn encodes_and_reads_dbus_messages() {
        let call = encode_method_call(
            7,
            "/org/gnome/Shell",
            "org.freedesktop.DBus.Peer",
            "Ping",
            "org.gnome.Shell",
        );
        assert_eq!(call.len() % 8, 0);

        let mut cursor = Cursor::new(call);
        let parsed = read_message(&mut cursor).expect("parse method call");
        assert_eq!(parsed.msg_type, MSG_METHOD_CALL);
        assert_eq!(parsed.serial, 7);
        assert_eq!(parsed.reply_serial, None);
        assert_eq!(parsed.body_len, 0);
    }

    #[test]
    fn reads_error_reply_serial_and_name() {
        // Field 5: REPLY_SERIAL ('u') = 42
        let mut fields = vec![5, 1, b'u', 0];
        fields.extend_from_slice(&42u32.to_le_bytes());
        // Field 4: ERROR_NAME ('s')
        push_header_string_field(
            &mut fields,
            4,
            b's',
            "org.freedesktop.DBus.Error.ServiceUnknown",
        );

        let mut msg = vec![b'l', MSG_ERROR, 0, 1];
        msg.extend_from_slice(&4u32.to_le_bytes()); // 4 bytes dummy body
        msg.extend_from_slice(&9u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        while !msg.len().is_multiple_of(8) {
            msg.push(0);
        }
        msg.extend_from_slice(&[1, 2, 3, 4]);

        let mut cursor = Cursor::new(msg);
        let parsed = read_message(&mut cursor).expect("parse error reply");
        assert_eq!(parsed.msg_type, MSG_ERROR);
        assert_eq!(parsed.serial, 9);
        assert_eq!(parsed.reply_serial, Some(42));
        assert_eq!(
            parsed.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.ServiceUnknown")
        );
        assert_eq!(parsed.body_len, 4);
    }
}
