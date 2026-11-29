//! In-process fake usbmuxd for the classic (pre-17.4) iOS channel.
//!
//! SideInstaller normally talks to the device over RSD/CoreDeviceProxy (iOS
//! 17.4+). On iOS 16 there is no RSD, and the only way in is lockdownd's port
//! 62078. A sandboxed iOS app cannot connect to its own 62078 (the kernel
//! answers EPERM), so SideStore uses `minimuxer` + LocalDevVPN: minimuxer is a
//! fake usbmuxd on 127.0.0.1:27015 that pretends a device lives at 10.7.0.1,
//! and LocalDevVPN swaps the source/destination of every packet, mirroring
//! 10.7.0.1:62078 onto the phone's own lockdownd without ever dialling a local
//! address.
//!
//! This module is that fake usbmuxd, implemented directly on the pure-Rust
//! `idevice` usbmuxd protocol (the same 16-byte `RawPacket` framing). The
//! vendored idevice already knows how to be a *client* of usbmuxd; here we are
//! the *server*. We handle the four messages idevice's client sends:
//!
//! - `ListDevices` / `Listen`: describe one fake device whose serial number is
//!   the UDID from the imported pairing file and whose network address is
//!   10.7.0.1.
//! - `ReadPairRecord`: hand back the imported pairing file bytes.
//! - `Connect`: acknowledge with `Number: 0`, then bridge this socket to
//!   `10.7.0.1:<requested port>`. From that point idevice speaks the service
//!   protocol (raw lockdown, AFC, …) over the socket, and the bridge carries
//!   it into the phone's service through the LocalDevVPN mirror.
//!
//! We avoid pulling in minimuxer's C-library dependency tree (rusty_
//! libimobiledevice + swift-bridge): the framing and messages are small and
//! already proven compatible with the vendored idevice client.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use plist::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// usbmuxd's well-known fake port, shared with SideStore/minimuxer. idevice's
/// client reaches us through `USBMUXD_SOCKET_ADDRESS=127.0.0.1:27015`.
pub const LISTEN_PORT: u16 = 27015;

/// The address LocalDevVPN mirrors to this phone's lockdownd. Set as the fake
/// device's NetworkAddress so idevice's usbmuxd client knows the device is a
/// network one (it still dials through us, not directly).
const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const LOCKDOWN_PORT: u16 = 62078;
const DEVICE_ID: u32 = 420;

// RawPacket framing constants (idevice usbmuxd/mod.rs).
const XML_PLIST_VERSION: u32 = 1;
const PLIST_MESSAGE_TYPE: u32 = 8;
const HEADER_LEN: usize = 16;

static STARTED: AtomicBool = AtomicBool::new(false);
/// The live state, shared with the listener thread so a new pairing file can
/// replace the old one without restarting the listener (re-importing a pairing
/// file used to keep serving the first one until the app was relaunched).
static STATE: OnceLock<Arc<RwLock<State>>> = OnceLock::new();

/// True once the fake usbmuxd listener is up and holding a pairing file.
pub fn is_started() -> bool {
    STARTED.load(Ordering::Relaxed)
}

/// State the listener needs: the raw pairing file and the UDID inside it.
#[derive(Clone)]
struct State {
    pairing_bytes: Vec<u8>,
    udid: String,
}

/// Start the fake usbmuxd in background, if it isn't already running.
///
/// `pairing_file` is the XML/binary plist bytes of the imported classic
/// lockdown pairing record. It must carry a `UDID` string. Idempotent: a
/// second call while the listener is up replaces the pairing file it serves,
/// so re-importing a pairing file takes effect without relaunching the app.
pub fn start(pairing_file: &[u8]) -> Result<(), String> {
    let udid = pairing_udid(pairing_file)?;
    let state = State {
        pairing_bytes: pairing_file.to_vec(),
        udid,
    };

    if let Some(live) = STATE.get() {
        *live.write().map_err(|e| format!("state lock poisoned: {e}"))? = state;
        tracing::info!("fake_usbmuxd: already running, pairing file replaced");
        return Ok(());
    }

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, LISTEN_PORT));
    let listener = std::net::TcpListener::bind(addr)
        .map_err(|e| format!("bind 127.0.0.1:{LISTEN_PORT} failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;

    // Tell the idevice client (process-wide env) to use our fake usbmuxd.
    std::env::set_var(
        "USBMUXD_SOCKET_ADDRESS",
        format!("127.0.0.1:{LISTEN_PORT}"),
    );

    let shared = Arc::new(RwLock::new(state));
    if STATE.set(shared.clone()).is_err() {
        return Err("fake_usbmuxd: listener state was already set".to_string());
    }
    STARTED.store(true, Ordering::Relaxed);
    {
        let guard = shared.read().map_err(|e| format!("state lock poisoned: {e}"))?;
        tracing::info!(
            "fake_usbmuxd: listening on 127.0.0.1:{} (device {} -> {}:{})",
            LISTEN_PORT,
            guard.udid,
            PEER_IP,
            LOCKDOWN_PORT
        );
    }

    std::thread::Builder::new()
        .name("fake-usbmuxd".into())
        .spawn(move || serve(listener, shared))
        .map_err(|e| format!("spawn fake-usbmuxd thread failed: {e}"))?;

    Ok(())
}

/// Pull the UDID out of the pairing plist; that's what a usbmuxd device list
/// advertises as SerialNumber and what ReadPairRecord is keyed by.
pub fn pairing_udid(bytes: &[u8]) -> Result<String, String> {
    let value: Value = plist::from_bytes(bytes)
        .map_err(|e| format!("pairing file is not a plist: {e}"))?;
    value
        .as_dictionary()
        .and_then(|d| d.get("UDID"))
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
        .ok_or_else(|| "pairing file has no UDID string".to_string())
}

/// Owned copy of a decoded usbmuxd request.
struct Request {
    tag: u32,
    message_type: String,
    #[allow(dead_code)]
    device_id: u32,
    #[allow(dead_code)]
    port: u16,
}

fn serve(listener: std::net::TcpListener, state: Arc<RwLock<State>>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("fake_usbmuxd: runtime build failed: {e}");
            return;
        }
    };

    runtime.block_on(async move {
        let listener = match TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("fake_usbmuxd: from_std failed: {e}");
                return;
            }
        };
        loop {
            match listener.accept().await {
                Ok((socket, _)) => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client(socket, st).await {
                            tracing::debug!("fake_usbmuxd: client ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::debug!("fake_usbmuxd: accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        }
    });
}

/// Serve one usbmuxd client connection. A client normally asks for the device
/// list (and/or listens), reads the pair record, then issues one or more
/// `Connect` messages. Each `Connect` turns the socket into a device stream,
/// so after acknowledging it we hand the socket to the bridge and stop reading
/// usbmuxd messages on it.
async fn handle_client(mut socket: TcpStream, state: Arc<RwLock<State>>) -> io::Result<()> {
    loop {
        let req = match read_request(&mut socket).await {
            Ok(r) => r,
            Err(e) => {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    return Ok(());
                }
                return Err(e);
            }
        };

        match req.message_type.as_str() {
            "ListDevices" => {
                let body = list_devices_body(&read_state(&state)?.udid);
                write_reply(&mut socket, req.tag, &body).await?;
            }
            "Listen" => {
                // Acknowledgement only. idevice's listen() expects Number:0
                // before it yields Attached events. We never push events: the
                // client already got the device from ListDevices, so a fixed
                // device is enough here.
                write_reply(&mut socket, req.tag, &number_body(0)).await?;
            }
            "ReadPairRecord" => {
                let live = read_state(&state)?;
                let mut body = plist::Dictionary::new();
                body.insert(
                    "PairRecordData".to_string(),
                    Value::Data(live.pairing_bytes.clone()),
                );
                write_reply(&mut socket, req.tag, &Value::Dictionary(body)).await?;
            }
            "Connect" => {
                // Acknowledge, then turn this very socket into the device
                // stream by bridging it to the requested service port through
                // LocalDevVPN. Lockdown asks for 62078; AFC/installation_proxy
                // first learn a dynamic port over StartService and ask for
                // that. LocalDevVPN mirrors every port of 10.7.0.1 onto this
                // phone, so dial whatever port the client requested.
                let port = if req.port == 0 {
                    LOCKDOWN_PORT
                } else {
                    req.port
                };
                write_reply(&mut socket, req.tag, &number_body(0)).await?;
                tracing::info!(
                    "fake_usbmuxd: Connect device {} port {} -> bridging (direct 127.0.0.1 first, then {}:{})",
                    req.device_id,
                    port,
                    PEER_IP,
                    port
                );
                return bridge_to_peer(socket, port).await;
            }
            other => {
                tracing::debug!("fake_usbmuxd: unhandled message {other}");
                write_reply(&mut socket, req.tag, &number_body(1)).await?;
            }
        }
    }
}

/// Clone the current pairing state under the shared lock.
fn read_state(state: &Arc<RwLock<State>>) -> io::Result<State> {
    state
        .read()
        .map(|s| s.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("state lock poisoned: {e}")))
}

/// Read one RawPacket from the client and decode its MessageType/DeviceID/Port.
async fn read_request(socket: &mut TcpStream) -> io::Result<Request> {
    let mut header = [0u8; HEADER_LEN];
    socket.read_exact(&mut header).await?;
    let size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let tag = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if size < HEADER_LEN || size > 1 << 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad usbmuxd packet size {size}"),
        ));
    }
    let mut body = vec![0u8; size - HEADER_LEN];
    socket.read_exact(&mut body).await?;

    let value: Value = plist::from_bytes(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad plist: {e}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "plist is not a dict"))?;
    let message_type = dict
        .get("MessageType")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let device_id = dict
        .get("DeviceID")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0) as u32;
    // usbmuxd sends PortNumber in network byte order: idevice's client does
    // `port.to_be()`, as libusbmuxd's `htons` does. Reading the value raw made
    // 62078 arrive as 32498, so the bridge dialled the wrong port and every
    // classic service connect failed. Convert back before dialling.
    let port_be = dict
        .get("PortNumber")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0) as u16;
    let port = u16::from_be(port_be);

    Ok(Request {
        tag,
        message_type,
        device_id,
        port,
    })
}

/// Serialize a plist as XML and send it as a RawPacket with the given tag.
async fn write_reply(
    socket: &mut TcpStream,
    tag: u32,
    body: &Value,
) -> io::Result<()> {
    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("plist xml: {e}")))?;
    let size = (xml.len() + HEADER_LEN) as u32;
    let mut packet = Vec::with_capacity(size as usize);
    packet.extend_from_slice(&size.to_le_bytes());
    packet.extend_from_slice(&XML_PLIST_VERSION.to_le_bytes());
    packet.extend_from_slice(&PLIST_MESSAGE_TYPE.to_le_bytes());
    packet.extend_from_slice(&tag.to_le_bytes());
    packet.extend_from_slice(&xml);
    socket.write_all(&packet).await
}

/// A usbmuxd `Number` response (0 = success, nonzero = error).
fn number_body(n: u64) -> Value {
    let mut d = plist::Dictionary::new();
    d.insert("Number".to_string(), Value::Integer((n as i64).into()));
    Value::Dictionary(d)
}

/// The device list with one fake network device at 10.7.0.1. NetworkAddress
/// is the 16-byte sockaddr-ish blob libimobiledevice/usbmuxd expects: a length
/// byte (0x10), AF_INET (2), then the four address octets, padded to 16.
fn list_devices_body(udid: &str) -> Value {
    let mut addr = vec![0x10u8, 2, 0, 0];
    addr.extend_from_slice(&PEER_IP.octets());
    addr.resize(16, 0);

    let mut props = plist::Dictionary::new();
    props.insert("ConnectionType".to_string(), Value::String("Network".into()));
    props.insert("DeviceID".to_string(), Value::Integer((DEVICE_ID as i64).into()));
    props.insert(
        "NetworkAddress".to_string(),
        Value::Data(addr),
    );
    props.insert("SerialNumber".to_string(), Value::String(udid.to_string()));

    let mut device = plist::Dictionary::new();
    device.insert("DeviceID".to_string(), Value::Integer((DEVICE_ID as i64).into()));
    device.insert("MessageType".to_string(), Value::String("Attached".into()));
    device.insert("Properties".to_string(), Value::Dictionary(props));

    let mut d = plist::Dictionary::new();
    d.insert("DeviceList".to_string(), Value::Array(vec![Value::Dictionary(device)]));
    Value::Dictionary(d)
}

/// Bridge a usbmuxd Connect socket to a service port on this iPhone.
///
/// Two ways in, tried in order:
///
/// 1. **127.0.0.1 directly.** On a jailbroken/TrollStore install the app can
///    often reach its own lockdownd on plain loopback; when it can, no VPN is
///    needed at all.
/// 2. **10.7.0.1 through LocalDevVPN.** A sandboxed app gets EPERM dialling its
///    own 62078, so the loopback VPN swaps src/dst and mirrors
///    `10.7.0.1:<port>` onto the phone's own service on `<port>`.
///
/// Both are quick refusals when unavailable, so the fallback costs nothing on
/// the path that works.
async fn bridge_to_peer(mut client: TcpStream, port: u16) -> io::Result<()> {
    const DIRECT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

    // 1. 127.0.0.1 — works when the sandbox lets the app talk to its own
    //    lockdownd (jailbroken / unsandboxed installs).
    // 2. This iPhone's own LAN address — the app sandbox denies the localhost
    //    *port*, but lockdownd also listens on the Wi-Fi address, which the
    //    sandbox allows. No VPN needed.
    // 3. 10.7.0.1 — LocalDevVPN's mirror, for when 1 and 2 are both denied.
    // Order matters on iOS 16.7: lockdownd's TCP listener accepts loopback
    // connections and then resets them without a byte, so a "connected"
    // 127.0.0.1 socket is a dead end. The Wi-Fi address answers a real
    // lockdown request, so try the LAN addresses first and keep loopback as a
    // fallback for OS versions where it does work.
    // Wi-Fi first: lockdownd and its services are only on en0. The cellular
    // address accepts no connection and costs a full timeout per service,
    // which is enough to lose the short-lived StartService port.
    let mut targets: Vec<Ipv4Addr> = local_ipv4_endpoints()
        .into_iter()
        .filter(|(name, _)| !name.starts_with("pdp"))
        .map(|(_, ip)| ip)
        .collect();
    if !targets.contains(&DIRECT) {
        targets.push(DIRECT);
    }
    if !targets.contains(&PEER_IP) {
        targets.push(PEER_IP);
    }

    let mut upstream = None;
    for peer_ip in targets {
        let peer = SocketAddr::V4(SocketAddrV4::new(peer_ip, port));
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(peer)).await {
            Ok(Ok(s)) => {
                tracing::info!("fake_usbmuxd: bridged port {port} via {peer_ip}");
                upstream = Some(s);
                break;
            }
            Ok(Err(e)) => {
                tracing::debug!("fake_usbmuxd: connect {peer_ip}:{port} failed: {e}");
            }
            Err(_) => {
                tracing::debug!("fake_usbmuxd: connect {peer_ip}:{port} timed out");
            }
        }
    }

    let Some(mut upstream) = upstream else {
        tracing::error!(
            "fake_usbmuxd: no route to port {port} (tried 127.0.0.1, local LAN addresses and {PEER_IP})"
        );
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("no route to service port {port}"),
        ));
    };

    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok((a, b)) => {
            tracing::info!("fake_usbmuxd: bridge closed ({a} up, {b} down)");
        }
        Err(e) => {
            tracing::debug!("fake_usbmuxd: bridge ended: {e}");
        }
    }
    Ok(())
}

/// The iPhone's own non-loopback IPv4 addresses (Wi-Fi, cellular, hot-spot).
/// lockdownd and its services bind on these too, and the app sandbox allows
/// them where it denies the localhost port.
fn local_ipv4_endpoints() -> Vec<(String, Ipv4Addr)> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // Safety: getifaddrs writes a linked list we walk read-only and free.
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 || ifap.is_null() {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let addr = ifa.ifa_addr;
        if !addr.is_null() && unsafe { (*addr).sa_family as i32 } == libc::AF_INET {
            let sin = unsafe { &*(addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                out.push((name, ip));
            }
        }
        cur = unsafe { ifa.ifa_next };
    }
    unsafe { libc::freeifaddrs(ifap) };
    out
}
