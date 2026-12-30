//! LAN Co-op IPv4 interface discovery & UDP 24642 probe.
//! Mirrors `sdvLocalIPv4Interfaces` and `sdvProbeLocalNetwork` in `ModGarden/main.m`.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use crate::json::JsonValue;
use crate::localization::tr;

pub const STARDEW_COOP_UDP_PORT: u16 = 24642;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub kind: String,
    pub order: u8,
}

impl NetworkInterfaceInfo {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("iface".into(), JsonValue::String(self.iface.clone()));
        m.insert("ip".into(), JsonValue::String(self.ip.to_string()));
        m.insert("kind".into(), JsonValue::String(self.kind.clone()));
        m.insert("order".into(), JsonValue::Number(self.order as f64));
        JsonValue::Object(m)
    }
}

pub fn classify_interface(name: &str) -> (String, u8) {
    if name == "en0" || name.starts_with("en") || name.starts_with("wlan") || name.starts_with("eth") {
        ("Wi-Fi / LAN".to_string(), 0)
    } else if name.starts_with("utun")
        || name.starts_with("ipsec")
        || name.starts_with("ppp")
        || name.starts_with("tailscale")
        || name.starts_with("zt")
    {
        ("VPN / Tailscale / ZeroTier".to_string(), 1)
    } else if name.starts_with("pdp_ip") {
        (tr("Cellular (4G/5G)", "Di động (4G/5G)").to_string(), 3)
    } else {
        (tr("Other Network", "Mạng khác").to_string(), 2)
    }
}

#[cfg(unix)]
pub fn local_ipv4_interfaces() -> Vec<NetworkInterfaceInfo> {
    use std::ffi::{c_char, c_int, c_uint, c_void, CStr};

    #[repr(C)]
    struct IfAddrs {
        ifa_next: *mut IfAddrs,
        ifa_name: *mut c_char,
        ifa_flags: c_uint,
        ifa_addr: *mut SockAddr,
        ifa_netmask: *mut SockAddr,
        ifa_ifu: *mut c_void,
        ifa_data: *mut c_void,
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[repr(C)]
    struct SockAddr {
        sa_len: u8,
        sa_family: u8,
        sa_data: [u8; 14],
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    #[repr(C)]
    struct SockAddr {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[repr(C)]
    struct SockAddrIn {
        sin_len: u8,
        sin_family: u8,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    const AF_INET: u16 = 2;
    const IFF_UP: c_uint = 0x1;
    const IFF_LOOPBACK: c_uint = 0x8;

    extern "C" {
        fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
        fn freeifaddrs(ifa: *mut IfAddrs);
    }

    let mut list = Vec::new();
    let mut head: *mut IfAddrs = std::ptr::null_mut();
    unsafe {
        if getifaddrs(&mut head) != 0 || head.is_null() {
            return list;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                && (ifa.ifa_flags & IFF_UP) != 0
                && (ifa.ifa_flags & IFF_LOOPBACK) == 0
            {
                let family = (*ifa.ifa_addr).sa_family as u16;
                if family == AF_INET {
                    let sin = &*(ifa.ifa_addr as *const SockAddrIn);
                    let ip = Ipv4Addr::from(sin.sin_addr);
                    if !ip.is_loopback() && !ip.is_link_local() {
                        let name = if ifa.ifa_name.is_null() {
                            String::new()
                        } else {
                            CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned()
                        };
                        let (kind, order) = classify_interface(&name);
                        list.push(NetworkInterfaceInfo {
                            iface: name,
                            ip,
                            kind,
                            order,
                        });
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        freeifaddrs(head);
    }

    list.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.iface.cmp(&b.iface)));
    list
}

#[cfg(not(unix))]
pub fn local_ipv4_interfaces() -> Vec<NetworkInterfaceInfo> {
    Vec::new()
}

#[derive(Debug, Clone)]
pub struct UdpProbeResult {
    pub ready: bool,
    pub message: String,
    pub interfaces: Vec<NetworkInterfaceInfo>,
}

/// Sends a 1-byte UDP broadcast probe on Stardew Valley's LAN Co-op port `24642`.
pub fn probe_local_network(app_name: &str) -> UdpProbeResult {
    let interfaces = local_ipv4_interfaces();
    let socket = match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(s) => s,
        Err(e) => {
            return UdpProbeResult {
                ready: false,
                message: format!(
                    "{} ({e})",
                    tr(
                        "Could not open UDP socket on device.",
                        "Không mở được UDP socket trên thiết bị."
                    )
                ),
                interfaces,
            };
        }
    };
    let _ = socket.set_broadcast(true);
    let ping = [0u8; 1];
    let mut sent_ok = socket
        .send_to(
            &ping,
            SocketAddrV4::new(Ipv4Addr::BROADCAST, STARDEW_COOP_UDP_PORT),
        )
        .is_ok();
    let mut last_err = None;

    if let Some(lan) = interfaces.iter().find(|i| i.order == 0) {
        let [a, b, c, _] = lan.ip.octets();
        let sub_bc = Ipv4Addr::new(a, b, c, 255);
        match socket.send_to(&ping, SocketAddrV4::new(sub_bc, STARDEW_COOP_UDP_PORT)) {
            Ok(_) => sent_ok = true,
            Err(e) => last_err = Some(e),
        }
    }

    if sent_ok {
        UdpProbeResult {
            ready: true,
            message: tr(
                "UDP port 24642 is ready! Tap Allow if iOS prompts for Local Network access.",
                "UDP cổng 24642 đã sẵn sàng! Chọn Cho phép (Allow) nếu iOS hỏi quyền Mạng cục bộ.",
            )
            .to_string(),
            interfaces,
        }
    } else if let Some(err) = last_err {
        let code = err.raw_os_error().unwrap_or(-1);
        let msg = if matches!(code, 1 | 13 | 65 | 113) {
            format!(
                "{} {} {}",
                tr("Local Network blocked by iOS. Enable", "iOS đang chặn Mạng cục bộ. Bật"),
                app_name,
                tr(
                    "in Settings → Privacy & Security → Local Network.",
                    "trong Cài đặt → Quyền riêng tư & Bảo mật → Mạng cục bộ."
                )
            )
        } else {
            format!(
                "{} (code {code})",
                tr(
                    "UDP probe completed. Check Wi-Fi or Tailscale/ZeroTier.",
                    "Đã kiểm tra UDP. Đảm bảo đã bật Wi-Fi hoặc Tailscale/ZeroTier."
                )
            )
        };
        UdpProbeResult {
            ready: false,
            message: msg,
            interfaces,
        }
    } else {
        UdpProbeResult {
            ready: false,
            message: tr(
                "UDP probe could not reach LAN broadcast. Check Wi-Fi or VPN.",
                "Không gửi được gói tin LAN broadcast. Kiểm tra Wi-Fi hoặc VPN.",
            )
            .to_string(),
            interfaces,
        }
    }
}
