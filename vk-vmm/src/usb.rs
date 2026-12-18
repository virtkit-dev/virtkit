//! Host USB devices a guest takes over (`vk run --usb`): finding one in sysfs from what the
//! user wrote, and its usbfs node.
//!
//! A device is kept by its sysfs name (`BUS-PORT[.PORT…]`, e.g. `1-2` or `5-1.3`), which
//! names the socket it is plugged into: it survives the re-enumeration that changes the
//! device's bus address, so each boot of the guest finds the device again.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

const SYSFS: &str = "/sys/bus/usb/devices";
const DEVFS: &str = "/dev/bus/usb";
const CLASS_HUB: &str = "09";

/// What `--usb` accepts.
#[derive(Debug, PartialEq, Eq)]
enum Selector {
    /// `VID:PID`, hexadecimal.
    Id(u16, u16),
    /// `BUS-PORT[.PORT…]`: the sysfs name.
    Port(String),
    /// `BUS/ADDR`, decimal, as `lsusb` prints them.
    Address(u32, u32),
}

fn parse(selector: &str) -> Result<Selector> {
    let hex = |s: &str| {
        (s.len() == 4)
            .then(|| u16::from_str_radix(s, 16).ok())
            .flatten()
    };
    if let Some((vid, pid)) = selector.split_once(':')
        && let (Some(vid), Some(pid)) = (hex(vid), hex(pid))
    {
        return Ok(Selector::Id(vid, pid));
    }
    if let Some((bus, address)) = selector.split_once('/')
        && let (Ok(bus), Ok(address)) = (bus.parse(), address.parse())
    {
        return Ok(Selector::Address(bus, address));
    }
    if let Some((bus, ports)) = selector.split_once('-')
        && bus.parse::<u32>().is_ok()
        && !ports.is_empty()
        && ports.split('.').all(|port| port.parse::<u32>().is_ok())
    {
        return Ok(Selector::Port(selector.to_string()));
    }
    bail!(
        "--usb {selector}: expected VID:PID (as lsusb prints it, e.g. 10c4:ea60), a port path \
         BUS-PORT[.PORT…] (e.g. 1-2) or BUS/ADDR (e.g. 1/4)"
    )
}

fn attribute(device: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(device.join(name))
        .ok()
        .map(|text| text.trim().to_string())
}

/// `10c4:ea60 Silicon Labs CP2102N` for the device at `device`, as far as sysfs tells.
fn describe(device: &Path) -> String {
    let field = |name| attribute(device, name).unwrap_or_default();
    [
        format!("{}:{}", field("idVendor"), field("idProduct")),
        field("manufacturer"),
        field("product"),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" ")
}

/// The sysfs name of the one device `selector` names under `sysfs`.
fn resolve_in(sysfs: &Path, selector: &str) -> Result<String> {
    let wanted = parse(selector)?;
    let mut found = Vec::new();
    // A host without USB support has no such directory, and no device.
    let entries = std::fs::read_dir(sysfs).into_iter().flatten();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // Interfaces are `1-2:1.0`, root hubs `usb1`.
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let device = entry.path();
        let number = |name| attribute(&device, name).and_then(|text| text.parse().ok());
        let id = |name| attribute(&device, name).and_then(|t| u16::from_str_radix(&t, 16).ok());
        let matches = match &wanted {
            Selector::Id(vid, pid) => id("idVendor") == Some(*vid) && id("idProduct") == Some(*pid),
            Selector::Port(port) => *port == name,
            Selector::Address(bus, address) => {
                number("busnum") == Some(*bus) && number("devnum") == Some(*address)
            }
        };
        if matches {
            found.push((name, device));
        }
    }
    found.sort();
    match found.as_slice() {
        [] => bail!("--usb {selector}: no such USB device is plugged in"),
        [(name, device)] => {
            if attribute(device, "bDeviceClass").as_deref() == Some(CLASS_HUB) {
                bail!(
                    "--usb {selector}: {} is a hub; pass the devices behind it instead",
                    describe(device)
                );
            }
            Ok(name.clone())
        }
        several => {
            let list: Vec<String> = several
                .iter()
                .map(|(name, device)| format!("  {name}  {}", describe(device)))
                .collect();
            bail!(
                "--usb {selector}: {} devices match; name one by its port path:\n{}",
                several.len(),
                list.join("\n")
            )
        }
    }
}

/// The usbfs node of the device with sysfs name `name` under `sysfs`, below `devfs`.
fn node_in(sysfs: &Path, devfs: &Path, name: &str) -> Result<PathBuf> {
    let device = sysfs.join(name);
    let number = |attr: &str| -> Result<u32> {
        attribute(&device, attr)
            .and_then(|text| text.parse().ok())
            .with_context(|| format!("USB device {name} is not plugged in"))
    };
    Ok(devfs.join(format!("{:03}/{:03}", number("busnum")?, number("devnum")?)))
}

/// The sysfs name of the host USB device `selector` names: `VID:PID`, a port path
/// `BUS-PORT[.PORT…]` or `BUS/ADDR`. Refused unless exactly one device matches, it is not a
/// hub, and this user may open its usbfs node read-write.
pub fn resolve(selector: &str) -> Result<String> {
    let name = resolve_in(Path::new(SYSFS), selector)?;
    let node = node(&name)?;
    if let Err(e) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&node)
    {
        let device = Path::new(SYSFS).join(&name);
        let field = |attr| attribute(&device, attr).unwrap_or_default();
        bail!(
            "--usb {selector}: cannot open {} ({}): {e}\n\
             Give this user read-write access to the device, for now with\n  \
             sudo setfacl -m u:$USER:rw {}\n\
             or for good with a udev rule such as\n  \
             SUBSYSTEM==\"usb\", ATTR{{idVendor}}==\"{}\", ATTR{{idProduct}}==\"{}\", \
             OWNER=\"<user>\", MODE=\"0600\"",
            node.display(),
            describe(&device),
            node.display(),
            field("idVendor"),
            field("idProduct"),
        );
    }
    Ok(name)
}

/// Number of ports in each of the guest's two xHCI port groups, USB 1.1/2.0 and USB 3.
const PORTS: usize = 4;

/// Check that the host devices listed by sysfs name in `names` fit the guest's USB ports.
/// The display's keyboard and tablet use two USB 1.1/2.0 ports when `display` is true.
pub fn check_ports(names: &[String], display: bool) -> Result<()> {
    check_ports_in(Path::new(SYSFS), names, display)
}

fn check_ports_in(sysfs: &Path, names: &[String], display: bool) -> Result<()> {
    // Mbit/s. A device without a readable speed fails later, when the VMM opens it.
    let speed = |name: &&String| {
        attribute(&sysfs.join(name), "speed").and_then(|text| text.parse::<f64>().ok())
    };
    let usb3 = names
        .iter()
        .filter(|name| speed(name).is_some_and(|mbits| mbits >= 5000.0))
        .count();
    let usb2 = names.len() - usb3;
    if usb3 > PORTS {
        bail!("{usb3} USB 3 devices are passed to the guest, which has {PORTS} USB 3 ports");
    }
    let free = if display { PORTS - 2 } else { PORTS };
    if usb2 > free {
        let taken = if display {
            ". The display's keyboard and tablet use the other two"
        } else {
            ""
        };
        bail!(
            "{usb2} USB 1.1/2.0 devices are passed to the guest, which has {free} USB 1.1/2.0 \
             ports for host devices{taken}"
        );
    }
    Ok(())
}

/// The usbfs node (`/dev/bus/usb/BBB/DDD`) of the device with sysfs name `name`, where it
/// is now: the address changes when the device is plugged in again.
pub fn node(name: &str) -> Result<PathBuf> {
    node_in(Path::new(SYSFS), Path::new(DEVFS), name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sysfs tree with a hub at 1-1, a serial dongle at 1-2 and two equal ones behind
    /// the hub.
    fn sysfs(test: &str) -> vk_testtmp::Scratch {
        let dir = vk_testtmp::Scratch::dir(format!("usb-sysfs-{test}"));
        let device = |name: &str, fields: &[(&str, &str)]| {
            let path = dir.join(name);
            std::fs::create_dir_all(&path).unwrap();
            for (attr, value) in fields {
                std::fs::write(path.join(attr), format!("{value}\n")).unwrap();
            }
        };
        let dongle = |devnum| {
            vec![
                ("idVendor", "10c4"),
                ("idProduct", "ea60"),
                ("bDeviceClass", "00"),
                ("busnum", "1"),
                ("devnum", devnum),
                ("product", "Sonoff Zigbee 3.0 USB Dongle Plus V2"),
            ]
        };
        device(
            "usb1",
            &[
                ("idVendor", "1d6b"),
                ("idProduct", "0002"),
                ("bDeviceClass", "09"),
            ],
        );
        device(
            "1-1",
            &[
                ("idVendor", "17ef"),
                ("idProduct", "3080"),
                ("bDeviceClass", "09"),
                ("busnum", "1"),
                ("devnum", "2"),
            ],
        );
        device("1-2", &dongle("4"));
        device("1-2:1.0", &[]);
        device(
            "1-1.3",
            &[
                ("idVendor", "0403"),
                ("idProduct", "6001"),
                ("bDeviceClass", "00"),
                ("busnum", "1"),
                ("devnum", "17"),
            ],
        );
        dir
    }

    #[test]
    fn host_devices_must_fit_the_guests_ports() {
        let dir = vk_testtmp::Scratch::dir("usb-ports");
        let plug = |bus: u32, speed: &str, count: usize| -> Vec<String> {
            (1..=count)
                .map(|port| {
                    let name = format!("{bus}-{port}");
                    std::fs::create_dir_all(dir.join(&name)).unwrap();
                    std::fs::write(dir.join(&name).join("speed"), format!("{speed}\n")).unwrap();
                    name
                })
                .collect()
        };
        let (usb2, usb3) = (plug(1, "480", 5), plug(2, "10000", 5));
        let check = |usb2: &[String], usb3: &[String], display| {
            check_ports_in(&dir, &[usb2, usb3].concat(), display).map_err(|e| e.to_string())
        };
        check(&usb2[..4], &usb3[..4], false).unwrap();
        check(&usb2[..2], &usb3[..4], true).unwrap();
        let err = check(&usb2, &[], false).unwrap_err();
        assert!(err.contains("has 4 USB 1.1/2.0 ports"), "{err}");
        let err = check(&usb2[..3], &[], true).unwrap_err();
        assert!(err.contains("keyboard and tablet"), "{err}");
        let err = check(&[], &usb3, true).unwrap_err();
        assert!(err.contains("5 USB 3 devices"), "{err}");
    }

    #[test]
    fn selectors_parse_as_id_port_or_address() {
        assert_eq!(parse("10c4:EA60").unwrap(), Selector::Id(0x10c4, 0xea60));
        assert_eq!(parse("1-2").unwrap(), Selector::Port("1-2".into()));
        assert_eq!(parse("5-1.3.2").unwrap(), Selector::Port("5-1.3.2".into()));
        assert_eq!(parse("1/4").unwrap(), Selector::Address(1, 4));
        assert_eq!(parse("001/004").unwrap(), Selector::Address(1, 4));
        for bad in [
            "", "10c4", "10c4:ea6", "usb1", "1-", "1-a", "1-2:1.0", "x/4",
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(err.contains("expected VID:PID"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_device_is_found_by_id_port_or_address() {
        let dir = sysfs("found");
        for selector in ["10c4:ea60", "1-2", "1/4"] {
            assert_eq!(resolve_in(&dir, selector).unwrap(), "1-2", "{selector}");
        }
        assert_eq!(resolve_in(&dir, "0403:6001").unwrap(), "1-1.3");
        let node = node_in(&dir, Path::new("/dev/bus/usb"), "1-1.3").unwrap();
        assert_eq!(node, Path::new("/dev/bus/usb/001/017"));
    }

    #[test]
    fn a_missing_device_a_hub_and_an_ambiguous_id_are_refused() {
        let dir = sysfs("refused");
        let err = |selector| resolve_in(&dir, selector).unwrap_err().to_string();
        assert!(err("dead:beef").contains("no such USB device"));
        assert!(err("9-9").contains("no such USB device"));
        assert!(err("17ef:3080").contains("is a hub"));
        // Root hubs are never candidates.
        assert!(err("1d6b:0002").contains("no such USB device"));
        assert!(
            node_in(&dir, Path::new("/dev"), "9-9")
                .unwrap_err()
                .to_string()
                .contains("not plugged in")
        );

        // A second dongle of the same model.
        let twin = &dir.join("1-1.4");
        std::fs::create_dir_all(twin).unwrap();
        for (attr, value) in [("idVendor", "10c4"), ("idProduct", "ea60"), ("busnum", "1")] {
            std::fs::write(twin.join(attr), value).unwrap();
        }
        let ambiguous = err("10c4:ea60");
        assert!(ambiguous.contains("2 devices match"), "{ambiguous}");
        assert!(ambiguous.contains("  1-1.4  10c4:ea60"), "{ambiguous}");
        assert!(ambiguous.contains("  1-2  10c4:ea60 Sonoff"), "{ambiguous}");
        assert_eq!(resolve_in(&dir, "1-1.4").unwrap(), "1-1.4");
    }
}
