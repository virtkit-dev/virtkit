//! Read individual boot files from an ISO 9660 image in process, without mounting it or
//! booting a helper. [`crate::iso9660`] writes images.
//!
//! Prefer Rock Ridge names and fall back to ISO 9660 names. Ignore ASCII case because boot
//! menus may spell uppercase ISO names in either case. Treat the image as untrusted and
//! check offsets and lengths before reading.

use std::fs::File;
use std::os::unix::fs::FileExt;

use anyhow::{Context, Result, bail};

const SECTOR: u64 = 2048;

/// Start at this sector and scan up to `MAX_DESCRIPTORS` for the primary volume descriptor.
const FIRST_DESCRIPTOR: u64 = 16;
const MAX_DESCRIPTORS: u64 = 64;

/// The largest directory read: tens of thousands of entries.
const MAX_DIRECTORY: u64 = 16 << 20;

/// An ISO 9660 image open for reading.
pub struct IsoImage {
    file: File,
    len: u64,
    root: Extent,
}

/// Where a file or directory lies in the image.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Extent {
    sector: u32,
    len: u32,
}

/// A directory entry.
struct Record {
    extent: Extent,
    directory: bool,
    /// The file goes on in the next record (4 GiB and more).
    continued: bool,
    name: Vec<u8>,
}

/// The little-endian half of a both-endian number at `at`.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Parse one complete directory record from `bytes`.
fn record(bytes: &[u8]) -> Option<Record> {
    let extent = Extent {
        sector: u32_at(bytes, 2)?,
        len: u32_at(bytes, 10)?,
    };
    let flags = *bytes.get(25)?;
    let id_len = usize::from(*bytes.get(32)?);
    let id = bytes.get(33..33 + id_len)?;
    // Padded so that the system-use area starts at an even offset.
    let system_use = 33 + id_len + usize::from(id_len % 2 == 0);
    Some(Record {
        extent,
        directory: flags & 0x02 != 0,
        continued: flags & 0x80 != 0,
        name: rock_ridge_name(bytes.get(system_use..).unwrap_or_default())
            .unwrap_or_else(|| iso_name(id)),
    })
}

/// Join Rock Ridge `NM` entries only if the entire name fits in this record's system-use area.
fn rock_ridge_name(mut area: &[u8]) -> Option<Vec<u8>> {
    let mut name = None::<Vec<u8>>;
    while let [a, b, len, _, ..] = *area {
        let len = usize::from(len);
        let entry = area.get(..len).filter(|_| len >= 4)?;
        if [a, b] == *b"NM" {
            let flags = *entry.get(4)?;
            name.get_or_insert_default()
                .extend_from_slice(entry.get(5..)?);
            // The last part of the name.
            if flags & 1 == 0 {
                return name;
            }
        }
        area = &area[len..];
    }
    None
}

/// An ISO 9660 identifier without its version (`;1`) and the dot of an empty extension.
fn iso_name(id: &[u8]) -> Vec<u8> {
    let name = id.split(|&b| b == b';').next().unwrap_or_default();
    name.strip_suffix(b".").unwrap_or(name).to_vec()
}

impl IsoImage {
    /// Open `file` as an ISO 9660 image. Reject other formats.
    pub fn open(file: File) -> Result<IsoImage> {
        let len = file.metadata().context("the image's size")?.len();
        let mut image = IsoImage {
            file,
            len,
            root: Extent { sector: 0, len: 0 },
        };
        for n in 0..MAX_DESCRIPTORS {
            let Ok(descriptor) = image.bytes((FIRST_DESCRIPTOR + n) * SECTOR, SECTOR) else {
                break;
            };
            if descriptor.get(1..6) != Some(b"CD001") || descriptor[0] == 255 {
                break;
            }
            if descriptor[0] == 1 {
                image.root = descriptor
                    .get(156..190)
                    .and_then(record)
                    .context("a damaged ISO 9660 volume descriptor")?
                    .extent;
                return Ok(image);
            }
        }
        bail!("not an ISO 9660 image");
    }

    /// The image's size in bytes.
    pub fn size(&self) -> u64 {
        self.len
    }

    /// Read `len` bytes at `offset`, checking that the range fits in the image.
    fn bytes(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if offset.checked_add(len).is_none_or(|end| end > self.len) {
            bail!("the ISO 9660 image is truncated");
        }
        let mut bytes = vec![0; usize::try_from(len)?];
        self.file
            .read_exact_at(&mut bytes, offset)
            .context("reading the ISO 9660 image")?;
        Ok(bytes)
    }

    /// Look up `name` in directory `dir`, returning `None` if absent.
    fn find(&self, dir: Extent, name: &str) -> Result<Option<Record>> {
        let len = u64::from(dir.len);
        if len > MAX_DIRECTORY {
            bail!("the ISO 9660 image has a directory of {len} bytes");
        }
        let bytes = self.bytes(u64::from(dir.sector) * SECTOR, len)?;
        // No record crosses a sector; zeros fill the rest of one.
        for sector in bytes.chunks(SECTOR as usize) {
            let mut rest = sector;
            while let Some(&len) = rest.first().filter(|&&len| len != 0) {
                let found = rest
                    .get(..usize::from(len))
                    .and_then(record)
                    .context("a damaged ISO 9660 directory")?;
                if found.name.eq_ignore_ascii_case(name.as_bytes()) {
                    return Ok(Some(found));
                }
                rest = &rest[usize::from(len)..];
            }
        }
        Ok(None)
    }

    /// Read `path` (for example `/isolinux/isolinux.cfg`). Return `None` for a missing file and
    /// an error for a multi-extent file or one larger than `max` bytes.
    pub fn read(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>> {
        let mut at = Record {
            extent: self.root,
            directory: true,
            continued: false,
            name: Vec::new(),
        };
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if !at.directory {
                return Ok(None);
            }
            let Some(found) = self.find(at.extent, part)? else {
                return Ok(None);
            };
            at = found;
        }
        if at.directory {
            return Ok(None);
        }
        let len = u64::from(at.extent.len);
        if at.continued || len > max {
            bail!("{path} in the ISO 9660 image is larger than {max} bytes");
        }
        self.bytes(u64::from(at.extent.sector) * SECTOR, len)
            .with_context(|| format!("{path} in the ISO 9660 image"))
            .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iso9660::{BootSpec, write_iso};

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = crate::testtmp::root().join(format!("vk-isoread-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_file_is_read_by_its_rock_ridge_name_in_any_case() {
        let dir = scratch("read");
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("install.amd/gtk")).unwrap();
        std::fs::write(tree.join("install.amd/vmlinuz"), vec![7u8; 5000]).unwrap();
        std::fs::write(tree.join("install.amd/a-rather-long.name.cfg"), "long").unwrap();
        // More entries than one sector of the directory holds.
        for n in 0..100 {
            std::fs::write(tree.join(format!("file-{n:03}.txt")), format!("{n}")).unwrap();
        }
        let iso = dir.join("out.iso");
        write_iso(&tree, &iso, "VK_TEST", &BootSpec::default()).unwrap();
        let image = IsoImage::open(File::open(&iso).unwrap()).unwrap();
        assert_eq!(image.size(), std::fs::metadata(&iso).unwrap().len());
        let read = |path: &str| image.read(path, 1 << 20).unwrap();
        assert_eq!(read("/install.amd/vmlinuz"), Some(vec![7u8; 5000]));
        assert_eq!(read("INSTALL.AMD/VMLINUZ"), Some(vec![7u8; 5000]));
        assert_eq!(
            read("/install.amd/a-rather-long.name.cfg"),
            Some(b"long".to_vec())
        );
        assert_eq!(read("/file-099.txt"), Some(b"99".to_vec()));
        for absent in ["/nope", "/install.amd", "/file-001.txt/x", "/"] {
            assert_eq!(read(absent), None, "{absent}");
        }
        let err = image.read("/install.amd/vmlinuz", 4999).unwrap_err();
        assert!(err.to_string().contains("larger than 4999"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_iso_name_loses_its_version_and_empty_extension() {
        assert_eq!(iso_name(b"VMLINUZ.;1"), b"VMLINUZ");
        assert_eq!(iso_name(b"MENU.CFG;1"), b"MENU.CFG");
        assert_eq!(iso_name(b"INSTALL.AMD"), b"INSTALL.AMD");
        // A name split over two entries, and one whose second part is elsewhere.
        assert_eq!(
            rock_ridge_name(b"NM\x07\x01\x01abNM\x06\x01\x00c").as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(rock_ridge_name(b"NM\x07\x01\x01ab"), None);
        assert_eq!(rock_ridge_name(b"NM\x00\x01"), None);
    }

    #[test]
    fn a_damaged_image_is_an_error() {
        let dir = scratch("damaged");
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("file"), vec![1u8; 9000]).unwrap();
        let iso = dir.join("out.iso");
        write_iso(&tree, &iso, "VK_TEST", &BootSpec::default()).unwrap();
        let bytes = std::fs::read(&iso).unwrap();
        let open = |bytes: &[u8]| {
            std::fs::write(&iso, bytes).unwrap();
            IsoImage::open(File::open(&iso).unwrap())
        };
        assert!(open(b"short").is_err());
        assert!(open(&vec![0; 40 * 2048]).is_err());
        // The file's data is cut off; its directory entry is not.
        let cut = open(&bytes[..bytes.len() - 4096]).unwrap();
        let err = cut.read("/file", 1 << 20).unwrap_err();
        assert!(format!("{err:#}").contains("truncated"), "{err:#}");
        // A root directory past the end of the image.
        let mut lost = bytes.clone();
        lost[16 * 2048 + 156 + 2..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(open(&lost).unwrap().read("/file", 1 << 20).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
