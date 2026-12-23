//! Disk image formats `vk` reads and writes in-process: qcow2 and the `.vk_ro_img` lazy view
//! over a chunk cache, ext4 (writer and reader), GPT, ISO 9660, VMDK, and the cpio
//! initramfs.

pub mod cpio;
pub mod diskimg;
pub mod ext4;
pub mod ext4_read;
pub mod gpt;
pub mod initramfs;
pub mod iso9660;
pub mod isoread;
pub mod qcow2;
pub mod vk_ro_img;
pub mod vmdk;

#[cfg(test)]
use vk_testtmp as testtmp;
