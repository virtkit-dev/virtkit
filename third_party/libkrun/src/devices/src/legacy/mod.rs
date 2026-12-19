// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod acpi_pm;
pub mod aia;
pub mod gic;
#[cfg(target_os = "macos")]
mod gicv3;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod gsi;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvfgicv3;
#[cfg(target_arch = "x86_64")]
mod i8042;
#[cfg(target_arch = "x86_64")]
mod ioapic;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod ioapic_kvm;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod ioapic_whp;
mod irqchip;
#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
mod kvmaia;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod kvmgicv2;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod kvmgicv3;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kvmioapic;
#[cfg(target_arch = "aarch64")]
mod rtc_pl031;
#[cfg(target_os = "macos")]
mod vcpu;
#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
use x86_64::cmos;
#[cfg(target_arch = "x86_64")]
use x86_64::serial;
#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
use aarch64::gpio;
#[cfg(target_arch = "aarch64")]
use aarch64::serial;
#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "riscv64")]
use riscv64::serial;

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use self::acpi_pm::{AcpiPm, AcpiPmState};
#[cfg(target_arch = "x86_64")]
pub use self::cmos::{Cmos, CmosState};
#[cfg(target_os = "macos")]
pub use self::gicv3::GicV3;
#[cfg(target_arch = "aarch64")]
pub use self::gpio::Gpio;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use self::gsi::GsiRoutes;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use self::hvfgicv3::HvfGicV3;
#[cfg(target_arch = "x86_64")]
pub use self::i8042::{Error as I8042DeviceError, I8042Device, I8042State};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use self::ioapic_kvm::IoApic;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub use self::ioapic_whp::WhpIoapic;
#[cfg(any(test, feature = "test_utils"))]
pub use self::irqchip::test_utils::DummyIrqChip;
pub use self::irqchip::{IrqChip, IrqChipDevice, IrqChipT};
#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
pub use self::kvmaia::KvmAia;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use self::kvmgicv2::KvmGicV2;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use self::kvmgicv3::KvmGicV3;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use self::kvmioapic::KvmIoapic;
#[cfg(target_arch = "aarch64")]
pub use self::rtc_pl031::RTC;
pub use self::serial::Serial;
#[cfg(target_arch = "x86_64")]
pub use self::serial::SerialState;
#[cfg(target_os = "macos")]
pub use self::vcpu::VcpuList;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use self::x86_64::flash::{Flash, FlashMode, FlashState};
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "uefi-vars"))]
pub use self::x86_64::fw_cfg::{FW_CFG_PORT, FW_CFG_PORT_LEN, FwCfg};
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use self::x86_64::pvbios::{
    BiosDisk, BootTarget, CDROM_DRIVE, IsoImage, PVBIOS_PORT, PVBIOS_PORT_LEN, PvBios,
};
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use self::x86_64::pvpanic::PvPanic;
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "tpm"))]
pub use self::x86_64::tpm::{TPM_CRB_SIZE, TpmCrb, TpmState};
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "uefi-vars"))]
pub use self::x86_64::uefi_vars::{UEFI_VARS_SIZE, UefiVars, UefiVarsState};
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use self::x86_64::vga::{VGA_PORT, VGA_PORT_LEN, VgaRegisters};

// Cannot use multiple types as bounds for a trait object, so we define our own trait
// which is a composition of the desired bounds. In this case, io::Read and AsRawFd.
// Run `rustc --explain E0225` for more details.
/// Trait that composes the `std::io::Read` and `std::os::unix::io::AsRawFd` traits.
#[cfg(unix)]
pub trait ReadableFd: std::io::Read + std::os::fd::AsRawFd {}
#[cfg(unix)]
impl ReadableFd for std::fs::File {}

#[cfg(windows)]
pub trait ReadableFd: std::io::Read + utils::windows::AsRawFd {}
#[cfg(windows)]
impl ReadableFd for std::fs::File {}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct GicV3 {}

#[cfg(target_os = "linux")]
impl GicV3 {
    pub fn set_irq(&self, _irq: u32) {}
}
