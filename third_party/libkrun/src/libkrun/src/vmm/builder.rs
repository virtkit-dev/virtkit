// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enables pre-boot setup, instantiation and booting of a Firecracker VMM.

use crossbeam_channel::Sender;
#[cfg(target_os = "macos")]
use crossbeam_channel::unbounded;
use kernel::cmdline::Cmdline;
#[cfg(target_os = "macos")]
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::fs::File;
#[cfg(not(target_os = "windows"))]
use std::io::Read;
use std::io::{self, IsTerminal};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, FromRawFd};
#[cfg(windows)]
use std::os::windows::io::AsHandle;
#[cfg(windows)]
use std::os::windows::io::BorrowedHandle;
use std::sync::atomic::{AtomicBool, AtomicI32};
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

use super::{Error, Vmm};

#[cfg(target_arch = "x86_64")]
use crate::vmm::device_manager::legacy::PortIODeviceManager;
use crate::vmm::device_manager::mmio::MMIODeviceManager;
use crate::vmm::resources::VmResources;
#[cfg(not(target_os = "windows"))]
use crate::vmm::vmm_config::external_kernel::{ExternalKernel, KernelFormat};
#[cfg(target_arch = "x86_64")]
use devices::legacy::Cmos;
#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
use devices::legacy::KvmAia;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use devices::legacy::KvmIoapic;
use devices::legacy::Serial;
#[cfg(target_os = "macos")]
use devices::legacy::VcpuList;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
use devices::legacy::WhpIoapic;
#[cfg(target_os = "macos")]
use devices::legacy::{GicV3, HvfGicV3};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use devices::legacy::{IoApic, IrqChipT};
use devices::legacy::{IrqChip, IrqChipDevice};
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
use devices::legacy::{KvmGicV2, KvmGicV3};
use devices::virtio::{MmioTransport, VirtioDevice};

#[cfg(feature = "tee")]
use kbs_types::Tee;

use crate::vmm::device_manager;
#[cfg(feature = "tdx")]
use crate::vmm::linux::tee::tdshim::{self, TdShim};
use crate::vmm::terminal::{term_restore_mode, term_set_raw_mode};
#[cfg(feature = "tdx")]
use crate::vmm::vmm_config::firmware::TeeFirmwareType;
use crate::vmm::vmm_config::kernel_cmdline::DEFAULT_KERNEL_CMDLINE;
#[cfg(target_os = "linux")]
use crate::vmm::vstate::KvmContext;
#[cfg(all(target_os = "linux", feature = "tee"))]
use crate::vmm::vstate::MeasuredRegion;
use crate::vmm::vstate::{Error as VstateError, Vcpu, VcpuConfig, Vm};
use arch::{ArchMemoryInfo, InitrdConfig};
use device_manager::shm::ShmManager;
#[cfg(not(target_os = "windows"))]
use flate2::read::GzDecoder;
#[cfg(feature = "amd-sev")]
use kvm_bindings::KVM_MAX_CPUID_ENTRIES;
#[cfg(target_arch = "x86_64")]
#[cfg(not(target_os = "windows"))]
use linux_loader::loader::{self, KernelLoader};
use polly::event_manager::{Error as EventManagerError, EventManager};
use utils::eventfd::EventFd;
use utils::worker_message::WorkerMessage;
use vm_memory::Bytes;
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
use vm_memory::FileOffset;
#[cfg(feature = "tdx")]
use vm_memory::GuestMemoryRegion;
#[cfg(all(
    target_arch = "x86_64",
    not(feature = "tee"),
    not(target_os = "windows")
))]
use vm_memory::GuestRegionMmap;
#[cfg(all(
    target_arch = "x86_64",
    not(feature = "tee"),
    not(target_os = "windows")
))]
use vm_memory::mmap::MmapRegion;
use vm_memory::{Address, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

/// Errors associated with starting the instance.
#[derive(Debug)]
#[allow(unused)]
pub enum StartMicrovmError {
    /// Unable to attach block device to Vmm.
    AttachBlockDevice(io::Error),
    #[cfg(target_os = "macos")]
    /// Failed to create HVF in-kernel IrqChip.
    CreateHvfIrqChip(hvf::Error),
    #[cfg(target_os = "linux")]
    /// Failed to create KVM in-kernel IrqChip.
    CreateKvmIrqChip(kvm_ioctls::Error),
    /// Failed to create a `RateLimiter` object.
    CreateRateLimiter(io::Error),
    /// Failed to duplicate a borrowed serial console handle.
    #[cfg(target_os = "windows")]
    DuplicateSerialHandle(io::Error),
    /// Cannot open the file containing the kernel code.
    ElfOpenKernel(io::Error),
    /// Cannot load the kernel into the VM.
    #[cfg(not(target_os = "windows"))]
    ElfLoadKernel(linux_loader::loader::Error),
    /// The firmware can't be loaded into the provided memory address.
    FirmwareInvalidAddress(vm_memory::GuestMemoryError),
    /// Cannot read firmware contents from file.
    FirmwareRead(io::Error),
    /// Cannot set up the UEFI variable store flash from its file (local patch).
    UefiVars(io::Error),
    /// Cannot start the guest's TPM (local patch).
    Tpm(io::Error),
    /// Memory regions are overlapping or mmap fails.
    GuestMemoryMmap(String),
    /// The BZIP2 decoder couldn't decompress the kernel.
    ImageBz2Decoder(io::Error),
    /// Cannot find compressed kernel in file.
    ImageBz2Invalid,
    /// Cannot load the kernel from the uncompressed ELF data.
    #[cfg(not(target_os = "windows"))]
    ImageBz2LoadKernel(linux_loader::loader::Error),
    /// Cannot open the file containing the kernel code.
    ImageBz2OpenKernel(io::Error),
    /// The GZIP decoder couldn't decompress the kernel.
    ImageGzDecoder(io::Error),
    /// Cannot find compressed kernel in file.
    ImageGzInvalid,
    /// Cannot load the kernel from the uncompressed ELF data.
    #[cfg(not(target_os = "windows"))]
    ImageGzLoadKernel(linux_loader::loader::Error),
    /// Cannot open the file containing the kernel code.
    ImageGzOpenKernel(io::Error),
    /// The ZSTD decoder couldn't decompress the kernel.
    ImageZstdDecoder(io::Error),
    /// Cannot find compressed kernel in file.
    ImageZstdInvalid,
    /// Cannot load the kernel from the uncompressed ELF data.
    #[cfg(not(target_os = "windows"))]
    ImageZstdLoadKernel(linux_loader::loader::Error),
    /// Cannot open the file containing the kernel code.
    ImageZstdOpenKernel(io::Error),
    /// Cannot load initrd due to an invalid memory configuration.
    InitrdLoad,
    /// Cannot load initrd due to an invalid image.
    InitrdRead(io::Error),
    /// Internal error encountered while starting a microVM.
    Internal(Error),
    /// Cannot inject the kernel into the guest memory due to a problem with the bundle.
    InvalidKernelBundle(vm_memory::mmap::MmapRegionError),
    /// The kernel command line is invalid.
    KernelCmdline(String),
    /// The kernel doesn't fit into the microVM memory.
    KernelDoesNotFit(u64, usize),
    /// The supplied kernel format is not supported.
    KernelFormatUnsupported,
    /// Cannot load command line string.
    LoadCommandline(kernel::cmdline::Error),
    /// The start command was issued more than once.
    MicroVMAlreadyRunning,
    /// Cannot start the VM because the kernel was not configured.
    MissingKernelConfig,
    /// Cannot start the VM because the size of the guest memory  was not specified.
    MissingMemSizeConfig,
    /// The net device configuration is missing the tap device.
    NetDeviceNotConfigured,
    /// Cannot open the block device backing file.
    OpenBlockDevice(io::Error),
    /// Cannot open console output file.
    OpenConsoleFile(io::Error),
    /// The GZIP decoder couldn't decompress the kernel.
    PeGzDecoder(io::Error),
    /// Cannot open the file containing the kernel code.
    PeGzOpenKernel(io::Error),
    /// Cannot find compressed kernel in file.
    PeGzInvalid,
    /// Cannot open the file containing the kernel code.
    RawOpenKernel(io::Error),
    /// Cannot attach a device via the device manager.
    AttachDevice(String),
    /// Cannot initialize a MMIO Balloon device or add a device to the MMIO Bus.
    RegisterBalloonDevice(device_manager::mmio::Error),
    /// Cannot initialize a MMIO Block Device or add a device to the MMIO Bus.
    RegisterBlockDevice(device_manager::mmio::Error),
    /// Cannot register an EventHandler.
    RegisterEvent(EventManagerError),
    /// Cannot initialize a MMIO Fs Device or add ad device to the MMIO Bus.
    #[cfg_attr(feature = "aws-nitro", allow(unused))]
    RegisterFsDevice(device_manager::mmio::Error),
    // Cannot initialize a MMIO Fs Device or add ad device to the MMIO Bus.
    RegisterConsoleDevice(device_manager::mmio::Error),
    /// Cannot register SIGWINCH event file descriptor.
    #[cfg(target_os = "linux")]
    RegisterFsSigwinch(vmm_sys_util::errno::Error),
    /// Cannot initialize a MMIO Gpu device or add a device to the MMIO Bus.
    RegisterGpuDevice(device_manager::mmio::Error),
    /// Cannot initialize a MMIO Input device or add a device to the MMIO Bus.
    RegisterInputDevice(device_manager::mmio::Error),
    /// Cannot initialize a MMIO Network Device or add a device to the MMIO Bus.
    RegisterNetDevice(device_manager::mmio::Error),
    /// Cannot initialize a MMIO Rng device or add a device to the MMIO Bus.
    RegisterRngDevice(device_manager::mmio::Error),
    /// Cannot initialize a vhost-user device or add a device to the MMIO Bus.
    RegisterVhostUserDevice(device_manager::mmio::Error),
    /// Cannot initialize a MMIO Vsock Device or add a device to the MMIO Bus.
    RegisterVsockDevice(device_manager::mmio::Error),
    /// Cannot register the PCI root or a virtio PCI function.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    RegisterPciDevice(device_manager::pci::Error),
    /// PCI devices require ACPI discovery.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    PciRequiresAcpi,
    /// virtio-pci MSI-X and the split irqchip's userspace IOAPIC cannot share KVM's GSI routing
    /// table: KVM rejects the in-kernel irqchip entries `GsiRoutes` commits under a split irqchip,
    /// and the IOAPIC's own full-table commits would drop the MSI-X routes.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    PciRequiresKernelIrqchip,
    /// The GPU's shared-memory region cannot be exposed over virtio-pci yet.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "gpu"))]
    PciSharedMemoryNotSupported,
    /// Cannot attest the VM in the Secure Virtualization context.
    SecureVirtAttest(VstateError),
    /// Cannot initialize the Secure Virtualization backend.
    SecureVirtPrepare(VstateError),
    /// Error configuring an SHM region.
    ShmConfig(device_manager::shm::Error),
    /// Error creating an SHM region.
    ShmCreate(device_manager::shm::Error),
    /// Error obtaining the host address of an SHM region.
    #[cfg_attr(feature = "aws-nitro", allow(unused))]
    ShmHostAddr(vm_memory::GuestMemoryError),
    /// Error in TD-Shim firmware handling.
    #[cfg(feature = "tdx")]
    TdShimError(String),
    /// The TEE specified is not supported.
    InvalidTee,
    /// Cannot bring the VM to the snapshot it starts from (local patch).
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
    Restore(String),
}

/// It's convenient to automatically convert `kernel::cmdline::Error`s
/// to `StartMicrovmError`s.
impl std::convert::From<kernel::cmdline::Error> for StartMicrovmError {
    fn from(e: kernel::cmdline::Error) -> StartMicrovmError {
        StartMicrovmError::KernelCmdline(e.to_string())
    }
}

impl Display for StartMicrovmError {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        use self::StartMicrovmError::*;
        match *self {
            AttachBlockDevice(ref err) => {
                write!(f, "Unable to attach block device to Vmm. Error: {err}")
            }
            #[cfg(target_os = "macos")]
            CreateHvfIrqChip(ref err) => {
                write!(f, "Cannot create HVF in-kernel IrqChip: {err}")
            }
            #[cfg(target_os = "linux")]
            CreateKvmIrqChip(ref err) => {
                write!(f, "Cannot create KVM in-kernel IrqChip: {err}")
            }
            CreateRateLimiter(ref err) => write!(f, "Cannot create RateLimiter: {err}"),
            #[cfg(target_os = "windows")]
            DuplicateSerialHandle(ref err) => {
                write!(f, "Cannot duplicate serial console handle: {err}")
            }
            ElfOpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code: {err}")
            }
            #[cfg(not(target_os = "windows"))]
            ElfLoadKernel(ref err) => {
                write!(f, "Cannot load the kernel into the VM: {err}")
            }
            FirmwareInvalidAddress(ref err) => {
                write!(
                    f,
                    "The firmware can't be loaded into the guest memory: {err}"
                )
            }
            FirmwareRead(ref err) => {
                write!(f, "Cannot read firmware contents from file: {err}")
            }
            UefiVars(ref err) => {
                write!(f, "Cannot set up the UEFI variable store flash: {err}")
            }
            Tpm(ref err) => write!(f, "Cannot start the guest's TPM: {err}"),
            GuestMemoryMmap(ref err) => {
                // Remove imbricated quotes from error message.
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");
                write!(f, "Invalid Memory Configuration: {err_msg}")
            }
            ImageBz2Decoder(ref err) => {
                write!(f, "The BZIP2 decoder couldn't decompress the kernel. {err}")
            }
            ImageBz2Invalid => {
                write!(f, "Cannot find compressed kernel in file.")
            }
            #[cfg(not(target_os = "windows"))]
            ImageBz2LoadKernel(ref err) => {
                write!(
                    f,
                    "Cannot load the kernel from the uncompressed ELF data. {err}"
                )
            }
            ImageBz2OpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code. {err}")
            }
            ImageGzDecoder(ref err) => {
                write!(f, "The GZIP decoder couldn't decompress the kernel. {err}")
            }
            ImageGzInvalid => {
                write!(f, "Cannot find compressed kernel in file.")
            }
            #[cfg(not(target_os = "windows"))]
            ImageGzLoadKernel(ref err) => {
                write!(
                    f,
                    "Cannot load the kernel from the uncompressed ELF data. {err}"
                )
            }
            ImageGzOpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code. {err}")
            }
            ImageZstdDecoder(ref err) => {
                write!(f, "The ZSTD decoder couldn't decompress the kernel. {err}")
            }
            ImageZstdInvalid => {
                write!(f, "Cannot find compressed kernel in file.")
            }
            #[cfg(not(target_os = "windows"))]
            ImageZstdLoadKernel(ref err) => {
                write!(
                    f,
                    "Cannot load the kernel from the uncompressed ELF data. {err}"
                )
            }
            ImageZstdOpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code. {err}")
            }
            InitrdLoad => write!(
                f,
                "Cannot load initrd due to an invalid memory configuration."
            ),
            InitrdRead(ref err) => write!(f, "Cannot load initrd due to an invalid image: {err}"),
            Internal(ref err) => write!(f, "Internal error while starting microVM: {err:?}"),
            InvalidKernelBundle(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot inject the kernel into the guest memory due to a problem with the \
                     bundle. {err_msg}"
                )
            }
            KernelCmdline(ref err) => write!(f, "Invalid kernel command line: {err}"),
            KernelDoesNotFit(load_addr, size) => write!(
                f,
                "The kernel doesn't fit in the microVM memory (load_addr={load_addr}, size={size})"
            ),
            KernelFormatUnsupported => {
                write!(f, "The supplied kernel format is not supported.")
            }
            LoadCommandline(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(f, "Cannot load command line string. {err_msg}")
            }
            MicroVMAlreadyRunning => write!(f, "Microvm already running."),
            MissingKernelConfig => write!(f, "Cannot start microvm without kernel configuration."),
            MissingMemSizeConfig => {
                write!(f, "Cannot start microvm without guest mem_size config.")
            }
            NetDeviceNotConfigured => {
                write!(f, "The net device configuration is missing the tap device.")
            }
            OpenBlockDevice(ref err) => {
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");

                write!(f, "Cannot open the block device backing file. {err_msg}")
            }
            OpenConsoleFile(ref err) => {
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");

                write!(f, "Cannot open the console output file. {err_msg}")
            }
            PeGzDecoder(ref err) => {
                write!(f, "The GZIP decoder couldn't decompress the kernel. {err}")
            }
            PeGzOpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code. {err}")
            }
            PeGzInvalid => {
                write!(f, "Cannot find compressed kernel in file.")
            }
            RawOpenKernel(ref err) => {
                write!(f, "Cannot open the file containing the kernel code: {err}")
            }
            AttachDevice(ref err) => write!(f, "Cannot attach device: {err}"),
            RegisterBalloonDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a MMIO Balloon Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterBlockDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a MMIO Block Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterEvent(ref err) => write!(f, "Cannot register EventHandler. {err:?}"),
            RegisterFsDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot initialize a MMIO Fs Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterConsoleDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot initialize a MMIO Console Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            #[cfg(target_os = "linux")]
            RegisterFsSigwinch(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot register SIGWINCH file descriptor for Fs Device. {err_msg}"
                )
            }
            RegisterGpuDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a MMIO Gpu Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterInputDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a MMIO Input Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterNetDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot initialize a MMIO Network Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterRngDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a MMIO Rng Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterVhostUserDevice(ref err) => {
                let mut err_msg = err.to_string();
                err_msg = err_msg.replace('\"', "");
                write!(
                    f,
                    "Cannot initialize a vhost-user device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            RegisterVsockDevice(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot initialize a MMIO Vsock Device or add a device to the MMIO Bus. {err_msg}"
                )
            }
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            RegisterPciDevice(ref err) => write!(f, "Cannot register PCI device: {err}"),
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            PciRequiresAcpi => write!(f, "PCI devices require ACPI to be enabled"),
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            PciRequiresKernelIrqchip => {
                write!(f, "PCI devices require the in-kernel irqchip")
            }
            #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "gpu"))]
            PciSharedMemoryNotSupported => {
                write!(
                    f,
                    "the GPU shared-memory region is not supported over PCI yet"
                )
            }
            SecureVirtAttest(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot attest the VM in the Secure Virtualization context. {err_msg}"
                )
            }
            SecureVirtPrepare(ref err) => {
                let mut err_msg = format!("{err}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Cannot initialize the Secure Virtualization backend. {err_msg}"
                )
            }
            ShmHostAddr(ref err) => {
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");

                write!(
                    f,
                    "Error obtaining the host address of an SHM region. {err_msg}"
                )
            }
            ShmConfig(ref err) => {
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");

                write!(f, "Error while configuring an SHM region. {err_msg}")
            }
            ShmCreate(ref err) => {
                let mut err_msg = format!("{err:?}");
                err_msg = err_msg.replace('\"', "");

                write!(f, "Error while creating an SHM region. {err_msg}")
            }
            #[cfg(feature = "tdx")]
            TdShimError(ref err) => {
                write!(f, "TD-Shim error: {err}")
            }
            InvalidTee => {
                write!(f, "TEE selected is not currently supported")
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
            Restore(ref err) => write!(f, "Cannot restore {err}"),
        }
    }
}

pub enum Payload {
    #[cfg(all(
        target_arch = "x86_64",
        not(feature = "tee"),
        not(target_os = "windows")
    ))]
    KernelMmap,
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_os = "windows"
    ))]
    KernelCopy,
    #[cfg(not(target_os = "windows"))]
    ExternalKernel(ExternalKernel),
    #[cfg(test)]
    Empty,
    Firmware,
    #[cfg(feature = "tee")]
    Tee,
}

pub fn choose_payload(vm_resources: &VmResources) -> Result<Payload, StartMicrovmError> {
    if let Some(_kernel_bundle) = &vm_resources.kernel_bundle {
        #[cfg(feature = "tee")]
        if vm_resources.initrd_bundle.is_none() {
            return Err(StartMicrovmError::MissingKernelConfig);
        }
        #[cfg(feature = "tee")]
        if vm_resources.qboot_bundle.is_none() {
            #[cfg(feature = "tdx")]
            if vm_resources.tee_firmware_config.is_none() {
                return Err(StartMicrovmError::MissingKernelConfig);
            }
            #[cfg(not(feature = "tdx"))]
            return Err(StartMicrovmError::MissingKernelConfig);
        }

        #[cfg(feature = "tee")]
        return Ok(Payload::Tee);

        #[cfg(all(target_os = "linux", target_arch = "x86_64", not(feature = "tee")))]
        return Ok(Payload::KernelMmap);

        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_os = "windows"
        ))]
        return Ok(Payload::KernelCopy);
    } else if let Some(_external_kernel) = vm_resources.external_kernel() {
        #[cfg(not(target_os = "windows"))]
        return Ok(Payload::ExternalKernel(_external_kernel.clone()));
        #[cfg(target_os = "windows")]
        unreachable!()
    } else if vm_resources.firmware_config.is_some() || vm_resources.pv_bios {
        // The paravirtual BIOS loads nothing either: the vCPUs start at the reset vector.
        Ok(Payload::Firmware)
    } else {
        Err(StartMicrovmError::MissingKernelConfig)
    }
}

#[cfg(feature = "tdx")]
fn tdx_ram_regions(
    guest_memory: &GuestMemoryMmap,
    firmware_range: Option<(u64, u64)>,
) -> Vec<MeasuredRegion> {
    guest_memory
        .iter()
        .filter(|region| {
            firmware_range.is_none_or(|(firmware_start, firmware_end)| {
                let region_start = region.start_addr().0;
                let region_end = region_start + region.len();
                region_end <= firmware_start || region_start >= firmware_end
            })
        })
        .map(|region| MeasuredRegion {
            guest_addr: region.start_addr().0,
            host_addr: guest_memory.get_host_address(region.start_addr()).unwrap() as u64,
            size: region.len() as usize,
            attributes: 0,
        })
        .collect()
}

#[cfg(feature = "tdx")]
fn measure_tdshim_regions(
    td_shim: TdShim,
    vm_resources: &super::resources::VmResources,
    guest_memory: &GuestMemoryMmap,
) -> Result<(Vec<MeasuredRegion>, u64), StartMicrovmError> {
    td_shim
        .load_sections(guest_memory)
        .map_err(|e| StartMicrovmError::TdShimError(format!("{e}")))?;

    let high_fw = td_shim.high_firmware_range();
    let mut regions = tdx_ram_regions(guest_memory, high_fw);
    let ram_regions: Vec<(u64, u64)> = regions
        .iter()
        .map(|region| (region.guest_addr, region.size as u64))
        .collect();

    let startup_64 = vm_resources
        .kernel_bundle
        .as_ref()
        .ok_or(StartMicrovmError::MissingKernelConfig)?
        .entry_addr;
    // When an initrd is present, the HOB entry point is backed up by
    // TRAMPOLINE_SIZE so td-shim lands on the boot_params trampoline
    // that patches initrd address/size before jumping to startup_64.
    let hob_entry_point = if vm_resources.initrd_bundle.is_some() {
        startup_64 - tdshim::TRAMPOLINE_SIZE
    } else {
        startup_64
    };
    td_shim
        .generate_hobs(guest_memory, hob_entry_point, &ram_regions)
        .map_err(|e| StartMicrovmError::TdShimError(format!("{e}")))?;

    // All RAM regions (attributes=0, add but don't measure), plus the
    // high firmware sections (BFV etc.) with their per-section attributes.
    // Low-address TDVF sections (TempMem, TD_HOB) fall inside the RAM range
    // and must not be added separately — TDX rejects duplicate TDH.MEM.PAGE.ADD.
    for section in &td_shim.sections {
        if section.memory_address >= arch::x86_64::layout::MMIO_MEM_START {
            regions.push(MeasuredRegion {
                guest_addr: section.memory_address,
                host_addr: guest_memory
                    .get_host_address(GuestAddress(section.memory_address))
                    .unwrap() as u64,
                size: section.memory_data_size as usize,
                attributes: section.attributes,
            });
        }
    }

    Ok((regions, td_shim.hob_address))
}

#[cfg(feature = "tdx")]
fn measure_qboot_regions(
    vm_resources: &super::resources::VmResources,
    guest_memory: &GuestMemoryMmap,
) -> Result<(Vec<MeasuredRegion>, u64), StartMicrovmError> {
    let qboot_size = if let Some(qboot_bundle) = &vm_resources.qboot_bundle {
        qboot_bundle.size
    } else {
        return Err(StartMicrovmError::MissingKernelConfig);
    };

    let firmware_end = arch::FIRMWARE_START + qboot_size as u64;
    let mut regions = tdx_ram_regions(guest_memory, Some((arch::FIRMWARE_START, firmware_end)));

    regions.push(MeasuredRegion {
        guest_addr: arch::FIRMWARE_START,
        host_addr: guest_memory
            .get_host_address(GuestAddress(arch::FIRMWARE_START))
            .unwrap() as u64,
        size: qboot_size,
        attributes: 1,
    });

    Ok((regions, 0u64))
}

/// Builds and starts a microVM based on the current Firecracker VmResources configuration.
pub fn build_microvm(
    vm_resources: &super::resources::VmResources,
    event_manager: &mut EventManager,
    _shutdown_efd: Option<EventFd>,
    _sender: Sender<WorkerMessage>,
    device_manager: Box<dyn crate::api::device_builders::DeviceManager<'_> + '_>,
) -> std::result::Result<Arc<Mutex<Vmm>>, StartMicrovmError> {
    let payload = choose_payload(vm_resources)?;

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    let pci_enabled = false;
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let pci_enabled = {
        let enabled = device_manager.uses_pci();
        if enabled && !vm_resources.acpi_enabled {
            return Err(StartMicrovmError::PciRequiresAcpi);
        }
        if enabled && vm_resources.split_irqchip {
            return Err(StartMicrovmError::PciRequiresKernelIrqchip);
        }
        enabled
    };

    let requirements = device_manager.requirements();
    // virtio-fs windows are placed where a PCI BAR can describe them (ShmManager); the GPU
    // region is not, so it stays MMIO-only (local patch, see VENDOR.md).
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "gpu"))]
    if pci_enabled
        && requirements
            .iter()
            .any(|requirements| requirements.gpu_shm.is_some())
    {
        return Err(StartMicrovmError::PciSharedMemoryNotSupported);
    }
    let fs_shm_sizes: Vec<Option<usize>> = requirements.iter().map(|r| r.shm_size).collect();
    #[cfg(feature = "gpu")]
    let gpu_shm_size = requirements.iter().filter_map(|r| r.gpu_shm).next();
    #[cfg(not(feature = "gpu"))]
    let gpu_shm_size: Option<usize> = None;
    let use_vhost_user = requirements.iter().any(|r| r.process_shareable_memory);

    #[cfg(feature = "tdx")]
    let td_shim_parsed = match &vm_resources.tee_firmware_config {
        Some(tee_fw_cfg) => match tee_fw_cfg.fw_type {
            TeeFirmwareType::TdShim => Some(
                TdShim::parse(&tee_fw_cfg.path)
                    .map_err(|e| StartMicrovmError::TdShimError(format!("{e}")))?,
            ),
        },
        None => None,
    };

    #[cfg(feature = "tdx")]
    let fw_range_for_mem = td_shim_parsed.as_ref().and_then(|ts| {
        ts.high_firmware_range()
            .map(|(start, end)| (start, (end - start) as usize))
    });
    #[cfg(all(feature = "tee", not(feature = "tdx")))]
    let fw_range_for_mem: Option<(u64, usize)> = None;

    #[allow(unused_mut)]
    let (guest_memory, mut arch_memory_info, _shm_manager, payload_config) = create_guest_memory(
        vm_resources
            .vm_config()
            .mem_size_mib
            .ok_or(StartMicrovmError::MissingMemSizeConfig)?,
        vm_resources.kernel_bundle.as_ref(),
        #[cfg(feature = "tee")]
        vm_resources.qboot_bundle.as_ref(),
        #[cfg(feature = "tee")]
        vm_resources.initrd_bundle.as_ref(),
        vm_resources.firmware_config.as_ref(),
        &fs_shm_sizes,
        gpu_shm_size,
        use_vhost_user,
        pci_enabled,
        &payload,
        #[cfg(feature = "tee")]
        fw_range_for_mem,
    )?;

    let vcpu_config = vm_resources.vcpu_config();

    // Clone the command-line so that a failed boot doesn't pollute the original.
    #[allow(unused_mut)]
    let mut kernel_cmdline = Cmdline::new(arch::CMDLINE_MAX_SIZE);
    if let Some(cmdline) = payload_config.kernel_cmdline {
        kernel_cmdline.insert_str(cmdline.as_str()).unwrap();
    } else if let Some(cmdline) = &vm_resources.kernel_cmdline.prolog {
        kernel_cmdline.insert_str(cmdline).unwrap();
    } else {
        kernel_cmdline.insert_str(DEFAULT_KERNEL_CMDLINE).unwrap();
    }

    if let Some(cmdline) = &vm_resources.kernel_cmdline.krun_env {
        kernel_cmdline.insert_str(cmdline.as_str()).unwrap();
    }

    if let Some(kernel_console) = &vm_resources.kernel_console {
        let cmdline = kernel_cmdline.as_str();
        let console_start_idx = cmdline.find("console=").unwrap();
        let console_end_idx = cmdline
            .get(console_start_idx..)
            .and_then(|s| s.find(" ").map(|i| i + console_start_idx));

        let cmdline = cmdline.replace(
            &cmdline[console_start_idx..console_end_idx.unwrap()],
            format!("console={kernel_console}").as_str(),
        );
        kernel_cmdline = Cmdline::new(arch::CMDLINE_MAX_SIZE);
        kernel_cmdline.insert_str(cmdline).unwrap();
    }

    // Write the TD-Shim initrd trampoline and firmware sections into guest memory
    // BEFORE setup_vm()/memory_init(). At this point the GuestMemoryMmap is backed
    // by plain anonymous mmap pages. Once KVM registers the memory slots (memory_init),
    // pages become KVM_MEM_PRIVATE and TDH.MEM.PAGE.ADD copies the shared content to
    // the TD's private memory — so any writes here are guaranteed to reach the TD.
    #[cfg(feature = "tdx")]
    if let Some(ref td_shim) = td_shim_parsed {
        td_shim
            .load_sections(&guest_memory)
            .map_err(|e| StartMicrovmError::TdShimError(format!("{e}")))?;

        arch::x86_64::setup_mptable_for_tdshim(
            &guest_memory,
            vm_resources.vm_config().vcpu_count.unwrap_or(1),
        )
        .map_err(|e| StartMicrovmError::Internal(Error::ConfigureSystem(e)))?;

        if let (Some(kernel_bundle), Some(initrd_bundle)) =
            (&vm_resources.kernel_bundle, &vm_resources.initrd_bundle)
        {
            let trampoline_addr = kernel_bundle.entry_addr - tdshim::TRAMPOLINE_SIZE;
            let trampoline = tdshim::build_boot_params_trampoline(
                arch::x86_64::layout::INITRD_SEV_START as u32,
                initrd_bundle.size.try_into().unwrap(),
                arch::x86_64::layout::CMDLINE_START as u32,
            );
            guest_memory
                .write(&trampoline, GuestAddress(trampoline_addr))
                .map_err(|e| StartMicrovmError::TdShimError(format!("{e}")))?;
        }
    }

    #[cfg(all(not(feature = "tee"), not(target_os = "windows")))]
    #[allow(unused_mut)]
    let mut vm = setup_vm(
        &guest_memory,
        &mut arch_memory_info,
        vm_resources.nested_enabled,
    )?;
    // Without a guest PMU, turn KVM's vPMU off for the whole VM, before any vCPU exists: on
    // Intel the zeroed CPUID leaf 0xA hides it, but on AMD the counters stay reachable
    // whatever CPUID says (local patch, see VENDOR.md).
    #[cfg(all(not(feature = "tee"), target_os = "linux", target_arch = "x86_64"))]
    if !vm_resources.pmu_enabled {
        vm.disable_pmu();
    }
    #[cfg(all(not(feature = "tee"), target_os = "windows"))]
    #[allow(unused_mut)]
    let mut vm = setup_vm(&guest_memory, vcpu_config.vcpu_count)?;

    #[cfg(feature = "tee")]
    let (_kvm, vm) = {
        let kvm = KvmContext::new()
            .map_err(Error::KvmContext)
            .map_err(StartMicrovmError::Internal)?;
        let vm = setup_vm(
            &kvm,
            &guest_memory,
            vm_resources,
            #[cfg(feature = "tdx")]
            _sender.clone(),
        )?;
        (kvm, vm)
    };

    #[cfg(feature = "tee")]
    let tee = vm_resources.tee_config().tee;

    #[cfg(feature = "amd-sev")]
    let snp_launcher = match tee {
        Tee::Snp => Some(
            vm.snp_secure_virt_prepare(&guest_memory)
                .map_err(StartMicrovmError::SecureVirtPrepare)?,
        ),
        _ => None,
    };

    #[cfg(feature = "tdx")]
    let mut tdx_launcher = match tee {
        Tee::Tdx => vm
            .tdx_secure_virt_prepare()
            .map_err(StartMicrovmError::SecureVirtPrepare)?,
        _ => panic!(),
    };

    #[cfg(all(feature = "tee", not(feature = "tdx")))]
    let measured_regions = {
        println!("Injecting and measuring memory regions. This may take a while.");

        let qboot_size = if let Some(qboot_bundle) = &vm_resources.qboot_bundle {
            qboot_bundle.size
        } else {
            return Err(StartMicrovmError::MissingKernelConfig);
        };
        let (kernel_guest_addr, kernel_size) =
            if let Some(kernel_bundle) = &vm_resources.kernel_bundle {
                (kernel_bundle.guest_addr, kernel_bundle.size)
            } else {
                return Err(StartMicrovmError::MissingKernelConfig);
            };
        let (initrd_addr, initrd_size) = if let Some(initrd_config) = &payload_config.initrd_config
        {
            (initrd_config.address, initrd_config.size)
        } else {
            return Err(StartMicrovmError::MissingKernelConfig);
        };

        let mut regions = vec![
            MeasuredRegion {
                guest_addr: arch::FIRMWARE_START,
                host_addr: guest_memory
                    .get_host_address(GuestAddress(arch::FIRMWARE_START))
                    .unwrap() as u64,
                size: qboot_size,
                attributes: 0,
            },
            MeasuredRegion {
                guest_addr: kernel_guest_addr,
                host_addr: guest_memory
                    .get_host_address(GuestAddress(kernel_guest_addr))
                    .unwrap() as u64,
                size: kernel_size,
                attributes: 0,
            },
            MeasuredRegion {
                guest_addr: initrd_addr.0,
                host_addr: guest_memory.get_host_address(initrd_addr).unwrap() as u64,
                size: initrd_size,
                attributes: 0,
            },
            MeasuredRegion {
                guest_addr: arch::x86_64::layout::ZERO_PAGE_START,
                host_addr: guest_memory
                    .get_host_address(GuestAddress(arch::x86_64::layout::ZERO_PAGE_START))
                    .unwrap() as u64,
                size: 4096,
                attributes: 0,
            },
        ];
        if vm_resources.acpi_enabled {
            regions.push(MeasuredRegion {
                guest_addr: arch::x86_64::layout::RSDP_ADDR,
                host_addr: guest_memory
                    .get_host_address(GuestAddress(arch::x86_64::layout::RSDP_ADDR))
                    .unwrap() as u64,
                size: (arch::x86_64::layout::HIMEM_START - arch::x86_64::layout::RSDP_ADDR)
                    as usize,
                attributes: 0,
            });
        }
        regions
    };

    #[cfg(feature = "tdx")]
    let (measured_regions, tdx_hob_address) = {
        println!("Injecting and measuring memory regions. This may take a while.");

        if let Some(td_shim) = td_shim_parsed {
            measure_tdshim_regions(td_shim, vm_resources, &guest_memory)?
        } else {
            measure_qboot_regions(vm_resources, &guest_memory)?
        }
    };

    let mut serial_devices = Vec::new();

    // We can't call to `setup_terminal_raw_mode` until `Vmm` is created,
    // so let's keep track of FDs connected to legacy serial devices here
    // and set raw mode on them later.
    let mut serial_ttys = Vec::new();

    #[cfg(unix)]
    for s in &vm_resources.serial_consoles {
        let input: Option<Box<dyn devices::legacy::ReadableFd + Send>> = if s.input_fd >= 0 {
            let file = unsafe { File::from_raw_fd(s.input_fd) };
            if file.is_terminal() {
                serial_ttys.push(unsafe { BorrowedFd::borrow_raw(file.as_raw_fd()) });
            }
            Some(Box::new(file))
        } else {
            None
        };

        let output: Option<Box<dyn io::Write + Send>> = if s.output_fd >= 0 {
            Some(Box::new(unsafe { File::from_raw_fd(s.output_fd) }))
        } else {
            None
        };

        serial_devices.push(setup_serial_device(event_manager, input, output)?);
    }

    #[cfg(windows)]
    for s in &vm_resources.serial_consoles {
        let input: Option<Box<dyn devices::legacy::ReadableFd + Send>> =
            if is_valid_handle(s.input_handle) {
                let handle = unsafe { BorrowedHandle::borrow_raw(s.input_handle) };
                let owned_handle = handle
                    .try_clone_to_owned()
                    .map_err(StartMicrovmError::DuplicateSerialHandle)?;
                if owned_handle.as_handle().is_terminal() {
                    serial_ttys.push(
                        owned_handle
                            .try_clone()
                            .map_err(StartMicrovmError::DuplicateSerialHandle)?,
                    );
                }
                Some(Box::new(File::from(owned_handle)))
            } else {
                None
            };

        let output: Option<Box<dyn io::Write + Send>> = if is_valid_handle(s.output_handle) {
            let handle = unsafe { BorrowedHandle::borrow_raw(s.output_handle) };
            let owned_handle = handle
                .try_clone_to_owned()
                .map_err(StartMicrovmError::DuplicateSerialHandle)?;
            Some(Box::new(File::from(owned_handle)))
        } else {
            None
        };

        serial_devices.push(setup_serial_device(event_manager, input, output)?);
    }

    let exit_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK)
        .map_err(Error::EventFd)
        .map_err(StartMicrovmError::Internal)?;

    // Set by the devices that reset the guest (i8042, ACPI reset register) before they fire
    // the exit event, so the Vmm reports a reset rather than a power-off (local patch).
    let reset_flag = Arc::new(AtomicBool::new(false));

    #[cfg(target_arch = "x86_64")]
    // Safe to unwrap 'serial_device' as it's always 'Some' on x86_64.
    // x86_64 uses the i8042 reset event as the Vmm exit event, and the ACPI PM device fires
    // it too, for a power-off or a reset. Its SCI is an irqfd on SCI_GSI (registered with
    // the legacy devices below) and its power button the host's shutdown eventfd.
    let mut pio_device_manager = PortIODeviceManager::new(
        Arc::new(Mutex::new(Cmos::new(
            arch_memory_info.ram_below_gap,
            arch_memory_info.ram_above_gap,
        ))),
        serial_devices,
        exit_evt
            .try_clone()
            .map_err(Error::EventFd)
            .map_err(StartMicrovmError::Internal)?,
        reset_flag.clone(),
        EventFd::new(utils::eventfd::EFD_NONBLOCK)
            .map_err(Error::EventFd)
            .map_err(StartMicrovmError::Internal)?,
        _shutdown_efd
            .as_ref()
            .map(EventFd::try_clone)
            .transpose()
            .map_err(Error::EventFd)
            .map_err(StartMicrovmError::Internal)?,
    )
    .map_err(Error::CreateLegacyDevice)
    .map_err(StartMicrovmError::Internal)?;

    // The paravirtual BIOS's port, on the I/O bus before the vCPUs copy it; its disks and low
    // memory are set once the devices are attached (local patch, see VENDOR.md).
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let pv_bios = if vm_resources.pv_bios {
        let console = pio_device_manager
            .stdio_serial
            .first()
            .map(|serial| serial.clone() as Arc<Mutex<dyn devices::BusDevice>>);
        let bios = Arc::new(Mutex::new(devices::legacy::PvBios::new(console)));
        pio_device_manager
            .io_bus
            .insert(
                bios.clone(),
                devices::legacy::PVBIOS_PORT,
                devices::legacy::PVBIOS_PORT_LEN,
            )
            .map_err(|e| StartMicrovmError::AttachDevice(format!("paravirtual BIOS: {e}")))?;
        attach_vga(&mut pio_device_manager.io_bus, vm_resources.pv_bios_vga)?;
        Some(bios)
    } else {
        None
    };

    // The ISOs as the CDs Windows' installer reads, the first the one the BIOS boots: IDE
    // drives, each its channel's master (local patch, see VENDOR.md). A channel without one
    // still answers on its ports, empty. Their IRQs are registered with the legacy devices'.
    // Each ISO is opened once, for its drive and the BIOS alike.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let cdrom_files = vm_resources
        .cdroms
        .iter()
        .map(|cdrom| {
            File::open(cdrom).map_err(|e| {
                StartMicrovmError::AttachDevice(format!("CD image {}: {e}", cdrom.display()))
            })
        })
        .collect::<std::result::Result<Vec<File>, _>>()?;
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let ide_irqs = {
        use devices::ide::*;
        let mut irqs = Vec::new();
        if !cdrom_files.is_empty() {
            let mut channels: [Option<Arc<Mutex<IdeCdrom>>>; 2] = [None, None];
            for (i, (command, control, gsi)) in [
                (IDE_PRIMARY, IDE_PRIMARY_CONTROL, IDE_IRQ),
                (IDE_SECONDARY, IDE_SECONDARY_CONTROL, IDE_SECONDARY_IRQ),
            ]
            .into_iter()
            .enumerate()
            {
                let ide = match cdrom_files.get(i) {
                    Some(file) => {
                        let failed = |e: std::io::Error| {
                            StartMicrovmError::AttachDevice(format!("CD drive {i}: {e}"))
                        };
                        let cd = devices::atapi::Cdrom::new(file.try_clone().map_err(failed)?)
                            .map_err(failed)?;
                        let irq = EventFd::new(utils::eventfd::EFD_NONBLOCK)
                            .map_err(Error::EventFd)
                            .map_err(StartMicrovmError::Internal)?;
                        let ide = Arc::new(Mutex::new(IdeCdrom::new(
                            cd,
                            irq.try_clone()
                                .map_err(Error::EventFd)
                                .map_err(StartMicrovmError::Internal)?,
                            pv_bios.as_ref().map(|bios| bios.lock().unwrap().handover()),
                            Some(guest_memory.clone()),
                        )));
                        irqs.push((irq, gsi));
                        Some(ide)
                    }
                    None => None,
                };
                channels[i] = ide.clone();
                for (ide, is_control, port, len) in [
                    (ide.clone(), false, command, IDE_COMMAND_LEN),
                    (ide, true, control, 1),
                ] {
                    pio_device_manager
                        .io_bus
                        .insert(
                            Arc::new(Mutex::new(IdePorts::new(ide, is_control))),
                            port,
                            len,
                        )
                        .map_err(|e| StartMicrovmError::AttachDevice(format!("CD drive: {e}")))?;
                }
            }
            pio_device_manager
                .io_bus
                .insert(
                    Arc::new(Mutex::new(IdeBusMaster::new(channels))),
                    IDE_BUS_MASTER,
                    IDE_BUS_MASTER_LEN,
                )
                .map_err(|e| StartMicrovmError::AttachDevice(format!("CD bus master: {e}")))?;
        }
        irqs
    };

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let pci_device_manager = if pci_enabled {
        let mut pci = device_manager::pci::PciHostManager::new();
        if !ide_irqs.is_empty() {
            pci.reserve_legacy_ide();
        }
        Some(pci)
    } else {
        None
    };

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if let Some(pci) = &pci_device_manager {
        pci.register_config_io(&mut pio_device_manager.io_bus)
            .map_err(StartMicrovmError::RegisterPciDevice)?;
    }

    // Instantiate the MMIO device manager.
    // 'mmio_base' address has to be an address which is protected by the kernel
    // and is architectural specific.
    #[cfg(target_arch = "x86_64")]
    let mut mmio_base = arch::x86_64::layout::MMIO_DEVICES_START;
    #[cfg(not(target_arch = "x86_64"))]
    let mut mmio_base = arch::MMIO_MEM_START;
    #[allow(unused_mut)]
    let mut mmio_device_manager =
        MMIODeviceManager::new(&mut mmio_base, (arch::IRQ_BASE, arch::IRQ_MAX));
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if !ide_irqs.is_empty() {
        mmio_device_manager.reserve_legacy_ide();
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if let Some(pci) = &pci_device_manager {
        pci.register_mmio(&mut mmio_device_manager.bus)
            .map_err(StartMicrovmError::RegisterPciDevice)?;
    }

    #[cfg(target_os = "macos")]
    let vcpu_list = {
        let cpu_count = vm_resources.vm_config().vcpu_count.unwrap();
        Arc::new(VcpuList::new(cpu_count as u64))
    };

    // Held for the snapshot's legacy devices; the MMIO bus keeps the device itself.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[cfg_attr(
        any(not(feature = "snapshot"), not(feature = "uefi-vars")),
        allow(unused_variables)
    )]
    let (uefi_vars_flash, uefi_vars) = attach_uefi_vars(
        vm_resources,
        &guest_memory,
        &mut mmio_device_manager,
        &mut pio_device_manager,
    )?;
    // Likewise the TPM.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[cfg_attr(
        any(not(feature = "snapshot"), not(feature = "tpm")),
        allow(unused_variables)
    )]
    let tpm = attach_tpm(vm_resources, &mut mmio_device_manager)?;
    let vcpus;
    let intc: IrqChip;
    // For x86_64 we need to create the interrupt controller before calling `KVM_CREATE_VCPUS`
    // while on aarch64 we need to do it the other way around.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let ioapic: Box<dyn IrqChipT> = if vm_resources.split_irqchip {
            Box::new(
                IoApic::new(vm.fd(), _sender.clone())
                    .map_err(StartMicrovmError::CreateKvmIrqChip)?,
            )
        } else {
            Box::new(KvmIoapic::new(vm.fd()).map_err(StartMicrovmError::CreateKvmIrqChip)?)
        };
        intc = Arc::new(Mutex::new(IrqChipDevice::new(ioapic)));

        attach_legacy_devices(
            &vm,
            vm_resources.split_irqchip,
            &mut pio_device_manager,
            &mut mmio_device_manager,
            Some(intc.clone()),
        )?;
        for (irq, gsi) in &ide_irqs {
            vm.fd()
                .register_irqfd(irq, *gsi)
                .map_err(|e| StartMicrovmError::AttachDevice(format!("CD drive's IRQ: {e}")))?;
        }
        // The ACPI PM device waits on the host power-button eventfd.
        event_manager
            .add_subscriber(pio_device_manager.acpi_pm.clone())
            .map_err(StartMicrovmError::RegisterEvent)?;

        let kernel_boot = vm_resources.firmware_config.is_none()
            && !vm_resources.pv_bios
            && !cfg!(feature = "tee");

        vcpus = create_vcpus_x86_64(
            &vm,
            &vcpu_config,
            &guest_memory,
            payload_config.entry_addr,
            &pio_device_manager.io_bus,
            &exit_evt,
            kernel_boot,
            payload_config.pvh,
            #[cfg(feature = "tee")]
            _sender,
        )
        .map_err(StartMicrovmError::Internal)?;
    }

    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    {
        // WHP emulates the local APIC but not the IOAPIC, so we provide a
        // software IOAPIC that injects interrupts via WHvRequestInterrupt.
        // Unlike KVM there is no register_irqfd shortcut -- device interrupts
        // go through WhpIoapic::set_irq() → WHvRequestInterrupt() entirely
        // in userspace.
        intc = Arc::new(Mutex::new(IrqChipDevice::new(Box::new(WhpIoapic::new(
            vm.whp_vm().clone(),
        )))));

        attach_legacy_devices_whp(
            &mut pio_device_manager,
            &mut mmio_device_manager,
            Some(intc.clone()),
        )?;

        let kernel_boot = vm_resources.firmware_config.is_none();

        vcpus = create_vcpus_x86_64_whp(
            &vm,
            &vcpu_config,
            &guest_memory,
            payload_config.entry_addr,
            &pio_device_manager.io_bus,
            &exit_evt,
            kernel_boot,
        )
        .map_err(StartMicrovmError::Internal)?;
    }

    #[cfg(feature = "tdx")]
    {
        for vcpu in &vcpus {
            vcpu.tdx_secure_virt_prepare(&mut tdx_launcher);
        }
        vm.tdx_secure_virt_init_vcpus(&mut tdx_launcher, tdx_hob_address)
            .unwrap();
    }

    // On aarch64, the vCPUs need to be created (i.e call KVM_CREATE_VCPU) and configured before
    // setting up the IRQ chip because the `KVM_CREATE_VCPU` ioctl will return error if the IRQCHIP
    // was already initialized.
    // Search for `kvm_arch_vcpu_create` in arch/arm/kvm/arm.c.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        vcpus = create_vcpus_aarch64(
            &vm,
            &vcpu_config,
            &arch_memory_info,
            payload_config.entry_addr,
            &exit_evt,
        )
        .map_err(StartMicrovmError::Internal)?;

        intc = {
            // The SoC in some popular boards (namely, the RPi family) doesn't support an
            // architected vGIC, which is required for requesting KVM the instantiation of a
            // GICv3. To relieve the users from having to configure the gic version manually,
            // try first to instantiate a GICv3, and fall back to a GICv2 if it fails.
            let vcpu_count = vm_resources.vm_config().vcpu_count.unwrap() as u64;
            let gic = match KvmGicV3::new(vm.fd(), vcpu_count) {
                Ok(gicv3) => IrqChipDevice::new(Box::new(gicv3)),
                Err(_) => {
                    warn!("KVM GICv3 creation failed, falling back to KVM GICv2");
                    IrqChipDevice::new(Box::new(KvmGicV2::new(vm.fd(), vcpu_count)))
                }
            };
            Arc::new(Mutex::new(gic))
        };

        attach_legacy_devices(
            &vm,
            &mut mmio_device_manager,
            &mut kernel_cmdline,
            intc.clone(),
            serial_devices,
        )?;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        intc = {
            // If the system supports the in-kernel GIC, use it. Otherwise, fall back to the
            // userspace implementation.
            let gic = match HvfGicV3::new(vm_resources.vm_config().vcpu_count.unwrap() as u64) {
                Ok(hvfgic) => IrqChipDevice::new(Box::new(hvfgic)),
                Err(_) => IrqChipDevice::new(Box::new(GicV3::new(vcpu_list.clone()))),
            };
            Arc::new(Mutex::new(gic))
        };

        vcpus = create_vcpus_aarch64(
            &vm,
            &vcpu_config,
            &arch_memory_info,
            payload_config.entry_addr,
            &exit_evt,
            vcpu_list.clone(),
            vm_resources.nested_enabled,
        )
        .map_err(StartMicrovmError::Internal)?;

        attach_legacy_devices(
            &vm,
            &mut mmio_device_manager,
            &mut kernel_cmdline,
            intc.clone(),
            serial_devices,
            event_manager,
            _shutdown_efd,
        )?;
    }

    #[cfg(all(target_arch = "riscv64", target_os = "linux"))]
    {
        vcpus = create_vcpus_riscv64(
            &vm,
            &vcpu_config,
            &guest_memory,
            payload_config.entry_addr,
            &exit_evt,
        )
        .map_err(StartMicrovmError::Internal)?;

        intc = Arc::new(Mutex::new(IrqChipDevice::new(Box::new(
            KvmAia::new(vm.fd(), vm_resources.vm_config().vcpu_count.unwrap() as u32).unwrap(),
        ))));

        attach_legacy_devices(
            &vm,
            &mut mmio_device_manager,
            &mut kernel_cmdline,
            intc.clone(),
            serial_devices,
        )?;
    }

    // We use this atomic to record the exit code set by init/init.c in the VM.
    let exit_code = Arc::new(AtomicI32::new(i32::MAX));

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let (vm_ctl_tx, vm_ctl_rx) = utils::pollable_channel::pollable_channel()
        .map_err(Error::EventFd)
        .map_err(StartMicrovmError::Internal)?;

    let mut vmm = Vmm {
        guest_memory,
        arch_memory_info,
        kernel_cmdline,
        vcpus_handles: Vec::new(),
        exit_evt,
        exit_observers: Vec::new(),
        exit_code: exit_code.clone(),
        reset_flag,
        vcpu_exit_code: None,
        #[cfg(not(target_os = "windows"))]
        vm,
        mmio_device_manager,
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        pci_device_manager,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        vm_ctl_tx,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        vm_ctl_rx,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        paused: false,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        paused_flag: Arc::new(AtomicBool::new(false)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
        legacy_devices: Some(crate::vmm::snapshot::LegacyDevices {
            cmos: pio_device_manager.cmos.clone(),
            serials: pio_device_manager.stdio_serial.clone(),
            i8042: pio_device_manager.i8042.clone(),
            acpi_pm: pio_device_manager.acpi_pm.clone(),
            flash: uefi_vars_flash,
            #[cfg(feature = "tpm")]
            tpm,
            #[cfg(feature = "uefi-vars")]
            uefi_vars,
        }),
        #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
        vm_generation_id: vm_resources.vm_generation_id,
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        bios_disks: vm_resources.pv_bios.then(Vec::new),
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        bios_handover: pv_bios.as_ref().map(|bios| bios.lock().unwrap().handover()),
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        vga: vm_resources.pv_bios && vm_resources.pv_bios_vga,
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        legacy_isa: vm_resources.pv_bios && vm_resources.pv_bios_legacy_isa,
        #[cfg(target_os = "macos")]
        paused_at: 0,
    };

    // Set raw mode for FDs that are connected to legacy serial devices.
    for serial_tty in serial_ttys {
        #[cfg(unix)]
        setup_terminal_raw_mode(&mut vmm, Some(serial_tty), false);
        #[cfg(windows)]
        setup_terminal_raw_mode(&mut vmm, Some(serial_tty.as_handle()), false);
    }

    device_manager
        .attach_all(
            &mut vmm,
            event_manager,
            &_shm_manager,
            intc.clone(),
            #[cfg(target_os = "macos")]
            Some(_sender.clone()),
        )
        .map_err(|e| StartMicrovmError::AttachDevice(format!("{e:?}")))?;

    // The CD drive's PCI function, after every virtio device so theirs keep their slots.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if !ide_irqs.is_empty() {
        vmm.pci_device_manager
            .as_mut()
            .ok_or_else(|| StartMicrovmError::AttachDevice("a CD drive needs the PCI bus".into()))?
            .register_legacy_ide()
            .map_err(StartMicrovmError::RegisterPciDevice)?;
    }

    if let Some(s) = &vm_resources.kernel_cmdline.epilog {
        vmm.kernel_cmdline.insert_str(s).unwrap();
    }

    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))]
    if !vm_resources.acpi_enabled {
        use device_manager::mmio::Error as MmioError;
        for (mmio_base, irq) in vmm.mmio_device_manager.virtio_mmio_devices() {
            vmm.mmio_device_manager
                .add_device_to_cmdline(&mut vmm.kernel_cmdline, mmio_base, irq)
                .map_err(|e| match e {
                    MmioError::Cmdline(cmdline_err) => {
                        StartMicrovmError::LoadCommandline(cmdline_err)
                    }
                    other => StartMicrovmError::Internal(Error::EventFd(io::Error::other(
                        format!("virtio_mmio cmdline: {other:?}"),
                    ))),
                })?;
        }
    }

    // Write the kernel command line to guest memory. This is x86_64 specific, since on
    // aarch64 the command line will be specified through the FDT.
    // For the TD-Shim path, the cmdline is written so TD-Shim can reference it when
    // populating boot_params for the Linux kernel (cmd_line_ptr already points here
    // via configure_system).
    #[cfg(all(target_arch = "x86_64", not(feature = "tee")))]
    load_cmdline(&vmm)?;
    #[cfg(all(target_arch = "x86_64", feature = "tdx"))]
    if vm_resources.tee_firmware_config.is_some() {
        load_cmdline(&vmm)?;
    }

    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))]
    let virtio_mmio_devices = if vm_resources.acpi_enabled {
        vmm.mmio_device_manager.virtio_mmio_devices()
    } else {
        Vec::new()
    };
    #[cfg(not(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    )))]
    let virtio_mmio_devices: Vec<(u64, u32)> = vec![];
    vmm.configure_system(
        vcpus.as_slice(),
        &intc,
        &payload_config.initrd_config,
        &vm_resources.smbios_oem_strings,
        vm_resources.acpi_enabled,
        &virtio_mmio_devices,
        payload_config.pvh,
        vm_resources.vm_generation_id.as_ref(),
        // The Windows platform: a guest with Hyper-V enlightenments is a Windows guest.
        vm_resources.hyperv_enabled,
        vm_resources.system_uuid.as_ref(),
        vm_resources.system_serial.as_deref(),
        vm_resources.tpm_state.is_some(),
    )
    .map_err(StartMicrovmError::Internal)?;

    // After the ACPI tables, which the boot code and the OS find below 1 MiB beside the BIOS.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if let Some(bios) = &pv_bios {
        let disks = vmm.bios_disks.take().unwrap_or_default();
        let cdrom = cdrom_files
            .first()
            .filter(|_| vm_resources.pv_bios_boots_cdrom)
            .map(|file| devices::legacy::IsoImage::new(file.try_clone()?))
            .transpose()
            .map_err(|e| StartMicrovmError::AttachDevice(format!("paravirtual BIOS CD: {e}")))?
            .map(|iso| Box::new(iso) as Box<dyn devices::legacy::BiosDisk>);
        let target = bios
            .lock()
            .unwrap()
            .install(
                vmm.guest_memory.clone(),
                disks,
                cdrom,
                vmm.arch_memory_info.ram_below_gap,
                vmm.arch_memory_info.ram_last_addr,
            )
            .map_err(|e| StartMicrovmError::AttachDevice(format!("paravirtual BIOS: {e}")))?;
        log::info!(
            "paravirtual BIOS: booting drive {:#04x} at {:04x}:{:04x}",
            target.drive,
            target.cs,
            target.ip
        );
    }

    #[cfg(feature = "tee")]
    {
        match tee {
            #[cfg(feature = "amd-sev")]
            Tee::Snp => {
                let cpuid = _kvm
                    .fd()
                    .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
                    .map_err(VstateError::KvmCpuId)
                    .map_err(StartMicrovmError::SecureVirtAttest)?;
                vmm.kvm_vm()
                    .snp_secure_virt_measure(
                        cpuid,
                        vmm.guest_memory(),
                        measured_regions,
                        snp_launcher.unwrap(),
                    )
                    .map_err(StartMicrovmError::SecureVirtAttest)?;
            }
            #[cfg(feature = "tdx")]
            Tee::Tdx => {
                vmm.kvm_vm()
                    .tdx_secure_virt_prepare_memory(&mut tdx_launcher, &measured_regions)
                    .unwrap();
                vmm.kvm_vm()
                    .tdx_secure_virt_finalize_vm(tdx_launcher)
                    .map_err(StartMicrovmError::SecureVirtPrepare)?;
            }
            _ => return Err(StartMicrovmError::InvalidTee),
        }

        println!("Starting TEE/microVM.");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
    if let Some(dir) = &vm_resources.restore_from {
        vmm.start_vcpus_paused(vcpus)
            .map_err(StartMicrovmError::Internal)?;
        vmm.restore(dir).map_err(|e| {
            StartMicrovmError::Restore(format!("the snapshot in {}: {e}", dir.display()))
        })?;
    } else {
        vmm.start_vcpus(vcpus)
            .map_err(StartMicrovmError::Internal)?;
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot")))]
    vmm.start_vcpus(vcpus)
        .map_err(StartMicrovmError::Internal)?;

    // Clippy thinks we don't need Arc<Mutex<...
    // but we don't want to change the event_manager interface
    #[allow(clippy::arc_with_non_send_sync)]
    let vmm = Arc::new(Mutex::new(vmm));
    event_manager
        .add_subscriber(vmm.clone())
        .map_err(StartMicrovmError::RegisterEvent)?;

    Ok(vmm)
}

#[cfg(not(target_os = "windows"))]
fn load_external_kernel(
    guest_mem: &GuestMemoryMmap,
    arch_mem_info: &ArchMemoryInfo,
    external_kernel: &ExternalKernel,
) -> std::result::Result<
    (GuestAddress, Option<InitrdConfig>, Option<String>, bool),
    StartMicrovmError,
> {
    #[allow(unused_mut)]
    let mut pvh = false;
    let entry_addr = match external_kernel.format {
        // Raw images are treated as bundled kernels on x86_64
        #[cfg(target_arch = "x86_64")]
        KernelFormat::Raw => unreachable!(),
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        KernelFormat::Raw => {
            let data: Vec<u8> = std::fs::read(external_kernel.path.clone())
                .map_err(StartMicrovmError::RawOpenKernel)?;
            guest_mem.write(&data, GuestAddress(0x8000_0000)).unwrap();
            GuestAddress(0x8000_0000)
        }
        #[cfg(target_arch = "x86_64")]
        KernelFormat::Elf => {
            let mut file = File::options()
                .read(true)
                .write(false)
                .open(external_kernel.path.clone())
                .map_err(StartMicrovmError::ElfOpenKernel)?;
            let load_result = loader::Elf::load(guest_mem, None, &mut file, None)
                .map_err(StartMicrovmError::ElfLoadKernel)?;
            match load_result.pvh_boot_cap {
                loader::PvhBootCapability::PvhEntryPresent(guest_address) => {
                    pvh = true;
                    guest_address
                }
                _ => load_result.kernel_load,
            }
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        KernelFormat::PeGz => {
            let data: Vec<u8> = std::fs::read(external_kernel.path.clone())
                .map_err(StartMicrovmError::PeGzOpenKernel)?;
            if let Some(magic) = data
                .windows(3)
                .position(|window| window == [0x1f, 0x8b, 0x8])
            {
                debug!("Found GZIP header on PE file at: 0x{magic:x}");
                let (_, compressed) = data.split_at(magic);
                let mut gz = GzDecoder::new(compressed);
                let mut kernel_data: Vec<u8> = Vec::new();
                gz.read_to_end(&mut kernel_data)
                    .map_err(StartMicrovmError::PeGzDecoder)?;
                guest_mem
                    .write(&kernel_data, GuestAddress(0x8000_0000))
                    .unwrap();
                GuestAddress(0x8000_0000)
            } else {
                return Err(StartMicrovmError::PeGzInvalid);
            }
        }
        #[cfg(target_arch = "x86_64")]
        KernelFormat::ImageBz2 => {
            let data: Vec<u8> = std::fs::read(external_kernel.path.clone())
                .map_err(StartMicrovmError::ImageBz2OpenKernel)?;
            if let Some(magic) = data.windows(3).position(|window| window == b"BZh") {
                debug!("Found BZIP2 header on Image file at: 0x{magic:x}");
                let (_, compressed) = data.split_at(magic);
                let mut kernel_data: Vec<u8> = Vec::new();
                let mut bz2 = bzip2::read::BzDecoder::new(compressed);
                bz2.read_to_end(&mut kernel_data)
                    .map_err(StartMicrovmError::ImageBz2Decoder)?;
                let load_result = loader::Elf::load(
                    guest_mem,
                    None,
                    &mut std::io::Cursor::new(kernel_data),
                    None,
                )
                .map_err(StartMicrovmError::ImageBz2LoadKernel)?;
                load_result.kernel_load
            } else {
                return Err(StartMicrovmError::ImageBz2Invalid);
            }
        }
        #[cfg(target_arch = "x86_64")]
        KernelFormat::ImageGz => {
            let data: Vec<u8> = std::fs::read(external_kernel.path.clone())
                .map_err(StartMicrovmError::ImageGzOpenKernel)?;
            if let Some(magic) = data
                .windows(3)
                .position(|window| window == [0x1f, 0x8b, 0x8])
            {
                debug!("Found GZIP header on Image file at: 0x{magic:x}");
                let (_, compressed) = data.split_at(magic);
                let mut gz = GzDecoder::new(compressed);
                let mut kernel_data: Vec<u8> = Vec::new();
                gz.read_to_end(&mut kernel_data)
                    .map_err(StartMicrovmError::ImageGzDecoder)?;
                let load_result = loader::Elf::load(
                    guest_mem,
                    None,
                    &mut std::io::Cursor::new(kernel_data),
                    None,
                )
                .map_err(StartMicrovmError::ImageGzLoadKernel)?;
                load_result.kernel_load
            } else {
                return Err(StartMicrovmError::ImageGzInvalid);
            }
        }
        #[cfg(target_arch = "x86_64")]
        KernelFormat::ImageZstd => {
            let data: Vec<u8> = std::fs::read(external_kernel.path.clone())
                .map_err(StartMicrovmError::ImageZstdOpenKernel)?;
            if let Some(magic) = data
                .windows(4)
                .position(|window| window == [0x28, 0xb5, 0x2f, 0xfd])
            {
                debug!("Found ZSTD header on Image file at: 0x{magic:x}");
                let (_, zstd_data) = data.split_at(magic);
                // Largest window the frame may declare, zstd's own default limit for decoders.
                const MAX_WINDOW: u64 = 1 << 27;
                let mut kernel_data: Vec<u8> = Vec::new();
                // Decoding stops at the first error, usually the bytes after the frame. The
                // ELF loader below judges what was decoded.
                let _ = zstd_codec_cpu::reader(zstd_data, MAX_WINDOW).read_to_end(&mut kernel_data);
                let load_result = loader::Elf::load(
                    guest_mem,
                    None,
                    &mut std::io::Cursor::new(kernel_data),
                    None,
                )
                .map_err(StartMicrovmError::ImageZstdLoadKernel)?;
                load_result.kernel_load
            } else {
                return Err(StartMicrovmError::ImageZstdInvalid);
            }
        }
        _ => return Err(StartMicrovmError::KernelFormatUnsupported),
    };

    debug!("load_external_kernel: 0x{:x}", entry_addr.0);

    let initrd_config = if let Some(initramfs_path) = &external_kernel.initramfs_path {
        let data = std::fs::read(initramfs_path).map_err(StartMicrovmError::InitrdRead)?;
        guest_mem
            .write(&data, GuestAddress(arch_mem_info.initrd_addr))
            .unwrap();
        Some(InitrdConfig {
            address: GuestAddress(arch_mem_info.initrd_addr),
            size: data.len(),
        })
    } else {
        None
    };

    Ok((
        entry_addr,
        initrd_config,
        external_kernel.cmdline.clone(),
        pvh,
    ))
}

pub struct LoadedPayload {
    pub guest_mem: GuestMemoryMmap,
    pub entry_addr: GuestAddress,
    pub initrd_config: Option<InitrdConfig>,
    pub kernel_cmdline: Option<String>,
    pub pvh: bool,
}

pub fn load_payload(
    kernel_bundle: Option<&crate::vmm::vmm_config::kernel_bundle::KernelBundle>,
    #[cfg(feature = "tee")] qboot_bundle: Option<
        &crate::vmm::vmm_config::kernel_bundle::QbootBundle,
    >,
    #[cfg(feature = "tee")] initrd_bundle: Option<
        &crate::vmm::vmm_config::kernel_bundle::InitrdBundle,
    >,
    _use_vhost_user: bool,
    guest_mem: GuestMemoryMmap,
    _arch_mem_info: &ArchMemoryInfo,
    payload: &Payload,
) -> std::result::Result<LoadedPayload, StartMicrovmError> {
    match payload {
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_os = "windows"
        ))]
        Payload::KernelCopy => {
            let (kernel_entry_addr, kernel_host_addr, kernel_guest_addr, kernel_size) =
                if let Some(kernel_bundle) = kernel_bundle {
                    (
                        kernel_bundle.entry_addr,
                        kernel_bundle.host_addr,
                        kernel_bundle.guest_addr,
                        kernel_bundle.size,
                    )
                } else {
                    return Err(StartMicrovmError::MissingKernelConfig);
                };

            let kernel_data =
                unsafe { std::slice::from_raw_parts(kernel_host_addr as *mut u8, kernel_size) };
            if kernel_guest_addr + kernel_size as u64 > _arch_mem_info.ram_last_addr {
                return Err(StartMicrovmError::KernelDoesNotFit(
                    kernel_guest_addr,
                    kernel_size,
                ));
            }
            guest_mem
                .write(kernel_data, GuestAddress(kernel_guest_addr))
                .unwrap();
            Ok(LoadedPayload {
                guest_mem,
                entry_addr: GuestAddress(kernel_entry_addr),
                initrd_config: None,
                kernel_cmdline: None,
                pvh: false,
            })
        }
        #[cfg(all(
            target_arch = "x86_64",
            not(feature = "tee"),
            not(target_os = "windows")
        ))]
        Payload::KernelMmap => {
            let (kernel_entry_addr, kernel_host_addr, kernel_guest_addr, kernel_size) =
                if let Some(kernel_bundle) = kernel_bundle {
                    (
                        kernel_bundle.entry_addr,
                        kernel_bundle.host_addr,
                        kernel_bundle.guest_addr,
                        kernel_bundle.size,
                    )
                } else {
                    return Err(StartMicrovmError::MissingKernelConfig);
                };

            let use_vhost_user = _use_vhost_user;

            let kernel_region = if use_vhost_user {
                #[cfg(all(feature = "vhost-user", target_os = "linux"))]
                {
                    debug!(
                        "Creating file-backed kernel region for vhost-user (size=0x{:x})",
                        kernel_size
                    );
                    // SAFETY: memfd_create is called with a valid null-terminated C string and valid flags.
                    // File descriptor ownership is transferred to File::from_raw_fd below.
                    let memfd = unsafe {
                        let fd = libc::memfd_create(c"kernel".as_ptr(), libc::MFD_CLOEXEC);
                        if fd < 0 {
                            error!(
                                "Failed to create memfd for kernel: {:?}",
                                io::Error::last_os_error()
                            );
                            return Err(StartMicrovmError::GuestMemoryMmap(format!(
                                "memfd_create failed: {:?}",
                                io::Error::last_os_error()
                            )));
                        }
                        if libc::ftruncate(fd, kernel_size as i64) < 0 {
                            error!(
                                "Failed to ftruncate kernel memfd: {:?}",
                                io::Error::last_os_error()
                            );
                            libc::close(fd);
                            return Err(StartMicrovmError::GuestMemoryMmap(format!(
                                "ftruncate failed: {:?}",
                                io::Error::last_os_error()
                            )));
                        }
                        debug!("Created kernel memfd with fd={}", fd);
                        File::from_raw_fd(fd)
                    };

                    let file_offset = FileOffset::new(memfd, 0);
                    let region = MmapRegion::from_file(file_offset, kernel_size)
                        .map_err(StartMicrovmError::InvalidKernelBundle)?;

                    // SAFETY: kernel_host_addr points to valid kernel data of size kernel_size,
                    // provided by the kernel bundle loader.
                    let kernel_data = unsafe {
                        std::slice::from_raw_parts(kernel_host_addr as *const u8, kernel_size)
                    };
                    // SAFETY: Both source (kernel_data) and destination (region) are valid for
                    // kernel_size bytes. Regions don't overlap as dest is newly allocated memfd-backed
                    // memory and source is from kernel bundle.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            kernel_data.as_ptr(),
                            region.as_ptr(),
                            kernel_size,
                        );
                    }
                    debug!("Copied kernel data to file-backed region");

                    region
                }
                #[cfg(not(all(feature = "vhost-user", target_os = "linux")))]
                unreachable!()
            } else {
                // SAFETY: kernel_host_addr points to valid kernel data of size kernel_size.
                // The memory region is managed by the kernel bundle and remains valid.
                unsafe {
                    MmapRegion::build_raw(kernel_host_addr as *mut u8, kernel_size, 0, 0)
                        .map_err(StartMicrovmError::InvalidKernelBundle)?
                }
            };

            Ok(LoadedPayload {
                guest_mem: guest_mem
                    .insert_region(Arc::new(
                        GuestRegionMmap::new(kernel_region, GuestAddress(kernel_guest_addr))
                            .ok_or_else(|| {
                                StartMicrovmError::GuestMemoryMmap(
                                    "Failed to create GuestRegionMmap".to_string(),
                                )
                            })?,
                    ))
                    .map_err(|e| StartMicrovmError::GuestMemoryMmap(format!("{e:?}")))?,
                entry_addr: GuestAddress(kernel_entry_addr),
                initrd_config: None,
                kernel_cmdline: None,
                pvh: false,
            })
        }
        #[cfg(not(target_os = "windows"))]
        Payload::ExternalKernel(external_kernel) => {
            let (entry_addr, initrd_config, cmdline, pvh) =
                load_external_kernel(&guest_mem, _arch_mem_info, external_kernel)?;
            Ok(LoadedPayload {
                guest_mem,
                entry_addr,
                initrd_config,
                kernel_cmdline: cmdline,
                pvh,
            })
        }
        #[cfg(test)]
        Payload::Empty => Ok(LoadedPayload {
            guest_mem,
            entry_addr: GuestAddress(0),
            initrd_config: None,
            kernel_cmdline: None,
            pvh: false,
        }),
        #[cfg(feature = "tee")]
        Payload::Tee => {
            let (kernel_host_addr, kernel_guest_addr, kernel_size) =
                if let Some(kernel_bundle) = kernel_bundle {
                    (
                        kernel_bundle.host_addr,
                        kernel_bundle.guest_addr,
                        kernel_bundle.size,
                    )
                } else {
                    return Err(StartMicrovmError::MissingKernelConfig);
                };
            let kernel_data =
                unsafe { std::slice::from_raw_parts(kernel_host_addr as *mut u8, kernel_size) };
            guest_mem
                .write(kernel_data, GuestAddress(kernel_guest_addr))
                .unwrap();

            if let Some(qboot_bundle) = qboot_bundle {
                let qboot_data = unsafe {
                    std::slice::from_raw_parts(qboot_bundle.host_addr as *mut u8, qboot_bundle.size)
                };
                guest_mem
                    .write(qboot_data, GuestAddress(arch::FIRMWARE_START))
                    .unwrap();
            }

            let (initrd_host_addr, initrd_size) = if let Some(initrd_bundle) = initrd_bundle {
                (initrd_bundle.host_addr, initrd_bundle.size)
            } else {
                return Err(StartMicrovmError::MissingKernelConfig);
            };
            let initrd_data =
                unsafe { std::slice::from_raw_parts(initrd_host_addr as *mut u8, initrd_size) };
            guest_mem
                .write(initrd_data, GuestAddress(_arch_mem_info.initrd_addr))
                .unwrap();

            let initrd_config = InitrdConfig {
                address: GuestAddress(_arch_mem_info.initrd_addr),
                size: initrd_data.len(),
            };

            Ok(LoadedPayload {
                guest_mem,
                entry_addr: GuestAddress(arch::RESET_VECTOR),
                initrd_config: Some(initrd_config),
                kernel_cmdline: None,
                pvh: false,
            })
        }
        Payload::Firmware => Ok(LoadedPayload {
            guest_mem,
            entry_addr: GuestAddress(arch::RESET_VECTOR),
            initrd_config: None,
            kernel_cmdline: None,
            pvh: false,
        }),
    }
}

pub struct PayloadConfig {
    pub entry_addr: GuestAddress,
    pub initrd_config: Option<InitrdConfig>,
    pub kernel_cmdline: Option<String>,
    pub pvh: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn create_guest_memory(
    mem_size: usize,
    kernel_bundle: Option<&crate::vmm::vmm_config::kernel_bundle::KernelBundle>,
    #[cfg(feature = "tee")] qboot_bundle: Option<
        &crate::vmm::vmm_config::kernel_bundle::QbootBundle,
    >,
    #[cfg(feature = "tee")] initrd_bundle: Option<
        &crate::vmm::vmm_config::kernel_bundle::InitrdBundle,
    >,
    firmware_config: Option<&crate::vmm::vmm_config::firmware::FirmwareConfig>,
    fs_shm_sizes: &[Option<usize>],
    gpu_shm_size: Option<usize>,
    use_vhost_user: bool,
    pci: bool,
    payload: &Payload,
    #[cfg(feature = "tee")] firmware_range: Option<(u64, usize)>,
) -> std::result::Result<
    (GuestMemoryMmap, ArchMemoryInfo, ShmManager, PayloadConfig),
    StartMicrovmError,
> {
    let mem_size = mem_size << 20;

    #[allow(unused)]
    let (firmware_data, _firmware_size) = if let Some(firmware) = firmware_config {
        let data = std::fs::read(firmware.path.clone()).map_err(StartMicrovmError::FirmwareRead)?;
        let len = data.len();
        (Some(data), Some(len))
    } else if matches!(payload, Payload::Firmware) {
        // The paravirtual BIOS (local patch): no image, only the page under 4 GiB that holds
        // the reset vector, which it jumps from to its code below 1 MiB.
        (None, Some(0x1000))
    } else {
        (None, None)
    };

    #[cfg(target_arch = "x86_64")]
    let (mut arch_mem_info, mut arch_mem_regions) = match payload {
        #[cfg(not(any(feature = "tee", target_os = "windows")))]
        Payload::KernelMmap => {
            let (kernel_guest_addr, kernel_size) = if let Some(kernel_bundle) = kernel_bundle {
                (kernel_bundle.guest_addr, kernel_bundle.size)
            } else {
                return Err(StartMicrovmError::MissingKernelConfig);
            };
            arch::arch_memory_regions(mem_size, Some(kernel_guest_addr), kernel_size, 0, None)
        }
        #[cfg(not(target_os = "windows"))]
        Payload::ExternalKernel(external_kernel) => {
            #[cfg(not(feature = "tee"))]
            let fw = _firmware_size;
            #[cfg(feature = "tee")]
            let fw: Option<(u64, usize)> = None;
            arch::arch_memory_regions(mem_size, None, 0, external_kernel.initramfs_size, fw)
        }
        #[cfg(target_os = "windows")]
        Payload::KernelCopy => arch::arch_memory_regions(mem_size, None, 0, 0, None),
        #[cfg(feature = "tee")]
        Payload::Tee => {
            let (kernel_guest_addr, kernel_size) = if let Some(kernel_bundle) = kernel_bundle {
                (kernel_bundle.guest_addr, kernel_bundle.size)
            } else {
                return Err(StartMicrovmError::MissingKernelConfig);
            };
            arch::arch_memory_regions(
                mem_size,
                Some(kernel_guest_addr),
                kernel_size,
                0,
                firmware_range,
            )
        }
        #[cfg(test)]
        Payload::Empty => arch::arch_memory_regions(mem_size, None, 0, 0, None),
        #[cfg(not(feature = "tee"))]
        Payload::Firmware => arch::arch_memory_regions(mem_size, None, 0, 0, _firmware_size),
        #[cfg(feature = "tee")]
        Payload::Firmware => arch::arch_memory_regions(mem_size, None, 0, 0, None),
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let (mut arch_mem_info, mut arch_mem_regions) = match payload {
        Payload::ExternalKernel(external_kernel) => {
            arch::arch_memory_regions(mem_size, external_kernel.initramfs_size, None)
        }
        _ => arch::arch_memory_regions(mem_size, 0, _firmware_size),
    };

    #[allow(unused_mut)]
    let mut shm_manager = ShmManager::new(&arch_mem_info, pci);

    #[cfg(feature = "tee")]
    let _ = fs_shm_sizes;
    #[cfg(not(feature = "tee"))]
    for (index, shm_size) in fs_shm_sizes.iter().enumerate() {
        if let Some(shm_size) = shm_size {
            shm_manager
                .create_fs_region(index, *shm_size)
                .map_err(StartMicrovmError::ShmCreate)?;
        }
    }
    #[cfg(feature = "gpu")]
    if let Some(size) = gpu_shm_size {
        shm_manager
            .create_gpu_region(size)
            .map_err(StartMicrovmError::ShmCreate)?;
    }
    #[cfg(not(feature = "gpu"))]
    let _ = gpu_shm_size;

    let _ = use_vhost_user;

    // Add SHM regions before creating guest memory
    arch_mem_regions.extend(shm_manager.regions());

    let guest_mem = if use_vhost_user {
        #[cfg(all(feature = "vhost-user", target_os = "linux"))]
        {
            debug!(
                "Creating file-backed memory for vhost-user (regions: {})",
                arch_mem_regions.len()
            );
            // Create file-backed memory regions using memfd
            let regions_with_files: Vec<_> = arch_mem_regions
                .iter()
                .map(|(addr, size)| {
                    debug!(
                        "Creating memfd for region: addr=0x{:x}, size=0x{:x}",
                        addr.0, size
                    );
                    // SAFETY: memfd_create is called with a valid null-terminated C string and valid flags.
                    // File descriptor ownership is transferred to File::from_raw_fd below.
                    let memfd = unsafe {
                        let fd = libc::memfd_create(c"guest_mem".as_ptr(), libc::MFD_CLOEXEC);
                        if fd < 0 {
                            error!("Failed to create memfd: {:?}", io::Error::last_os_error());
                            return Err(io::Error::last_os_error());
                        }
                        if libc::ftruncate(fd, *size as i64) < 0 {
                            error!(
                                "Failed to ftruncate memfd: {:?}",
                                io::Error::last_os_error()
                            );
                            libc::close(fd);
                            return Err(io::Error::last_os_error());
                        }
                        debug!("Created memfd with fd={}", fd);
                        File::from_raw_fd(fd)
                    };

                    let file_offset = FileOffset::new(memfd, 0);
                    Ok((*addr, *size, Some(file_offset)))
                })
                .collect::<Result<Vec<_>, io::Error>>()
                .map_err(|e| {
                    StartMicrovmError::GuestMemoryMmap(format!("memfd creation failed: {e:?}"))
                })?;

            debug!(
                "Created {} file-backed memory regions",
                regions_with_files.len()
            );
            GuestMemoryMmap::from_ranges_with_files(&regions_with_files)
                .map_err(|e| StartMicrovmError::GuestMemoryMmap(format!("{e:?}")))?
        }
        #[cfg(not(all(feature = "vhost-user", target_os = "linux")))]
        unreachable!()
    } else {
        GuestMemoryMmap::from_ranges(&arch_mem_regions)
            .map_err(|e| StartMicrovmError::GuestMemoryMmap(format!("{e:?}")))?
    };

    let LoadedPayload {
        guest_mem,
        entry_addr,
        initrd_config,
        kernel_cmdline: cmdline,
        pvh,
    } = load_payload(
        kernel_bundle,
        #[cfg(feature = "tee")]
        qboot_bundle,
        #[cfg(feature = "tee")]
        initrd_bundle,
        use_vhost_user,
        guest_mem,
        &arch_mem_info,
        payload,
    )?;

    // Only write firmware if data exists AND this isn't an ExternalKernel payload
    // (ExternalKernel does direct kernel boot and doesn't use EFI firmware)
    #[cfg(not(target_os = "windows"))]
    if !matches!(payload, Payload::ExternalKernel(_))
        && let Some(firmware_data) = firmware_data.as_ref()
    {
        guest_mem
            .write(firmware_data, GuestAddress(arch_mem_info.firmware_addr))
            .map_err(StartMicrovmError::FirmwareInvalidAddress)?;
    }

    let payload_config = PayloadConfig {
        entry_addr,
        initrd_config,
        kernel_cmdline: cmdline,
        pvh,
    };

    arch_mem_info.guest_last_addr = guest_mem.last_addr().raw_value();

    Ok((guest_mem, arch_mem_info, shm_manager, payload_config))
}

#[cfg(all(target_arch = "x86_64", any(not(feature = "tee"), feature = "tdx")))]
fn load_cmdline(vmm: &Vmm) -> std::result::Result<(), StartMicrovmError> {
    kernel::loader::load_cmdline(
        vmm.guest_memory(),
        GuestAddress(arch::x86_64::layout::CMDLINE_START),
        &vmm.kernel_cmdline
            .as_cstring()
            .map_err(StartMicrovmError::LoadCommandline)?,
    )
    .map_err(StartMicrovmError::LoadCommandline)
}

#[cfg(all(target_os = "linux", not(feature = "tee")))]
pub(crate) fn setup_vm(
    guest_memory: &GuestMemoryMmap,
    _arch_mem_info: &mut ArchMemoryInfo,
    _nested_enabled: bool,
) -> std::result::Result<Vm, StartMicrovmError> {
    let kvm = KvmContext::new()
        .map_err(Error::KvmContext)
        .map_err(StartMicrovmError::Internal)?;
    let mut vm = Vm::new(kvm.fd())
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    vm.memory_init(guest_memory, kvm.max_memslots())
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    Ok(vm)
}

#[cfg(all(target_os = "windows", not(feature = "tee")))]
pub(crate) fn setup_vm(
    guest_memory: &GuestMemoryMmap,
    vcpu_count: u8,
) -> std::result::Result<Vm, StartMicrovmError> {
    let mut vm = Vm::new(vcpu_count)
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    vm.memory_init(guest_memory)
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    Ok(vm)
}

#[cfg(all(feature = "tee", target_arch = "x86_64"))]
fn validate_tee_config(tee: Tee) -> std::result::Result<(), StartMicrovmError> {
    match tee {
        #[cfg(feature = "amd-sev")]
        Tee::Snp => Ok(()),
        #[cfg(feature = "tdx")]
        Tee::Tdx => Ok(()),
        _ => Err(StartMicrovmError::InvalidTee),
    }
}

#[cfg(all(feature = "tee", not(target_arch = "x86_64")))]
fn validate_tee_config(_tee: Tee) -> std::result::Result<(), StartMicrovmError> {
    Err(StartMicrovmError::InvalidTee)
}

#[cfg(all(target_os = "linux", feature = "tee"))]
pub(crate) fn setup_vm(
    kvm: &KvmContext,
    guest_memory: &GuestMemoryMmap,
    resources: &super::resources::VmResources,
    #[cfg(feature = "tdx")] _sender: Sender<WorkerMessage>,
) -> std::result::Result<Vm, StartMicrovmError> {
    validate_tee_config(resources.tee_config().tee)?;

    let mut vm = Vm::new(
        kvm.fd(),
        resources.tee_config(),
        #[cfg(feature = "tdx")]
        _sender,
    )
    .map_err(Error::Vm)
    .map_err(StartMicrovmError::Internal)?;
    vm.memory_init(guest_memory, kvm.max_memslots())
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    Ok(vm)
}
#[cfg(target_os = "macos")]
pub(crate) fn setup_vm(
    guest_memory: &GuestMemoryMmap,
    arch_mem_info: &mut ArchMemoryInfo,
    nested_enabled: bool,
) -> std::result::Result<Vm, StartMicrovmError> {
    let mut vm = Vm::new(arch_mem_info, nested_enabled)
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    vm.memory_init(guest_memory)
        .map_err(Error::Vm)
        .map_err(StartMicrovmError::Internal)?;
    Ok(vm)
}

/// Sets up the serial device.
pub fn setup_serial_device(
    event_manager: &mut EventManager,
    input: Option<Box<dyn devices::legacy::ReadableFd + Send>>,
    out: Option<Box<dyn io::Write + Send>>,
) -> std::result::Result<Arc<Mutex<Serial>>, StartMicrovmError> {
    let interrupt_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK)
        .map_err(Error::EventFd)
        .map_err(StartMicrovmError::Internal)?;
    let has_input = input.is_some();
    let serial = Arc::new(Mutex::new(Serial::new(interrupt_evt, out, input)));
    if has_input && let Err(e) = event_manager.add_subscriber(serial.clone()) {
        warn!("Could not add serial input event to epoll: {e:?}");
    }
    Ok(serial)
}

/// The TPM over the permanent state in `vm_resources.tpm_state`, or the snapshot's TPM for a
/// restore, its CRB interface on the MMIO bus (local patch, see VENDOR.md); none without a file.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "tpm"))]
fn attach_tpm(
    vm_resources: &VmResources,
    mmio_device_manager: &mut MMIODeviceManager,
) -> std::result::Result<Option<Arc<Mutex<devices::legacy::TpmCrb>>>, StartMicrovmError> {
    let Some(path) = vm_resources.tpm_state.as_deref() else {
        return Ok(None);
    };
    // A restore starts the TPM on the snapshot's state directly.
    #[cfg(feature = "snapshot")]
    let saved = match &vm_resources.restore_from {
        Some(dir) => {
            let restore = |e: String| {
                StartMicrovmError::Restore(format!("the snapshot in {}: {e}", dir.display()))
            };
            let saved = super::snapshot::read_state(dir)
                .map_err(|e| restore(format!("reading the snapshot: {e}")))?;
            let tpm = saved.legacy.tpm.ok_or_else(|| {
                restore("restoring the devices: the snapshot has no TPM, the VM has one".into())
            })?;
            Some(tpm)
        }
        None => None,
    };
    #[cfg(not(feature = "snapshot"))]
    let saved = None;
    let start = arch::x86_64::layout::TPM_CRB_START;
    let tpm = devices::legacy::TpmCrb::new(path, start, saved.as_ref())
        .map_err(StartMicrovmError::Tpm)?;
    let tpm = Arc::new(Mutex::new(tpm));
    mmio_device_manager
        .bus
        .insert(tpm.clone(), start, arch::x86_64::layout::TPM_CRB_SIZE)
        .map_err(|e| StartMicrovmError::Tpm(io::Error::other(format!("{e:?}"))))?;
    Ok(Some(tpm))
}

/// Without the `tpm` feature there is no TPM to attach.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(feature = "tpm")))]
fn attach_tpm(
    vm_resources: &VmResources,
    _mmio_device_manager: &mut MMIODeviceManager,
) -> std::result::Result<Option<()>, StartMicrovmError> {
    match vm_resources.tpm_state {
        None => Ok(None),
        Some(_) => Err(StartMicrovmError::Tpm(io::Error::other(
            "this libkrun is built without the `tpm` feature",
        ))),
    }
}

/// The UEFI variables of a machine with a store file (local patch, see VENDOR.md): the variable
/// service on the host (vk-uefi-vars) and the fw_cfg file the firmware finds it through, or,
/// to restore a snapshot taken with it (whose firmware drives a flash) or without the
/// `uefi-vars` feature, the variable store flash. Neither without a file.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[allow(clippy::type_complexity)]
fn attach_uefi_vars(
    vm_resources: &VmResources,
    #[cfg_attr(not(feature = "uefi-vars"), allow(unused_variables))] guest_memory: &GuestMemoryMmap,
    mmio_device_manager: &mut MMIODeviceManager,
    #[cfg_attr(not(feature = "uefi-vars"), allow(unused_variables))]
    pio_device_manager: &mut PortIODeviceManager,
) -> std::result::Result<
    (Option<Arc<Mutex<devices::legacy::Flash>>>, UefiVarsDevice),
    StartMicrovmError,
> {
    let Some(path) = vm_resources.uefi_vars.as_deref() else {
        return Ok((None, None));
    };
    #[cfg(feature = "uefi-vars")]
    {
        // A snapshot taken with the flash restores with the flash; one taken with the service
        // restores the service's state.
        #[cfg(feature = "snapshot")]
        let (flash_snapshot, state) = match &vm_resources.restore_from {
            Some(dir) => {
                let saved = super::snapshot::read_state(dir).map_err(|e| {
                    StartMicrovmError::Restore(format!("the snapshot in {}: {e}", dir.display()))
                })?;
                (saved.legacy.flash.is_some(), saved.legacy.uefi_vars)
            }
            None => (false, None),
        };
        #[cfg(not(feature = "snapshot"))]
        let (flash_snapshot, state) = (false, None);
        if !flash_snapshot {
            return attach_uefi_vars_service(
                path,
                state,
                guest_memory,
                mmio_device_manager,
                pio_device_manager,
            );
        }
    }
    Ok((
        attach_uefi_vars_flash(Some(path), mmio_device_manager)?,
        None,
    ))
}

/// The UEFI variable service's device over the store file `path`, with a snapshot's `state`,
/// and the fw_cfg file the firmware finds it through.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "uefi-vars"))]
#[allow(clippy::type_complexity)]
fn attach_uefi_vars_service(
    path: &std::path::Path,
    state: Option<devices::legacy::UefiVarsState>,
    guest_memory: &GuestMemoryMmap,
    mmio_device_manager: &mut MMIODeviceManager,
    pio_device_manager: &mut PortIODeviceManager,
) -> std::result::Result<
    (Option<Arc<Mutex<devices::legacy::Flash>>>, UefiVarsDevice),
    StartMicrovmError,
> {
    let start = arch::x86_64::layout::UEFI_VARS_START;
    let vars = devices::legacy::UefiVars::new(path, guest_memory.clone(), state.as_ref())
        .map_err(StartMicrovmError::UefiVars)?;
    let vars = Arc::new(Mutex::new(vars));
    mmio_device_manager
        .bus
        .insert(vars.clone(), start, devices::legacy::UEFI_VARS_SIZE)
        .map_err(|e| StartMicrovmError::UefiVars(io::Error::other(format!("{e:?}"))))?;
    // HARDWARE_INFO_HEADER (type 2, QEMU UEFI vars; size) and SIMPLE_INFO (its address).
    let mut info = Vec::new();
    info.extend_from_slice(&2u64.to_le_bytes());
    info.extend_from_slice(&8u64.to_le_bytes());
    info.extend_from_slice(&start.to_le_bytes());
    let fw_cfg = devices::legacy::FwCfg::new(vec![("etc/hardware-info".into(), info)]);
    pio_device_manager
        .io_bus
        .insert(
            Arc::new(Mutex::new(fw_cfg)),
            devices::legacy::FW_CFG_PORT,
            devices::legacy::FW_CFG_PORT_LEN,
        )
        .map_err(|e| StartMicrovmError::UefiVars(io::Error::other(format!("{e:?}"))))?;
    Ok((None, Some(vars)))
}

/// The UEFI variable service device, where the feature has one.
#[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "uefi-vars"))]
type UefiVarsDevice = Option<Arc<Mutex<devices::legacy::UefiVars>>>;
#[cfg(all(
    target_arch = "x86_64",
    target_os = "linux",
    not(feature = "uefi-vars")
))]
type UefiVarsDevice = Option<()>;

/// The UEFI variable store flash over `path`, on the MMIO bus where the firmware looks for it
/// (local patch, see VENDOR.md); none without a file.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn attach_uefi_vars_flash(
    path: Option<&std::path::Path>,
    mmio_device_manager: &mut MMIODeviceManager,
) -> std::result::Result<Option<Arc<Mutex<devices::legacy::Flash>>>, StartMicrovmError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(StartMicrovmError::UefiVars)?;
    let flash = devices::legacy::Flash::new(file, arch::x86_64::layout::UEFI_VARS_FLASH_BLOCK)
        .map_err(StartMicrovmError::UefiVars)?;
    let len = flash.len();
    let flash = Arc::new(Mutex::new(flash));
    mmio_device_manager
        .bus
        .insert(
            flash.clone(),
            arch::x86_64::layout::UEFI_VARS_FLASH_START,
            len,
        )
        .map_err(|e| StartMicrovmError::UefiVars(io::Error::other(format!("{e:?}"))))?;
    Ok(Some(flash))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn attach_legacy_devices(
    vm: &Vm,
    split_irqchip: bool,
    pio_device_manager: &mut PortIODeviceManager,
    mmio_device_manager: &mut MMIODeviceManager,
    intc: Option<Arc<Mutex<IrqChipDevice>>>,
) -> std::result::Result<(), StartMicrovmError> {
    pio_device_manager
        .register_devices()
        .map_err(Error::LegacyIOBus)
        .map_err(StartMicrovmError::Internal)?;

    if split_irqchip {
        mmio_device_manager
            .register_mmio_ioapic(intc)
            .map_err(Error::RegisterMMIODevice)
            .map_err(StartMicrovmError::Internal)?;
    }

    macro_rules! register_irqfd_evt {
        ($evt: ident, $index: expr_2021) => {{
            vm.fd()
                .register_irqfd(&pio_device_manager.$evt, $index)
                .map_err(|e| {
                    Error::LegacyIOBus(device_manager::legacy::Error::EventFd(
                        io::Error::from_raw_os_error(e.errno()),
                    ))
                })
                .map_err(StartMicrovmError::Internal)?;
        }};
    }

    register_irqfd_evt!(com_evt_1, 4);
    register_irqfd_evt!(com_evt_2, 3);
    register_irqfd_evt!(com_evt_3, 4);
    register_irqfd_evt!(com_evt_4, 3);
    register_irqfd_evt!(kbd_evt, 1);
    register_irqfd_evt!(rtc_evt, arch::x86_64::layout::RTC_GSI);
    register_irqfd_evt!(sci_evt, arch::x86_64::layout::SCI_GSI);
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "windows"))]
fn attach_legacy_devices_whp(
    pio_device_manager: &mut PortIODeviceManager,
    mmio_device_manager: &mut MMIODeviceManager,
    intc: Option<Arc<Mutex<IrqChipDevice>>>,
) -> std::result::Result<(), StartMicrovmError> {
    pio_device_manager
        .register_devices()
        .map_err(Error::LegacyIOBus)
        .map_err(StartMicrovmError::Internal)?;

    mmio_device_manager
        .register_mmio_ioapic(intc)
        .map_err(Error::RegisterMMIODevice)
        .map_err(StartMicrovmError::Internal)?;

    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "windows"))]
fn create_vcpus_x86_64_whp(
    vm: &Vm,
    vcpu_config: &VcpuConfig,
    guest_mem: &GuestMemoryMmap,
    entry_addr: GuestAddress,
    io_bus: &devices::Bus,
    exit_evt: &EventFd,
    kernel_boot: bool,
) -> super::Result<Vec<Vcpu>> {
    let mut vcpus = Vec::with_capacity(vcpu_config.vcpu_count as usize);
    for cpu_index in 0..vcpu_config.vcpu_count {
        let mut vcpu = Vcpu::new_x86_64(
            cpu_index,
            vm.whp_vm().clone(),
            guest_mem.clone(),
            io_bus.clone(),
            exit_evt.try_clone().map_err(Error::EventFd)?,
        )
        .map_err(Error::Vcpu)?;
        vcpu.configure_x86_64(guest_mem, entry_addr, kernel_boot)
            .map_err(Error::Vcpu)?;
        vcpus.push(vcpu);
    }
    Ok(vcpus)
}

#[cfg(all(
    any(target_arch = "aarch64", target_arch = "riscv64"),
    target_os = "linux"
))]
fn attach_legacy_devices(
    vm: &Vm,
    mmio_device_manager: &mut MMIODeviceManager,
    kernel_cmdline: &mut kernel::cmdline::Cmdline,
    intc: IrqChip,
    serial: Vec<Arc<Mutex<Serial>>>,
) -> std::result::Result<(), StartMicrovmError> {
    for s in serial {
        mmio_device_manager
            .register_mmio_serial(vm.fd(), kernel_cmdline, intc.clone(), s)
            .map_err(Error::RegisterMMIODevice)
            .map_err(StartMicrovmError::Internal)?;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    mmio_device_manager
        .register_mmio_rtc(vm.fd())
        .map_err(Error::RegisterMMIODevice)
        .map_err(StartMicrovmError::Internal)?;

    Ok(())
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn attach_legacy_devices(
    vm: &Vm,
    mmio_device_manager: &mut MMIODeviceManager,
    kernel_cmdline: &mut kernel::cmdline::Cmdline,
    intc: IrqChip,
    serial: Vec<Arc<Mutex<Serial>>>,
    event_manager: &mut EventManager,
    shutdown_efd: Option<EventFd>,
) -> Result<(), StartMicrovmError> {
    for s in serial {
        mmio_device_manager
            .register_mmio_serial(vm, kernel_cmdline, intc.clone(), s)
            .map_err(Error::RegisterMMIODevice)
            .map_err(StartMicrovmError::Internal)?;
    }

    mmio_device_manager
        .register_mmio_rtc(vm, intc.clone())
        .map_err(Error::RegisterMMIODevice)
        .map_err(StartMicrovmError::Internal)?;

    mmio_device_manager
        .register_mmio_gic(vm, intc.clone())
        .map_err(Error::RegisterMMIODevice)
        .map_err(StartMicrovmError::Internal)?;

    if let Some(shutdown_efd) = shutdown_efd {
        mmio_device_manager
            .register_mmio_gpio(vm, intc.clone(), event_manager, shutdown_efd)
            .map_err(Error::RegisterMMIODevice)
            .map_err(StartMicrovmError::Internal)?;
    }

    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn create_vcpus_x86_64(
    vm: &Vm,
    vcpu_config: &VcpuConfig,
    guest_mem: &GuestMemoryMmap,
    entry_addr: GuestAddress,
    io_bus: &devices::Bus,
    exit_evt: &EventFd,
    kernel_boot: bool,
    pvh: bool,
    #[cfg(feature = "tee")] pm_sender: Sender<WorkerMessage>,
) -> super::Result<Vec<Vcpu>> {
    let mut vcpus = Vec::with_capacity(vcpu_config.vcpu_count as usize);
    for cpu_index in 0..vcpu_config.vcpu_count {
        let mut vcpu = Vcpu::new_x86_64(
            cpu_index,
            vm.fd(),
            vm.supported_cpuid().clone(),
            vm.supported_msrs().clone(),
            io_bus.clone(),
            exit_evt.try_clone().map_err(Error::EventFd)?,
            #[cfg(feature = "tee")]
            pm_sender.clone(),
        )
        .map_err(Error::Vcpu)?;

        vcpu.configure_x86_64(guest_mem, entry_addr, vcpu_config, kernel_boot, pvh)
            .map_err(Error::Vcpu)?;

        vcpus.push(vcpu);
    }
    Ok(vcpus)
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn create_vcpus_aarch64(
    vm: &Vm,
    vcpu_config: &VcpuConfig,
    mem_info: &ArchMemoryInfo,
    entry_addr: GuestAddress,
    exit_evt: &EventFd,
) -> super::Result<Vec<Vcpu>> {
    let mut vcpus = Vec::with_capacity(vcpu_config.vcpu_count as usize);
    for cpu_index in 0..vcpu_config.vcpu_count {
        let mut vcpu = Vcpu::new_aarch64(
            cpu_index,
            vm.fd(),
            exit_evt.try_clone().map_err(Error::EventFd)?,
        )
        .map_err(Error::Vcpu)?;

        vcpu.configure_aarch64(vm.fd(), mem_info, entry_addr)
            .map_err(Error::Vcpu)?;

        vcpus.push(vcpu);
    }
    Ok(vcpus)
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn create_vcpus_aarch64(
    _vm: &Vm,
    vcpu_config: &VcpuConfig,
    mem_info: &ArchMemoryInfo,
    entry_addr: GuestAddress,
    exit_evt: &EventFd,
    vcpu_list: Arc<VcpuList>,
    nested_enabled: bool,
) -> super::Result<Vec<Vcpu>> {
    let mut vcpus = Vec::with_capacity(vcpu_config.vcpu_count as usize);
    let mut boot_senders: HashMap<u64, Sender<u64>> = HashMap::new();

    for cpu_index in 0..vcpu_config.vcpu_count {
        let (boot_sender, boot_receiver) = if cpu_index != 0 {
            let (boot_sender, boot_receiver) = unbounded();
            (Some(boot_sender), Some(boot_receiver))
        } else {
            (None, None)
        };

        let mut vcpu = Vcpu::new_aarch64(
            cpu_index,
            mem_info.ipa_size,
            entry_addr,
            boot_receiver,
            exit_evt.try_clone().map_err(Error::EventFd)?,
            vcpu_list.clone(),
            nested_enabled,
        )
        .map_err(Error::Vcpu)?;

        vcpu.configure_aarch64(mem_info).map_err(Error::Vcpu)?;

        if let Some(boot_sender) = boot_sender {
            boot_senders.insert(vcpu.get_mpidr(), boot_sender);
        }

        vcpus.push(vcpu);
    }

    vcpus[0].set_boot_senders(boot_senders);

    Ok(vcpus)
}

#[cfg(all(target_arch = "riscv64", target_os = "linux"))]
fn create_vcpus_riscv64(
    vm: &Vm,
    vcpu_config: &VcpuConfig,
    guest_mem: &GuestMemoryMmap,
    entry_addr: GuestAddress,
    exit_evt: &EventFd,
) -> super::Result<Vec<Vcpu>> {
    let mut vcpus = Vec::with_capacity(vcpu_config.vcpu_count as usize);
    for cpu_index in 0..vcpu_config.vcpu_count {
        let mut vcpu = Vcpu::new_riscv64(
            cpu_index,
            vm.fd(),
            exit_evt.try_clone().map_err(Error::EventFd)?,
        )
        .map_err(Error::Vcpu)?;

        vcpu.configure_riscv64(vm.fd(), guest_mem, entry_addr)
            .map_err(Error::Vcpu)?;

        vcpus.push(vcpu);
    }
    Ok(vcpus)
}

/// Attaches an virtio mmio device to the device manager.
#[allow(unused)]
pub(crate) fn attach_mmio_device(
    vmm: &mut Vmm,
    id: String,
    intc: IrqChip,
    device: Arc<Mutex<dyn VirtioDevice>>,
) -> std::result::Result<(), device_manager::mmio::Error> {
    let mmio_device = MmioTransport::new(vmm.guest_memory().clone(), intc, device)?;

    let type_id = mmio_device.locked_device().device_type();

    #[cfg(target_os = "linux")]
    let (_mmio_base, _irq) =
        vmm.mmio_device_manager
            .register_mmio_device(vmm.vm.fd(), mmio_device, type_id, id)?;
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let (_mmio_base, _irq) =
        vmm.mmio_device_manager
            .register_mmio_device(mmio_device, type_id, id)?;

    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub(crate) fn attach_pci_device(
    vmm: &mut Vmm,
    _id: String,
    _intc: IrqChip,
    device: Arc<Mutex<dyn VirtioDevice>>,
) -> std::result::Result<(), device_manager::pci::Error> {
    let guest_memory = vmm.guest_memory.clone();
    let vm = vmm.vm.fd_shared();
    vmm.pci_device_manager
        .as_mut()
        .expect("PCI device manager must exist when attaching PCI devices")
        .register_virtio_device(vm, guest_memory, device)?;
    Ok(())
}

#[cfg(windows)]
fn is_valid_handle(h: *mut core::ffi::c_void) -> bool {
    !h.is_null() && h != INVALID_HANDLE_VALUE
}

#[cfg(unix)]
pub fn setup_terminal_raw_mode(
    vmm: &mut Vmm,
    term_fd: Option<BorrowedFd<'_>>,
    handle_signals_by_terminal: bool,
) {
    if let Some(term_fd) = term_fd {
        match term_set_raw_mode(term_fd, handle_signals_by_terminal) {
            Ok(old_mode) => {
                let owned_fd = match term_fd.try_clone_to_owned() {
                    Ok(fd) => fd,
                    Err(e) => {
                        log::error!("Failed to clone terminal fd: {e}");
                        return;
                    }
                };
                vmm.exit_observers.push(Arc::new(Mutex::new(move || {
                    if let Err(e) = term_restore_mode(owned_fd.as_fd(), &old_mode) {
                        log::error!("Failed to restore terminal mode: {e}")
                    }
                })));
            }
            Err(e) => {
                log::error!("Failed to set terminal to raw mode: {e}")
            }
        };
    }
}

#[cfg(target_os = "windows")]
pub fn setup_terminal_raw_mode(
    vmm: &mut Vmm,
    term_handle: Option<BorrowedHandle<'_>>,
    handle_signals_by_terminal: bool,
) {
    if let Some(term_handle) = term_handle {
        match term_set_raw_mode(term_handle, handle_signals_by_terminal) {
            Ok(old_mode) => {
                if let Ok(owned_handle) = term_handle.try_clone_to_owned() {
                    vmm.exit_observers.push(Arc::new(Mutex::new(move || {
                        if let Err(e) = term_restore_mode(owned_handle.as_handle(), &old_mode) {
                            log::error!("Failed to restore terminal mode: {e}");
                        }
                    })));
                }
            }
            Err(e) => {
                log::error!("Failed to set terminal to raw mode: {e}")
            }
        };
    }
}

/// The VGA's registers, which Windows before Vista looks for, on `io_bus` when `wanted`: they
/// stay for the VM's lifetime, as vga.sys reads them after the BIOS is gone (local patch).
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn attach_vga(
    io_bus: &mut devices::Bus,
    wanted: bool,
) -> std::result::Result<(), StartMicrovmError> {
    if !wanted {
        return Ok(());
    }
    io_bus
        .insert(
            Arc::new(Mutex::new(devices::legacy::VgaRegisters::new())),
            devices::legacy::VGA_PORT,
            devices::legacy::VGA_PORT_LEN,
        )
        .map_err(|e| StartMicrovmError::AttachDevice(format!("VGA registers: {e}")))
}

#[cfg(not(target_os = "windows"))]
#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::vmm::vmm_config::kernel_bundle::KernelBundle;

    /// Only a VM that asks for the VGA's registers decodes their ports.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn the_vga_registers_are_attached_only_when_wanted() {
        let mut bus = devices::Bus::new();
        attach_vga(&mut bus, false).unwrap();
        assert!(bus.get_device(0x3c4).is_none());
        attach_vga(&mut bus, true).unwrap();
        assert!(bus.get_device(0x3c4).is_some());
        assert!(bus.get_device(0x3df).is_some());
        assert!(bus.get_device(0x3e0).is_none());
    }

    #[allow(unused)]
    fn default_guest_memory(
        mem_size_mib: usize,
    ) -> std::result::Result<
        (GuestMemoryMmap, ArchMemoryInfo, ShmManager, PayloadConfig),
        StartMicrovmError,
    > {
        let kernel_bundle = KernelBundle {
            host_addr: 0x1000,
            guest_addr: 0x1000,
            entry_addr: 0x1000,
            size: 0x1000,
        };

        create_guest_memory(
            mem_size_mib,
            Some(&kernel_bundle),
            #[cfg(feature = "tee")]
            None,
            #[cfg(feature = "tee")]
            None,
            None,
            &[],
            None,
            false,
            false,
            &Payload::Empty,
            #[cfg(feature = "tee")]
            None,
        )
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn test_create_vcpus_x86_64() {
        let vcpu_count = 2;

        let vcpu_config = VcpuConfig {
            vcpu_count,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            pmu_enabled: false,
            hyperv_enabled: false,
        };

        let (guest_memory, mut arch_memory_info, _shm_manager, _payload_config) =
            default_guest_memory(128).unwrap();
        let vm = setup_vm(&guest_memory, &mut arch_memory_info, false).unwrap();
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();

        // Dummy entry_addr, vcpus will not boot.
        let entry_addr = GuestAddress(0);
        let bus = devices::Bus::new();
        let vcpu_vec = create_vcpus_x86_64(
            &vm,
            &vcpu_config,
            &guest_memory,
            entry_addr,
            &bus,
            &EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            true,
            false,
            #[cfg(feature = "tee")]
            crossbeam_channel::unbounded().0,
        )
        .unwrap();
        assert_eq!(vcpu_vec.len(), vcpu_count as usize);
    }

    #[cfg(feature = "tdx")]
    #[test]
    fn test_tdx_ram_regions_include_memory_above_gap() {
        let low_memory_size = 2 << 20;
        let high_memory_size = 1 << 20;
        let guest_memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), low_memory_size),
            (
                GuestAddress(arch::FIRMWARE_START),
                arch::x86_64::layout::FIRMWARE_SIZE as usize,
            ),
            (
                GuestAddress(arch::x86_64::layout::FIRST_ADDR_PAST_32BITS),
                high_memory_size,
            ),
        ])
        .unwrap();

        let regions = tdx_ram_regions(
            &guest_memory,
            Some((
                arch::FIRMWARE_START,
                arch::FIRMWARE_START + arch::x86_64::layout::FIRMWARE_SIZE,
            )),
        );

        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].guest_addr, 0);
        assert_eq!(regions[0].size, low_memory_size);
        assert_eq!(
            regions[1].guest_addr,
            arch::x86_64::layout::FIRST_ADDR_PAST_32BITS
        );
        assert_eq!(regions[1].size, high_memory_size);
    }

    #[test]
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn test_create_vcpus_aarch64() {
        let (guest_memory, mut arch_memory_info, _shm_manager, _payload_config) =
            default_guest_memory(128).unwrap();
        let vm = setup_vm(&guest_memory, &mut arch_memory_info, false).unwrap();
        let vcpu_count = 2;

        let vcpu_config = VcpuConfig {
            vcpu_count,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            pmu_enabled: false,
            hyperv_enabled: false,
        };

        // Dummy entry_addr, vcpus will not boot.
        let entry_addr = GuestAddress(0);
        let vcpu_vec = create_vcpus_aarch64(
            &vm,
            &vcpu_config,
            &arch_memory_info,
            entry_addr,
            &EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();
        assert_eq!(vcpu_vec.len(), vcpu_count as usize);
    }

    #[test]
    fn test_error_messages() {
        use crate::vmm::builder::StartMicrovmError::*;
        let err = AttachBlockDevice(io::Error::from_raw_os_error(0));
        let _ = format!("{err}{err:?}");

        let err = CreateRateLimiter(io::Error::from_raw_os_error(0));
        let _ = format!("{err}{err:?}");

        let err = Internal(Error::EventFd(io::Error::from_raw_os_error(0)));
        let _ = format!("{err}{err:?}");

        let err = InvalidKernelBundle(vm_memory::mmap::MmapRegionError::InvalidPointer);
        let _ = format!("{err}{err:?}");

        let err = KernelCmdline(String::from("dummy --cmdline"));
        let _ = format!("{err}{err:?}");

        let err = LoadCommandline(kernel::cmdline::Error::TooLarge);
        let _ = format!("{err}{err:?}");

        let err = MicroVMAlreadyRunning;
        let _ = format!("{err}{err:?}");

        let err = MissingKernelConfig;
        let _ = format!("{err}{err:?}");

        let err = MissingMemSizeConfig;
        let _ = format!("{err}{err:?}");

        let err = NetDeviceNotConfigured;
        let _ = format!("{err}{err:?}");

        let err = OpenBlockDevice(io::Error::from_raw_os_error(0));
        let _ = format!("{err}{err:?}");

        let err = RegisterBlockDevice(device_manager::mmio::Error::EventFd(
            io::Error::from_raw_os_error(0),
        ));
        let _ = format!("{err}{err:?}");

        let err = RegisterEvent(EventManagerError::EpollCreate(
            io::Error::from_raw_os_error(0),
        ));
        let _ = format!("{err}{err:?}");

        let err = RegisterNetDevice(device_manager::mmio::Error::EventFd(
            io::Error::from_raw_os_error(0),
        ));
        let _ = format!("{err}{err:?}");

        let err = RegisterVsockDevice(device_manager::mmio::Error::EventFd(
            io::Error::from_raw_os_error(0),
        ));
        let _ = format!("{err}{err:?}");
    }

    #[test]
    fn test_kernel_cmdline_err_to_startuvm_err() {
        let err = StartMicrovmError::from(kernel::cmdline::Error::HasSpace);
        let _ = format!("{err}{err:?}");
    }
}
