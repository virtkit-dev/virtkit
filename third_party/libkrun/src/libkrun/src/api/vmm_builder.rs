use std::marker::PhantomData;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::vmm::VmCtl;
use crate::vmm::Vmm as InnerVmm;
#[cfg(unix)]
use crate::vmm::resources::SerialConsoleConfig;
use crate::vmm::resources::VmResources;
use crate::vmm::vmm_config::machine_config::VmConfig;
use crossbeam_channel::unbounded;
use polly::event_manager::EventManager;
#[cfg(any(
    all(target_arch = "aarch64", target_os = "macos"),
    all(target_arch = "x86_64", target_os = "linux")
))]
use utils::eventfd::EventFd;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use utils::pollable_channel::PollableChannelSender;

use super::device_builders::DeviceManager;
use super::error::VmmError;
use super::payload::Payload;

#[derive(Default)]
pub struct VmmBuilder<'a> {
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    payload: Option<Payload>,
    device_manager: Option<Box<dyn DeviceManager<'a> + 'a>>,
    #[cfg(unix)]
    serial_consoles: Vec<SerialConsoleConfig>,
    kernel_console: Option<String>,
    nested_virt: bool,
    pmu: bool,
    hyperv: bool,
    vm_generation_id: Option<[u8; 16]>,
    system_uuid: Option<[u8; 16]>,
    system_serial: Option<String>,
    uefi_vars: Option<std::path::PathBuf>,
    tpm_state: Option<std::path::PathBuf>,
    restore_from: Option<std::path::PathBuf>,
    cdroms: Vec<std::path::PathBuf>,
    split_irqchip: bool,
    acpi: bool,
    smbios_oem_strings: Vec<String>,
    shutdown_support: bool,
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> VmmBuilder<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn vcpus(mut self, count: u8) -> Result<Self, VmmError> {
        if count == 0 {
            return Err(VmmError::OutOfRange());
        }
        self.vcpus = Some(count);
        Ok(self)
    }

    pub fn ram_mib(mut self, mib: u32) -> Result<Self, VmmError> {
        if mib == 0 {
            return Err(VmmError::OutOfRange());
        }
        self.ram_mib = Some(mib);
        Ok(self)
    }

    pub fn payload(mut self, payload: Payload) -> Self {
        self.payload = Some(payload);
        self
    }

    /// Add devices using their manager's transport.
    ///
    /// PCI devices require ACPI to be enabled with [`VmmBuilder::acpi`].
    pub fn devices(mut self, devices: impl DeviceManager<'a>) -> Self {
        self.device_manager = Some(Box::new(devices));
        self
    }

    pub fn set_kernel_console(mut self, console: &str) -> Self {
        self.kernel_console = Some(console.to_string());
        self
    }

    /// Add a legacy serial console device with the given input and output file descriptors.
    ///
    /// Can be called multiple times to add multiple serial consoles (ttyS0, ttyS1, …).
    /// This is required for FreeBSD guests which use the legacy serial console instead
    /// of the virtio console.
    ///
    /// The descriptors are borrowed, not duplicated. They must remain open and valid
    /// until the VMM exits.
    #[cfg(not(target_os = "windows"))]
    pub fn add_serial_console(
        mut self,
        input_fd: Option<BorrowedFd<'a>>,
        output_fd: Option<BorrowedFd<'a>>,
    ) -> Result<Self, VmmError> {
        let in_fd = input_fd.map_or(-1, |fd| fd.as_raw_fd());
        let out_fd = output_fd.map_or(-1, |fd| fd.as_raw_fd());
        self.serial_consoles.push(SerialConsoleConfig {
            input_fd: in_fd,
            output_fd: out_fd,
        });
        Ok(self)
    }

    pub fn nested_virt(mut self, enabled: bool) -> Self {
        self.nested_virt = enabled;
        self
    }

    /// Expose the guest PMU (local patch, see VENDOR.md): keep Intel's CPUID leaf 0xA as KVM
    /// reports it instead of zeroing it, so KVM's vPMU backs in-guest hardware counters. Off
    /// by default: host counters widen the side-channel surface, so only for trusted guests.
    /// Off, KVM's vPMU is also disabled for the whole VM, which hides it on AMD as well.
    pub fn pmu(mut self, enabled: bool) -> Self {
        self.pmu = enabled;
        self
    }

    /// Present the Hyper-V enlightenments KVM supports (local patch, see VENDOR.md): CPUID
    /// leaves 0x40000000+ as `KVM_GET_SUPPORTED_HV_CPUID` recommends them, with the SynIC
    /// enabled, so a Windows guest takes the paravirtual paths (reference TSC page, synthetic
    /// timers, hypercall TLB flushes and IPIs, relaxed timing). KVM's own leaves move to
    /// 0x40000100. Off by default: Linux guests use KVM's leaves. x86_64 Linux hosts only.
    pub fn hyperv(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.hyperv = enabled;
        Ok(self)
    }

    /// Declare a VM generation ID (local patch, see VENDOR.md): the DSDT gets Microsoft's
    /// `VM_Gen_Counter` device pointing at these 16 bytes in reserved memory. A guest that
    /// tracks it (a Windows domain controller) treats a changed ID as the VM having been
    /// restored or cloned, so keep it across the boots of one disk and change it for a copy.
    /// x86_64 only, and building without [`VmmBuilder::acpi`] is refused.
    pub fn vm_generation_id(mut self, id: Option<[u8; 16]>) -> Result<Self, VmmError> {
        if id.is_some() && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.vm_generation_id = id;
        Ok(self)
    }

    /// Give the system the UUID `uuid`, in RFC 4122 byte order (local patch, see VENDOR.md):
    /// the SMBIOS system information carries it. A guest gets SMBIOS tables if it has a system
    /// UUID, a [`VmmBuilder::system_serial`] or Hyper-V enlightenments. Without a system UUID,
    /// the tables carry a nil UUID. The guest's OS and management tools identify the machine by
    /// its system UUID: keep the same UUID across the boots of one disk and across a restore,
    /// and use a new UUID for a copy that boots fresh. x86_64 only.
    pub fn system_uuid(mut self, uuid: [u8; 16]) -> Self {
        self.system_uuid = Some(uuid);
        self
    }

    /// Give the system the serial number `serial` (local patch, see VENDOR.md), carried by the
    /// SMBIOS system information beside [`VmmBuilder::system_uuid`]. It must not be empty or
    /// contain a NUL. Building the VM fails if the tables do not fit in the 60 KiB they have.
    /// x86_64 only.
    pub fn system_serial(mut self, serial: &str) -> Result<Self, VmmError> {
        if !cfg!(target_arch = "x86_64") || serial.is_empty() || serial.contains('\0') {
            return Err(VmmError::InvalidParam());
        }
        self.system_serial = Some(serial.to_string());
        Ok(self)
    }

    /// Back the UEFI variable store with `path` (local patch, see VENDOR.md): a flash device
    /// at [`arch::x86_64::layout::UEFI_VARS_FLASH_START`] holding the file's contents, which
    /// the guest's writes change in place. The file is a variable store image (an OVMF
    /// `VARS.fd`, 528 KiB for a 4 MiB build); the firmware keeps its UEFI variables there
    /// across boots. x86_64 only.
    pub fn uefi_vars(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.uefi_vars = Some(path.into());
        self
    }

    /// Give the guest a TPM 2.0 (local patch, see VENDOR.md, `tpm` feature): vk-tpm behind a
    /// CRB interface at [`arch::x86_64::layout::TPM_CRB_START`], declared in the ACPI tables,
    /// its permanent state in `path` (a new TPM, manufactured on first use, when the file is
    /// missing; one that cannot be read, or that is not vk-tpm's, fails the TPM). Keep the file
    /// with the machine's disks; a [`VmmBuilder::restore_from`] writes the snapshot's permanent
    /// state to it. x86_64 only.
    #[cfg(feature = "tpm")]
    pub fn tpm_state(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.tpm_state = Some(path.into());
        self
    }

    /// Attach up to two ISO images as read-only IDE CD drives (local patch, see VENDOR.md).
    /// The first drive is the primary IDE master. The second drive is the secondary IDE master.
    /// Their controller is always PCI device [`crate::CDROM_PCI_DEVICE`]. The paravirtual BIOS
    /// still boots from disk. To boot the first ISO, use [`Payload::pv_bios_cdroms`] instead.
    /// The two methods cannot be combined. Both require x86_64 Linux with ACPI and PCI enabled.
    pub fn cdroms(mut self, cdroms: &[impl AsRef<std::path::Path>]) -> Self {
        self.cdroms = cdroms.iter().map(|c| c.as_ref().to_path_buf()).collect();
        self
    }

    /// Start the VM from the snapshot in `dir` ([`VmmHandle::snapshot`]) instead of booting
    /// its payload: the VM must be configured as the snapshotted one was, the same memory and
    /// the same devices in the same order, but for its [`VmmBuilder::vm_generation_id`], which
    /// must be new if the snapshotted VM had one (local patch).
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
    pub fn restore_from(mut self, dir: std::path::PathBuf) -> Self {
        self.restore_from = Some(dir);
        self
    }

    pub fn split_irqchip(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.split_irqchip = enabled;
        Ok(self)
    }

    /// Enable ACPI table generation for x86_64 guests.
    ///
    /// When disabled (the default), virtio-mmio devices are passed on the kernel
    /// command line and SMP uses the MP table. When enabled, devices and the PCI
    /// host bridge are described in ACPI and the RSDP is published in boot parameters.
    pub fn acpi(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.acpi = enabled;
        Ok(self)
    }

    pub fn add_smbios_oem_string(mut self, s: &str) -> Self {
        self.smbios_oem_strings.push(s.to_string());
        self
    }

    /// Enable the optional guest shutdown device.
    ///
    /// When enabled on aarch64 macOS, [`VmmHandle::shutdown`] signals the
    /// guest through the PL061 GPIO device. On x86_64 Linux (local patch, see
    /// VENDOR.md) it presses the ACPI fixed-feature power button, which needs
    /// [`VmmBuilder::acpi`]: building without it is refused. The device is not attached by default. On other
    /// platforms, shutdown remains unsupported.
    pub fn shutdown_support(mut self, enabled: bool) -> Self {
        self.shutdown_support = enabled;
        self
    }

    pub fn build(self) -> Result<Vmm<'a>, VmmError> {
        build_vm(self).inspect_err(|e| log::error!("{e}"))
    }
}

enum VmmInner {
    Vmm {
        #[allow(dead_code)]
        vmm: Arc<Mutex<InnerVmm>>,
        event_manager: EventManager,
        #[allow(dead_code)]
        _worker_sender: crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        #[cfg(any(
            all(target_arch = "aarch64", target_os = "macos"),
            all(target_arch = "x86_64", target_os = "linux")
        ))]
        shutdown_efd: Option<EventFd>,
    },
    #[cfg(feature = "aws-nitro")]
    Nitro(aws_nitro::enclave::NitroEnclave),
}

pub struct Vmm<'a> {
    inner: VmmInner,
    _lifetime: PhantomData<&'a ()>,
}

/// Handle to the inner VMM, usable from another thread while the
/// event loop runs on the main thread via [`Vmm::run`].
///
/// Obtain via [`Vmm::handle`] before calling `run()`.
// FIXME: make Vmm::run() non-blocking (requires making EventManager Send)
// so that run() returns a RunningVmm with wait(). Then this handle
// can be obtained from RunningVmm instead of requiring a pre-run call.
pub struct VmmHandle {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    vm_ctl_tx: PollableChannelSender<VmCtl>,
    #[cfg(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "linux")
    ))]
    shutdown_efd: Option<EventFd>,
}

impl Clone for VmmHandle {
    fn clone(&self) -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            vm_ctl_tx: self.vm_ctl_tx.clone(),
            #[cfg(any(
                all(target_arch = "aarch64", target_os = "macos"),
                all(target_arch = "x86_64", target_os = "linux")
            ))]
            shutdown_efd: self
                .shutdown_efd
                .as_ref()
                .map(|efd| efd.try_clone().expect("dup shutdown_efd")),
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl VmmHandle {
    /// Pause the VM; returns once its vCPUs are parked, or with why they are not.
    pub fn pause(&self) -> Result<(), VmmError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.vm_ctl("pause", VmCtl::Pause)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Err(VmmError::FeatureDisabled())
    }

    /// Resume a paused VM; returns once its vCPUs run, or with why they do not.
    pub fn resume(&self) -> Result<(), VmmError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.vm_ctl("resume", VmCtl::Resume)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Err(VmmError::FeatureDisabled())
    }

    /// Pause the VM and write its snapshot to `dir`; returns once it is written. The VM stays
    /// paused: [`VmmHandle::resume`] it, or [`VmmHandle::quit`] (local patch).
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
    pub fn snapshot(&self, dir: &std::path::Path) -> Result<(), VmmError> {
        self.vm_ctl("snapshot", |reply| {
            VmCtl::Snapshot(dir.to_path_buf(), reply)
        })
    }

    /// End the VM as a guest power-off does: devices flush, the process exits.
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "snapshot"))]
    pub fn quit(&self) -> Result<(), VmmError> {
        self.vm_ctl_tx
            .send(VmCtl::Quit)
            .map_err(|e| VmmError::Internal(format!("quit: {e}")))
    }

    /// Signal the guest to perform an orderly ACPI shutdown.
    ///
    /// This requires [`VmmBuilder::shutdown_support`] to have been enabled
    /// before building the VMM. On aarch64 macOS it writes to the GPIO
    /// device's eventfd, which triggers a restart-key press in the guest; on
    /// x86_64 Linux, to the ACPI PM device's power button. On
    /// other platforms, or when support was not enabled, it returns
    /// [`VmmError::FeatureDisabled`].
    pub fn shutdown(&self) -> Result<(), VmmError> {
        #[cfg(any(
            all(target_arch = "aarch64", target_os = "macos"),
            all(target_arch = "x86_64", target_os = "linux")
        ))]
        {
            let Some(shutdown_efd) = &self.shutdown_efd else {
                return Err(VmmError::FeatureDisabled());
            };
            shutdown_efd
                .write(1)
                .map_err(|e| VmmError::Internal(format!("shutdown: {e}")))
        }
        #[cfg(not(any(
            all(target_arch = "aarch64", target_os = "macos"),
            all(target_arch = "x86_64", target_os = "linux")
        )))]
        Err(VmmError::FeatureDisabled())
    }
}

impl VmmHandle {
    /// Send the event loop the request `make` builds around a reply channel, and wait for
    /// its outcome.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn vm_ctl(
        &self,
        what: &str,
        make: impl FnOnce(crossbeam_channel::Sender<Result<(), String>>) -> VmCtl,
    ) -> Result<(), VmmError> {
        let (tx, rx) = crossbeam_channel::bounded(1);
        self.vm_ctl_tx
            .send(make(tx))
            .map_err(|e| VmmError::Internal(format!("{what}: {e}")))?;
        rx.recv()
            .map_err(|e| VmmError::Internal(format!("{what}: {e}")))?
            .map_err(VmmError::Internal)
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> Vmm<'a> {
    /// Obtain a thread-safe handle to the inner VMM.
    ///
    /// Must be called before [`run`](Self::run) which consumes `self`.
    /// The handle can be moved to another thread for pause/resume.
    pub fn handle(&self) -> Result<VmmHandle, VmmError> {
        match &self.inner {
            VmmInner::Vmm {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                vmm,
                #[cfg(any(
                    all(target_arch = "aarch64", target_os = "macos"),
                    all(target_arch = "x86_64", target_os = "linux")
                ))]
                shutdown_efd,
                ..
            } => Ok(VmmHandle {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                vm_ctl_tx: vmm.lock().unwrap().vm_ctl_sender(),
                #[cfg(any(
                    all(target_arch = "aarch64", target_os = "macos"),
                    all(target_arch = "x86_64", target_os = "linux")
                ))]
                shutdown_efd: shutdown_efd
                    .as_ref()
                    .map(|efd| efd.try_clone().expect("dup shutdown_efd")),
            }),
            #[cfg(feature = "aws-nitro")]
            VmmInner::Nitro(_) => Err(VmmError::FeatureDisabled()),
        }
    }

    pub fn run(self) {
        match self.inner {
            VmmInner::Vmm {
                mut event_manager, ..
            } => loop {
                if let Err(e) = event_manager.run() {
                    log::error!("fatal event loop error: {e:?}");
                    return;
                }
            },
            #[cfg(feature = "aws-nitro")]
            VmmInner::Nitro(enclave) => {
                let exit_code = enclave.run().unwrap_or_else(|e| {
                    log::error!("Error running nitro enclave: {e}");
                    -libc::EINVAL
                });
                unsafe { libc::_exit(exit_code) }
            }
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
pub fn check_nested_virt() -> bool {
    #[cfg(target_os = "macos")]
    {
        hvf::check_nested_virt().unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs;
        let paths = [
            "/sys/module/kvm_intel/parameters/nested",
            "/sys/module/kvm_amd/parameters/nested",
        ];
        paths.iter().any(|path| {
            fs::read_to_string(path).is_ok_and(|contents| {
                let val = contents.trim();
                val == "1" || val.eq_ignore_ascii_case("Y")
            })
        })
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
}

fn build_vm(builder_cfg: VmmBuilder<'_>) -> Result<Vmm<'_>, VmmError> {
    use super::payload::PayloadKind;

    let vcpus_count = builder_cfg
        .vcpus
        .ok_or_else(|| VmmError::MissingConfig("vcpus not set".into()))?;
    let ram_mib = builder_cfg
        .ram_mib
        .ok_or_else(|| VmmError::MissingConfig("ram_mib not set".into()))?;
    let payload = builder_cfg
        .payload
        .ok_or_else(|| VmmError::MissingConfig("payload not set".into()))?;

    #[cfg(feature = "aws-nitro")]
    if let PayloadKind::Nitro(nitro_config) = payload.kind {
        let enclave = nitro_config
            .into_enclave(vcpus_count, ram_mib as usize)
            .map_err(|e| VmmError::MissingConfig(e.to_string()))?;
        return Ok(Vmm {
            inner: VmmInner::Nitro(enclave),
            _lifetime: PhantomData,
        });
    }

    let pci_enabled = builder_cfg
        .device_manager
        .as_ref()
        .is_some_and(|manager| manager.uses_pci());
    if (pci_enabled || builder_cfg.vm_generation_id.is_some()) && !builder_cfg.acpi {
        return Err(VmmError::InvalidParam());
    }
    // The split irqchip's userspace IOAPIC and virtio-pci MSI-X cannot share KVM's GSI routing
    // table (local patch, see VENDOR.md).
    if pci_enabled && builder_cfg.split_irqchip {
        log::error!("PCI devices require the in-kernel irqchip, not the split irqchip");
        return Err(VmmError::InvalidParam());
    }
    // On x86_64 Linux the shutdown device is the ACPI power button: without ACPI the guest
    // would never see it, and `VmmHandle::shutdown` would succeed doing nothing.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if builder_cfg.shutdown_support && !builder_cfg.acpi {
        return Err(VmmError::InvalidParam());
    }

    let device_manager = builder_cfg
        .device_manager
        .ok_or_else(|| VmmError::MissingConfig("no device manager set".into()))?;

    let mut vm_resources = VmResources::default();
    vm_resources
        .set_vm_config(&VmConfig {
            vcpu_count: Some(vcpus_count),
            mem_size_mib: Some(ram_mib as usize),
            ht_enabled: Some(false),
            cpu_template: None,
        })
        .map_err(|e| {
            log::error!("vm config: {e:?}");
            VmmError::InvalidParam()
        })?;

    if !builder_cfg.cdroms.is_empty() {
        if !cfg!(all(target_arch = "x86_64", target_os = "linux"))
            || !builder_cfg.acpi
            || !pci_enabled
            || builder_cfg.cdroms.len() > 2
            || matches!(&payload.kind, PayloadKind::PvBios { cdroms, .. } if !cdroms.is_empty())
        {
            return Err(VmmError::InvalidParam());
        }
        vm_resources.cdroms = builder_cfg.cdroms.clone();
    }
    match payload.kind {
        PayloadKind::Kernel { bundle } => {
            vm_resources.kernel_bundle = Some(bundle);
        }
        PayloadKind::External { kernel } => {
            vm_resources.external_kernel = Some(kernel);
        }
        PayloadKind::Firmware { path } => {
            vm_resources
                .set_firmware_config(crate::vmm::vmm_config::firmware::FirmwareConfig { path });
        }
        PayloadKind::PvBios {
            cdroms,
            vga,
            legacy_isa,
        } => {
            if !cfg!(all(target_arch = "x86_64", target_os = "linux"))
                || !builder_cfg.acpi
                || cdroms.len() > 2
                // The IDE controller holding the CD drives is a PCI function.
                || (!cdroms.is_empty() && !pci_enabled)
            {
                return Err(VmmError::InvalidParam());
            }
            vm_resources.pv_bios = true;
            if !cdroms.is_empty() {
                vm_resources.pv_bios_boots_cdrom = true;
                vm_resources.cdroms = cdroms;
            }
            vm_resources.pv_bios_vga = vga;
            vm_resources.pv_bios_legacy_isa = legacy_isa;
        }
        #[cfg(feature = "tee")]
        PayloadKind::Tee {
            bundle,
            qboot_bundle,
            initrd_bundle,
            tee_config_path,
            #[cfg(feature = "tdx")]
            firmware_path,
        } => {
            vm_resources.kernel_bundle = Some(bundle);
            if let Some(qboot_bundle) = qboot_bundle {
                vm_resources.set_qboot_bundle(qboot_bundle).map_err(|e| {
                    log::error!("qboot bundle: {e}");
                    VmmError::InvalidParam()
                })?;
            }
            #[cfg(feature = "tdx")]
            if let Some(path) = firmware_path {
                vm_resources.set_tee_firmware_config(
                    crate::vmm::vmm_config::firmware::TeeFirmwareConfig {
                        fw_type: crate::vmm::vmm_config::firmware::TeeFirmwareType::TdShim,
                        path,
                    },
                );
            }
            vm_resources.set_initrd_bundle(initrd_bundle);
            vm_resources.set_tee_config(tee_config_path).map_err(|e| {
                log::error!("tee config: {e:?}");
                VmmError::InvalidParam()
            })?;
        }
        #[cfg(feature = "aws-nitro")]
        PayloadKind::Nitro(_) => unreachable!("handled above"),
    }

    vm_resources.kernel_cmdline.prolog = Some(payload.cmdline);

    vm_resources.nested_enabled = builder_cfg.nested_virt;
    vm_resources.pmu_enabled = builder_cfg.pmu;
    vm_resources.hyperv_enabled = builder_cfg.hyperv;
    vm_resources.vm_generation_id = builder_cfg.vm_generation_id;
    vm_resources.system_uuid = builder_cfg.system_uuid;
    vm_resources.system_serial = builder_cfg.system_serial;
    vm_resources.uefi_vars = builder_cfg.uefi_vars;
    vm_resources.tpm_state = builder_cfg.tpm_state;
    vm_resources.restore_from = builder_cfg.restore_from;
    vm_resources.split_irqchip = builder_cfg.split_irqchip;
    vm_resources.acpi_enabled = builder_cfg.acpi;
    if !builder_cfg.smbios_oem_strings.is_empty() {
        vm_resources.smbios_oem_strings = Some(builder_cfg.smbios_oem_strings);
    }

    if let Some(console) = builder_cfg.kernel_console {
        vm_resources.kernel_console = Some(console);
    }

    #[cfg(unix)]
    {
        vm_resources.serial_consoles = builder_cfg.serial_consoles;
    }

    let mut event_manager =
        EventManager::new().map_err(|e| VmmError::Internal(format!("{e:?}")))?;

    let (sender, receiver) = unbounded();

    #[cfg(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "linux")
    ))]
    let shutdown_efd = if builder_cfg.shutdown_support {
        Some(EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(|_| VmmError::ResourceAlloc())?)
    } else {
        None
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "linux")
    )))]
    let _ = builder_cfg.shutdown_support;

    let inner = crate::vmm::builder::build_microvm(
        &vm_resources,
        &mut event_manager,
        #[cfg(any(
            all(target_arch = "aarch64", target_os = "macos"),
            all(target_arch = "x86_64", target_os = "linux")
        ))]
        shutdown_efd
            .as_ref()
            .map(|efd| EventFd::try_clone(efd).expect("dup shutdown_efd")),
        #[cfg(not(any(
            all(target_arch = "aarch64", target_os = "macos"),
            all(target_arch = "x86_64", target_os = "linux")
        )))]
        None,
        sender.clone(),
        device_manager,
    )
    .map_err(|e| VmmError::BootError(format!("{e:?}")))?;

    let needs_worker = {
        #[cfg(any(feature = "amd-sev", feature = "tdx"))]
        {
            true
        }
        #[cfg(not(any(feature = "amd-sev", feature = "tdx")))]
        {
            #[cfg(target_arch = "x86_64")]
            {
                builder_cfg.split_irqchip
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                false
            }
        }
    };

    if needs_worker {
        crate::vmm::worker::start_worker_thread(inner.clone(), receiver.clone())
            .map_err(|e| VmmError::Internal(format!("worker thread: {e}")))?;
    } else {
        let _ = receiver;
    }

    Ok(Vmm {
        inner: VmmInner::Vmm {
            vmm: inner,
            event_manager,
            _worker_sender: sender,
            #[cfg(any(
                all(target_arch = "aarch64", target_os = "macos"),
                all(target_arch = "x86_64", target_os = "linux")
            ))]
            shutdown_efd,
        },
        _lifetime: PhantomData,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// `pause` and `resume` wait for the event loop's answer, and return its error.
    #[test]
    fn pause_and_resume_return_the_event_loops_answer() {
        let (tx, rx) = utils::pollable_channel::pollable_channel().unwrap();
        let handle = VmmHandle {
            vm_ctl_tx: tx,
            #[cfg(target_arch = "x86_64")]
            shutdown_efd: None,
        };
        let event_loop = std::thread::spawn(move || {
            for _ in 0..2 {
                let req = loop {
                    if let Some(req) = rx.try_recv().unwrap() {
                        break req;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                };
                match req {
                    VmCtl::Pause(reply) => reply.send(Ok(())).unwrap(),
                    VmCtl::Resume(reply) => reply.send(Err("vcpu 1 exited".into())).unwrap(),
                    #[allow(unreachable_patterns)]
                    other => panic!("unexpected {other:?}"),
                }
            }
        });
        handle.pause().unwrap();
        let err = handle.resume().unwrap_err();
        assert!(format!("{err:?}").contains("vcpu 1 exited"), "{err:?}");
        event_loop.join().unwrap();
    }

    #[test]
    fn a_system_serial_is_checked() {
        for serial in ["", "a\0b"] {
            assert!(VmmBuilder::new().system_serial(serial).is_err());
        }
        let accepted = VmmBuilder::new().system_serial("SN-42").is_ok();
        assert_eq!(accepted, cfg!(target_arch = "x86_64"));
    }

    /// PCI devices with the split irqchip are refused before any KVM call.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn pci_with_the_split_irqchip_is_refused() {
        let err = VmmBuilder::new()
            .vcpus(1)
            .unwrap()
            .ram_mib(64)
            .unwrap()
            .payload(Payload::load_firmware("/nonexistent", "").unwrap())
            .devices(crate::api::device_builders::PciDeviceManager::new())
            .acpi(true)
            .unwrap()
            .split_irqchip(true)
            .unwrap()
            .build()
            .err()
            .expect("build should fail");
        assert!(matches!(err, VmmError::InvalidParam()), "{err:?}");
    }
}
