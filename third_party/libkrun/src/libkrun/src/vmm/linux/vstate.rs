// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

#[cfg(target_arch = "aarch64")]
use arch::ArchMemoryInfo;
use crossbeam_channel::{Receiver, Sender, TryRecvError, unbounded};
use libc::{c_int, c_void, siginfo_t};
use std::cell::Cell;
use std::fmt::{Display, Formatter};
use std::io;
#[cfg(all(feature = "tee", target_arch = "x86_64"))]
use std::ops::Range;

#[cfg(all(feature = "tee", target_arch = "x86_64"))]
use std::os::unix::io::RawFd;

#[cfg(target_arch = "x86_64")]
use std::env;
use std::result;
use std::sync::Arc;
#[cfg(not(test))]
use std::sync::Barrier;
use std::sync::atomic::{Ordering, fence};
use std::thread;
#[cfg(target_arch = "x86_64")]
use std::time::Duration;

use super::super::{FC_EXIT_CODE_GENERIC_ERROR, FC_EXIT_CODE_OK, KRUN_EXIT_GUEST_RESET};

#[cfg(feature = "amd-sev")]
use super::tee::amdsnp::{AmdSnp, Error as SnpError};

#[cfg(feature = "tdx")]
use super::tee::inteltdx::{Error as TdxError, IntelTdx};

#[cfg(feature = "amd-sev")]
use kbs_types::Tee;

#[cfg(feature = "tee")]
use crate::vmm::resources::TeeConfig;
use crate::vmm::vmm_config::machine_config::CpuFeaturesTemplate;
#[cfg(target_arch = "x86_64")]
use cpuid::{VmSpec, c3, filter_cpuid, t2};
#[cfg(not(feature = "tee"))]
use kvm_bindings::kvm_userspace_memory_region;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::{
    CpuId, KVM_CLOCK_HOST_TSC, KVM_CLOCK_REALTIME, KVM_CLOCK_TSC_STABLE, KVM_IRQCHIP_IOAPIC,
    KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE, KVM_MAX_CPUID_ENTRIES, MsrList, Msrs,
    kvm_clock_data, kvm_cpuid_entry2, kvm_debugregs, kvm_irqchip, kvm_lapic_state, kvm_mp_state,
    kvm_msr_entry, kvm_pit_state2, kvm_regs, kvm_sregs, kvm_vcpu_events, kvm_xcrs, kvm_xsave,
};
use kvm_bindings::{KVM_API_VERSION, KVM_SYSTEM_EVENT_RESET, KVM_SYSTEM_EVENT_SHUTDOWN};
#[cfg(feature = "tee")]
use kvm_bindings::{KVM_CAP_EXIT_HYPERCALL, KVM_MEMORY_EXIT_FLAG_PRIVATE, kvm_enable_cap};
#[cfg(all(feature = "tee", target_arch = "x86_64"))]
use kvm_bindings::{
    KVM_MEM_GUEST_MEMFD, KVM_MEMORY_ATTRIBUTE_PRIVATE, kvm_create_guest_memfd,
    kvm_memory_attributes, kvm_userspace_memory_region2,
};
use kvm_ioctls::{Cap::*, *};
use utils::eventfd::EventFd;
use utils::signal::{Killable, register_signal_handler, sigrtmin};
use utils::sm::StateMachine;
#[cfg(feature = "tee")]
use utils::worker_message::{MemoryProperties, WorkerMessage};
use vm_memory::{
    Address, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion, GuestRegionMmap,
};

#[cfg(feature = "amd-sev")]
use super::tee::amdsnp::launch as snp;

/// Signal number (SIGRTMIN) used to kick Vcpus.
pub(crate) const VCPU_RTSIG_OFFSET: i32 = 0;

/// CET's CPUID bits: shadow stacks (leaf 7.0 ECX), indirect branch tracking (leaf 7.0 EDX), and
/// the XSAVE components of its user and supervisor state (leaf 0xD.1 ECX).
#[cfg(target_arch = "x86_64")]
const LEAF7_ECX_SHSTK: u32 = 1 << 7;
#[cfg(target_arch = "x86_64")]
const LEAF7_EDX_IBT: u32 = 1 << 20;
#[cfg(target_arch = "x86_64")]
const XSS_CET_U: u32 = 1 << 11;
#[cfg(target_arch = "x86_64")]
const XSS_CET_S: u32 = 1 << 12;

/// Hide CET from the guest (local patch, see VENDOR.md): a snapshot does not carry all of a
/// CET guest's live state, and a guest restored from one bug-checked.
#[cfg(target_arch = "x86_64")]
fn hide_cet(cpuid: &mut CpuId) {
    for entry in cpuid.as_mut_slice() {
        match (entry.function, entry.index) {
            (0x7, 0) => {
                entry.ecx &= !LEAF7_ECX_SHSTK;
                entry.edx &= !LEAF7_EDX_IBT;
            }
            (0xd, 1) => entry.ecx &= !(XSS_CET_U | XSS_CET_S),
            _ => {}
        }
    }
}

/// Errors associated with the wrappers over KVM ioctls.
#[allow(dead_code)]
#[derive(Debug)]
pub enum Error {
    #[cfg(target_arch = "x86_64")]
    /// A call to cpuid instruction failed.
    CpuId(cpuid::Error),
    /// Unable to create a KVM guest_memfd.
    CreateGuestMemfd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the floating point related registers
    FPUConfiguration(arch::x86_64::regs::Error),
    #[cfg(target_arch = "x86_64")]
    /// Retrieving supported guest MSRs fails.
    GuestMSRs(arch::x86_64::msr::Error),
    /// Unable to enable KVM hypercall exits.
    #[cfg(feature = "tee")]
    HypercallExitEnable(kvm_ioctls::Error),
    /// The host kernel reports an invalid KVM API version.
    KvmApiVersion(i32),
    /// Cannot initialize the KVM context due to missing capabilities.
    KvmCap(kvm_ioctls::Cap),
    #[cfg(feature = "amd-sev")]
    /// Cannot read the CPUID entries from KVM.
    KvmCpuId(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Cannot set the local interruption due to bad configuration.
    LocalIntConfiguration(arch::x86_64::interrupts::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the MSR registers
    MSRSConfiguration(arch::x86_64::msr::Error),
    /// Presenting the Hyper-V enlightenments failed (local patch).
    #[cfg(target_arch = "x86_64")]
    HyperV(arch::x86_64::linux::hyperv::Error),
    /// The number of configured slots is bigger than the maximum reported by KVM.
    NotEnoughMemorySlots,
    #[cfg(target_arch = "aarch64")]
    /// Error configuring the general purpose aarch64 registers.
    REGSConfiguration(arch::aarch64::regs::Error),
    #[cfg(target_arch = "riscv64")]
    /// Error configuring the general purpose riscv64 registers.
    REGSConfiguration(arch::riscv64::regs::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the general purpose registers
    REGSConfiguration(arch::x86_64::regs::Error),
    /// Cannot set memory region attributes.
    SetMemoryAttributes(kvm_ioctls::Error),
    /// Cannot set the memory regions.
    SetUserMemoryRegion(kvm_ioctls::Error),
    #[cfg(feature = "amd-sev")]
    /// Error initializing the Secure Virtualization Backend (SNP).
    SnpSecVirtInit(SnpError),
    #[cfg(feature = "amd-sev")]
    /// Error preparing the VM for Secure Virtualization (SNP).
    SnpSecVirtPrepare(SnpError),
    #[cfg(feature = "amd-sev")]
    /// Error attesting the Secure VM (SNP).
    SnpSecVirtAttest(SnpError),
    #[cfg(feature = "tdx")]
    /// Error preparing the VM for Trust Domain Extensions (TDX)
    TdxSecVirtPrepare(TdxError),
    #[cfg(feature = "tee")]
    /// The TEE specified is not supported.
    InvalidTee,
    /// Failed to signal Vcpu.
    SignalVcpu(utils::errno::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the special registers
    SREGSConfiguration(arch::x86_64::regs::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error doing Vcpu Init on Arm.
    VcpuArmInit(kvm_ioctls::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error finalizing a Vcpu feature on Arm.
    VcpuArmFinalize(kvm_ioctls::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error getting the Vcpu preferred target on Arm.
    VcpuArmPreferredTarget(kvm_ioctls::Error),
    /// Cannot open the VCPU file descriptor.
    VcpuFd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu debug regs.
    VcpuGetDebugRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu lapic.
    VcpuGetLapic(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu mp state.
    VcpuGetMpState(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu msrs.
    VcpuGetMsrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu regs.
    VcpuGetRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu sregs.
    VcpuGetSregs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu event.
    VcpuGetVcpuEvents(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu xcrs.
    VcpuGetXcrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu xsave.
    VcpuGetXsave(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu cpuid.
    VcpuGetCpuid(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu cpuid.
    VcpuSetCpuid(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu debug regs.
    VcpuSetDebugRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set the vcpu's guest debugging (KVM_SET_GUEST_DEBUG).
    VcpuSetGuestDebug(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to step over the guest's int1 on a #DB exit.
    VcpuStepInt1(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu lapic.
    VcpuSetLapic(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu mp state.
    VcpuSetMpState(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu msrs.
    VcpuSetMsrs(kvm_ioctls::Error),
    /// KVM took only part of a restored MSR list: the first one it refused.
    VcpuSetMsrsRefused(u32),
    /// A saved MSR or CPUID list too long for KVM's.
    VcpuFam(vmm_sys_util::fam::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu regs.
    VcpuSetRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu sregs.
    VcpuSetSregs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu event.
    VcpuSetVcpuEvents(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu xcrs.
    VcpuSetXcrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu xsave.
    VcpuSetXsave(kvm_ioctls::Error),
    /// Cannot spawn a new vCPU thread.
    VcpuSpawn(io::Error),
    /// Cannot cleanly initialize vcpu TLS.
    VcpuTlsInit,
    /// Vcpu not present in TLS.
    VcpuTlsNotPresent,
    /// Unexpected KVM_RUN exit reason
    VcpuUnhandledKvmExit,
    /// Unsupported KVM_EXIT_HYPERCALL.
    #[cfg(feature = "tee")]
    VcpuUnsupportedHypercall,
    /// Cannot open the VM file descriptor.
    VmFd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm pit state.
    VmGetPit2(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm clock.
    VmGetClock(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm irqchip.
    VmGetIrqChip(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm pit state.
    VmSetPit2(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm clock.
    VmSetClock(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm irqchip.
    VmSetIrqChip(kvm_ioctls::Error),
    /// Cannot configure the microvm.
    VmSetup(kvm_ioctls::Error),
    /// Failed to enable split IRQCHIP in vm
    VmSplitIrqchip(kvm_ioctls::Error),
    /// Failed to set vm APIC bus clock rate (in nanoseconds)
    VmApicBusClockRate(kvm_ioctls::Error),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        use self::Error::*;

        match self {
            #[cfg(target_arch = "x86_64")]
            CpuId(e) => write!(f, "Cpuid error: {e:?}"),
            CreateGuestMemfd(e) => write!(f, "Unable to create KVM guest_memfd: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            GuestMSRs(e) => write!(f, "Retrieving supported guest MSRs fails: {e:?}"),
            #[cfg(feature = "tee")]
            HypercallExitEnable(e) => write!(f, "Unable to enable KVM hypercall exits: {e}"),
            KvmApiVersion(v) => {
                write!(f, "The host kernel reports an invalid KVM API version: {v}")
            }
            KvmCap(cap) => write!(f, "Missing KVM capabilities: {cap:?}"),
            #[cfg(feature = "amd-sev")]
            KvmCpuId(e) => write!(f, "Cannot read CPUID entries from KVM: {e}"),
            VmFd(e) => write!(f, "Cannot open the VM file descriptor: {e}"),
            VcpuFd(e) => write!(f, "Cannot open the VCPU file descriptor: {e}"),
            VmSetup(e) => write!(f, "Cannot configure the microvm: {e}"),
            VmSplitIrqchip(e) => write!(f, "Failed to enable split IRQCHIP: {e}"),
            VmApicBusClockRate(e) => write!(
                f,
                "Failed to set vm APIC bus clock rate (in nanoseconds): {e}"
            ),
            NotEnoughMemorySlots => write!(
                f,
                "The number of configured slots is bigger than the maximum reported by KVM"
            ),
            #[cfg(target_arch = "x86_64")]
            LocalIntConfiguration(e) => write!(
                f,
                "Cannot set the local interruption due to bad configuration: {e:?}"
            ),
            SetMemoryAttributes(e) => write!(f, "Cannot set memory region attributes: {e}"),
            SetUserMemoryRegion(e) => write!(f, "Cannot set the memory regions: {e}"),
            #[cfg(feature = "amd-sev")]
            SnpSecVirtInit(e) => write!(
                f,
                "Error initializing the Secure Virtualization Backend (SEV): {e:?}"
            ),

            #[cfg(feature = "amd-sev")]
            SnpSecVirtPrepare(e) => write!(
                f,
                "Error preparing the VM for Secure Virtualization (SNP): {e:?}"
            ),

            #[cfg(feature = "amd-sev")]
            SnpSecVirtAttest(e) => write!(f, "Error attesting the Secure VM (SNP): {e:?}"),

            SignalVcpu(e) => write!(f, "Failed to signal Vcpu: {e}"),
            #[cfg(feature = "tdx")]
            TdxSecVirtPrepare(e) => write!(
                f,
                "Error preparing the VM for Trust Domain Extensions (TDX): {e:?}"
            ),
            #[cfg(target_arch = "x86_64")]
            MSRSConfiguration(e) => write!(f, "Error configuring the MSR registers: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            HyperV(e) => write!(f, "Error presenting the Hyper-V enlightenments: {e}"),
            #[cfg(target_arch = "aarch64")]
            REGSConfiguration(e) => write!(
                f,
                "Error configuring the general purpose aarch64 registers: {e:?}"
            ),
            #[cfg(target_arch = "riscv64")]
            REGSConfiguration(e) => write!(
                f,
                "Error configuring the general purpose riscv64 registers: {e:?}"
            ),
            #[cfg(target_arch = "x86_64")]
            REGSConfiguration(e) => {
                write!(f, "Error configuring the general purpose registers: {e:?}")
            }
            #[cfg(target_arch = "x86_64")]
            SREGSConfiguration(e) => write!(f, "Error configuring the special registers: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            FPUConfiguration(e) => write!(
                f,
                "Error configuring the floating point related registers: {e:?}"
            ),
            #[cfg(target_arch = "x86_64")]
            VcpuGetDebugRegs(e) => write!(f, "Failed to get KVM vcpu debug regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetLapic(e) => write!(f, "Failed to get KVM vcpu lapic: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetMpState(e) => write!(f, "Failed to get KVM vcpu mp state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetMsrs(e) => write!(f, "Failed to get KVM vcpu msrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetRegs(e) => write!(f, "Failed to get KVM vcpu regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetSregs(e) => write!(f, "Failed to get KVM vcpu sregs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetVcpuEvents(e) => write!(f, "Failed to get KVM vcpu event: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetXcrs(e) => write!(f, "Failed to get KVM vcpu xcrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetXsave(e) => write!(f, "Failed to get KVM vcpu xsave: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetCpuid(e) => write!(f, "Failed to get KVM vcpu cpuid: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetCpuid(e) => write!(f, "Failed to set KVM vcpu cpuid: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetDebugRegs(e) => write!(f, "Failed to set KVM vcpu debug regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetGuestDebug(e) => write!(f, "Failed to set KVM vcpu guest debugging: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuStepInt1(e) => write!(f, "Failed to step over the guest's int1: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetLapic(e) => write!(f, "Failed to set KVM vcpu lapic: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetMpState(e) => write!(f, "Failed to set KVM vcpu mp state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetMsrs(e) => write!(f, "Failed to set KVM vcpu msrs: {e}"),
            VcpuSetMsrsRefused(index) => write!(f, "KVM refused to restore MSR {index:#x}"),
            VcpuFam(e) => write!(f, "Building a KVM MSR or CPUID list: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetRegs(e) => write!(f, "Failed to set KVM vcpu regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetSregs(e) => write!(f, "Failed to set KVM vcpu sregs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetVcpuEvents(e) => write!(f, "Failed to set KVM vcpu event: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetXcrs(e) => write!(f, "Failed to set KVM vcpu xcrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetXsave(e) => write!(f, "Failed to set KVM vcpu xsave: {e}"),
            VcpuSpawn(e) => write!(f, "Cannot spawn a new vCPU thread: {e}"),
            VcpuTlsInit => write!(f, "Cannot clean init vcpu TLS"),
            VcpuTlsNotPresent => write!(f, "Vcpu not present in TLS"),
            VcpuUnhandledKvmExit => write!(f, "Unexpected KVM_RUN exit reason"),
            #[cfg(feature = "tee")]
            VcpuUnsupportedHypercall => write!(f, "Unsupported KVM_EXIT_HYPERCALL"),
            #[cfg(target_arch = "x86_64")]
            VmGetPit2(e) => write!(f, "Failed to get KVM vm pit state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmGetClock(e) => write!(f, "Failed to get KVM vm clock: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmGetIrqChip(e) => write!(f, "Failed to get KVM vm irqchip: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetPit2(e) => write!(f, "Failed to set KVM vm pit state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetClock(e) => write!(f, "Failed to set KVM vm clock: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetIrqChip(e) => write!(f, "Failed to set KVM vm irqchip: {e}"),
            #[cfg(target_arch = "aarch64")]
            VcpuArmPreferredTarget(e) => {
                write!(f, "Error getting the Vcpu preferred target on Arm: {e}")
            }
            #[cfg(target_arch = "aarch64")]
            VcpuArmInit(e) => write!(f, "Error doing Vcpu Init on Arm: {e}"),
            #[cfg(target_arch = "aarch64")]
            VcpuArmFinalize(e) => {
                write!(f, "Error finalizing a Vcpu feature on Arm: {e}")
            }

            #[cfg(feature = "tee")]
            InvalidTee => write!(f, "TEE selected is not currently supported"),
        }
    }
}

pub type Result<T> = result::Result<T, Error>;

#[cfg(feature = "tee")]
#[derive(Debug)]
#[allow(dead_code)]
pub struct MeasuredRegion {
    pub guest_addr: u64,
    pub host_addr: u64,
    pub size: usize,
    pub attributes: u32,
}

/// Describes a KVM context that gets attached to the microVM.
/// It gives access to the functionality of the KVM wrapper as
/// long as every required KVM capability is present on the host.
pub struct KvmContext {
    kvm: Kvm,
    max_memslots: usize,
}

impl KvmContext {
    pub fn new() -> Result<Self> {
        let kvm = Kvm::new().expect("Error creating the Kvm object");

        // Check that KVM has the correct version.
        if kvm.get_api_version() != KVM_API_VERSION as i32 {
            return Err(Error::KvmApiVersion(kvm.get_api_version()));
        }

        // A list of KVM capabilities we want to check.
        #[cfg(target_arch = "x86_64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory, SetTssAddr];

        #[cfg(target_arch = "aarch64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory, ArmPsci02];

        #[cfg(target_arch = "riscv64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory];

        // Check that all desired capabilities are supported.
        match capabilities
            .iter()
            .find(|&capability| !kvm.check_extension(*capability))
        {
            None => {
                let max_memslots = kvm.get_nr_memslots();
                Ok(KvmContext { kvm, max_memslots })
            }

            Some(c) => Err(Error::KvmCap(*c)),
        }
    }

    pub fn fd(&self) -> &Kvm {
        &self.kvm
    }

    /// Get the maximum number of memory slots reported by this KVM context.
    pub fn max_memslots(&self) -> usize {
        self.max_memslots
    }
}

/// A wrapper around creating and using a VM.
pub struct Vm {
    fd: Arc<VmFd>,
    next_mem_slot: u32,

    // X86 specific fields.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    supported_cpuid: CpuId,
    #[cfg(target_arch = "x86_64")]
    supported_msrs: MsrList,

    #[cfg(feature = "amd-sev")]
    tee: Option<AmdSnp>,

    #[cfg(feature = "tdx")]
    tdx: Option<IntelTdx>,

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    pub guest_memfds: Vec<(Range<u64>, RawFd)>,
}

impl Vm {
    /// Turn KVM's virtual PMU off for this VM (`KVM_CAP_PMU_CAPABILITY`). Must run before
    /// the first vCPU is created. A host whose KVM offers no such capability is left as it
    /// is: either its vPMU is off already (`kvm.enable_pmu=0`) or it is too old to turn it
    /// off (Linux < 5.18), and then CPUID alone hides it (local patch, see VENDOR.md).
    #[cfg(target_arch = "x86_64")]
    pub fn disable_pmu(&self) {
        use kvm_bindings::{KVM_CAP_PMU_CAPABILITY, KVM_PMU_CAP_DISABLE};
        let caps = self
            .fd
            .check_extension_raw(u64::from(KVM_CAP_PMU_CAPABILITY));
        if caps & KVM_PMU_CAP_DISABLE as i32 == 0 {
            if caps == 0 {
                debug!("KVM offers no PMU capability: the vPMU is off already, or kept");
            }
            return;
        }
        let mut cap = kvm_bindings::kvm_enable_cap {
            cap: KVM_CAP_PMU_CAPABILITY,
            ..Default::default()
        };
        cap.args[0] = u64::from(KVM_PMU_CAP_DISABLE);
        if let Err(e) = self.fd.enable_cap(&cap) {
            warn!("could not disable the guest PMU (KVM_CAP_PMU_CAPABILITY): {e}");
        }
    }

    /// Constructs a new `Vm` using the given `Kvm` instance.
    #[cfg(not(feature = "tee"))]
    pub fn new(kvm: &Kvm) -> Result<Self> {
        //create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm.create_vm().map_err(Error::VmFd)?;

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;
        #[cfg(target_arch = "x86_64")]
        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        Ok(Vm {
            fd: Arc::new(vm_fd),
            next_mem_slot: 0,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            supported_cpuid,
            #[cfg(target_arch = "x86_64")]
            supported_msrs,
        })
    }

    #[cfg(feature = "amd-sev")]
    pub fn new(kvm: &Kvm, tee_config: &TeeConfig) -> Result<Self> {
        //create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm
            .create_vm_with_type(4 /* KVM_X86_SNP_VM */)
            .map_err(Error::VmFd)?;

        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;

        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        let cap = kvm_enable_cap {
            cap: KVM_CAP_EXIT_HYPERCALL,
            flags: 0,
            args: [1 << 12 /* KVM_HC_MAP_GPA_RANGE */, 0, 0, 0],
            ..Default::default()
        };

        vm_fd.enable_cap(&cap).map_err(Error::HypercallExitEnable)?;

        let tee = match tee_config.tee {
            Tee::Snp => Some(AmdSnp::new().map_err(Error::SnpSecVirtInit)?),
            _ => return Err(Error::InvalidTee),
        };

        Ok(Vm {
            fd: Arc::new(vm_fd),
            next_mem_slot: 0,
            supported_cpuid,
            supported_msrs,
            tee,
            guest_memfds: Vec::new(),
        })
    }

    #[cfg(feature = "tdx")]
    pub fn new(
        kvm: &Kvm,
        _tee_config: &TeeConfig,
        _sender: crossbeam_channel::Sender<WorkerMessage>,
    ) -> Result<Self> {
        // create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm
            .create_vm_with_type(tdx::launch::KVM_X86_TDX_VM)
            .map_err(Error::VmFd)?;

        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;

        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        let mut cap = kvm_enable_cap {
            cap: KVM_CAP_EXIT_HYPERCALL,
            flags: 0,
            args: [1 << 12 /* KVM_HC_MAP_GPA_RANGE */, 0, 0, 0],
            ..Default::default()
        };
        vm_fd.enable_cap(&cap).map_err(Error::HypercallExitEnable)?;

        cap.cap = kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
        cap.args[0] = 24;
        vm_fd.enable_cap(&cap).map_err(Error::VmSplitIrqchip)?;

        cap.cap = 237; // KVM_CAP_X86_APIC_BUS_CYCLES_NS
        cap.args[0] = 40;
        vm_fd.enable_cap(&cap).map_err(Error::VmApicBusClockRate)?;

        Ok(Vm {
            fd: Arc::new(vm_fd),
            next_mem_slot: 0,
            supported_cpuid,
            supported_msrs,
            tdx: Some(IntelTdx::new()),
            guest_memfds: Vec::new(),
        })
    }

    /// Returns a ref to the supported `CpuId` for this Vm.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn supported_cpuid(&self) -> &CpuId {
        &self.supported_cpuid
    }

    /// Returns a ref to the supported `MsrList` for this Vm.
    #[cfg(target_arch = "x86_64")]
    pub fn supported_msrs(&self) -> &MsrList {
        &self.supported_msrs
    }

    /// Initializes the guest memory.
    pub fn memory_init(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        kvm_max_memslots: usize,
    ) -> Result<()> {
        if guest_mem.num_regions() > kvm_max_memslots {
            return Err(Error::NotEnoughMemorySlots);
        }

        for region in guest_mem.iter() {
            self.memory_region_set(guest_mem, region)?;
        }

        #[cfg(target_arch = "x86_64")]
        self.fd
            .set_tss_address(arch::x86_64::layout::KVM_TSS_ADDRESS as usize)
            .map_err(Error::VmSetup)?;

        Ok(())
    }

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    pub fn guest_memfd_get(&self, gpa: u64) -> Option<(RawFd, u64)> {
        for (range, rawfd) in self.guest_memfds.iter() {
            if range.contains(&gpa) {
                return Some((*rawfd, range.start));
            }
        }
        None
    }

    // GuestMemfd is generally intended for either of two purposes:
    // * sharing the memory with out-of-process components, and conversely,
    // * hiding the memory completely from the VMM process (Confidential Computing).
    //
    // We only use it for the second use case currently, so don't even try to use it
    // outside of TEE builds. Software-protected VMs are only available on x86_64 and
    // are marked with strongly-worded warnings about them being for development only,
    // as of late 2025. Also, on other architectures like aarch64, guest_memfd in
    // general is unstable for now, so don't try to use it without a reason.

    #[cfg(not(feature = "tee"))]
    fn create_guest_physical_memory_slot(
        &mut self,
        host_addr: u64,
        start: u64,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let memory_region = kvm_userspace_memory_region {
            slot: self.next_mem_slot,
            guest_phys_addr: start,
            memory_size: region.len(),
            userspace_addr: host_addr,
            flags: 0,
        };

        // Safe because we mapped the memory region and ensured regions do not overlap.
        unsafe {
            self.fd
                .set_user_memory_region(memory_region)
                .map_err(Error::SetUserMemoryRegion)?;
        };

        Ok(())
    }

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    fn create_guest_physical_memory_slot(
        &mut self,
        host_addr: u64,
        start: u64,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let end = start + region.len();

        if !self.fd.check_extension(GuestMemfd) {
            return Err(Error::KvmCap(GuestMemfd));
        }

        // GuestMemfd is only used for confidential-memory setups in TEE builds.
        let guest_memfd = self
            .fd
            .create_guest_memfd(kvm_create_guest_memfd {
                size: region.size() as u64,
                flags: 0,
                reserved: [0; 6],
            })
            .map_err(Error::CreateGuestMemfd)?;

        let memory_region = kvm_userspace_memory_region2 {
            slot: self.next_mem_slot,
            flags: KVM_MEM_GUEST_MEMFD,
            guest_phys_addr: start,
            memory_size: region.len(),
            userspace_addr: host_addr,
            guest_memfd_offset: 0,
            guest_memfd: guest_memfd as u32,
            pad1: 0,
            pad2: [0; 14],
        };

        // Safe because we mapped the memory region and ensured regions do not overlap.
        unsafe {
            self.fd
                .set_user_memory_region2(memory_region)
                .map_err(Error::SetUserMemoryRegion)?;
        };

        let attr = kvm_memory_attributes {
            address: start,
            size: region.len(),
            attributes: KVM_MEMORY_ATTRIBUTE_PRIVATE as u64,
            flags: 0,
        };

        self.fd
            .set_memory_attributes(attr)
            .map_err(Error::SetMemoryAttributes)?;

        self.guest_memfds.push((Range { start, end }, guest_memfd));

        Ok(())
    }

    #[cfg(all(feature = "tee", not(target_arch = "x86_64")))]
    fn create_guest_physical_memory_slot(
        &mut self,
        _host_addr: u64,
        _start: u64,
        _region: &GuestRegionMmap,
    ) -> Result<()> {
        // TEE support should be rejected during VM setup on non-x86_64 targets.
        // Do not silently fall back to the non-TEE path here, because that would
        // ignore an invalid TEE configuration and create a normal VM instead.
        Err(Error::InvalidTee)
    }

    fn memory_region_set(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let host_addr = guest_mem.get_host_address(region.start_addr()).unwrap() as u64;
        let start = region.start_addr().raw_value();

        self.create_guest_physical_memory_slot(host_addr, start, region)?;

        self.next_mem_slot += 1;

        Ok(())
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare(&self) -> Result<tdx::launch::Launcher> {
        match &self.tdx {
            Some(t) => t
                .vm_prepare(&self.fd, self.supported_cpuid.clone())
                .map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_init_vcpus(
        &self,
        launcher: &mut tdx::launch::Launcher,
        hob_address: u64,
    ) -> Result<()> {
        match &self.tdx {
            Some(_) => {
                launcher.init_vcpus(hob_address).unwrap();
                Ok(())
            }
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare_memory(
        &self,
        launcher: &mut tdx::launch::Launcher,
        regions: &Vec<crate::vmm::vstate::MeasuredRegion>,
    ) -> Result<()> {
        match &self.tdx {
            Some(t) => t
                .configure_td_memory(launcher, regions)
                .map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_finalize_vm(&self, launcher: tdx::launch::Launcher) -> Result<()> {
        match &self.tdx {
            Some(t) => t.finalize_vm(launcher).map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "amd-sev")]
    pub fn snp_secure_virt_prepare(
        &self,
        guest_mem: &GuestMemoryMmap,
    ) -> Result<snp::Launcher<snp::Started, RawFd, RawFd>> {
        match &self.tee {
            Some(s) => s
                .vm_prepare(&self.fd, guest_mem)
                .map_err(Error::SnpSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "amd-sev")]
    pub fn snp_secure_virt_measure(
        &self,
        cpuid: CpuId,
        guest_mem: &GuestMemoryMmap,
        measured_regions: Vec<MeasuredRegion>,
        launcher: snp::Launcher<snp::Started, RawFd, RawFd>,
    ) -> Result<()> {
        match &self.tee {
            Some(s) => s
                .vm_measure(cpuid, guest_mem, measured_regions, launcher)
                .map_err(Error::SnpSecVirtAttest),
            None => Err(Error::InvalidTee),
        }
    }

    /// Gets a reference to the kvm file descriptor owned by this VM.
    pub fn fd(&self) -> &VmFd {
        self.fd.as_ref()
    }

    #[cfg(target_arch = "x86_64")]
    pub fn fd_shared(&self) -> Arc<VmFd> {
        self.fd.clone()
    }

    /// Reserve the next KVM memory slot for a region that the VMM maps after guest RAM, such as
    /// a framebuffer (local patch, see VENDOR.md).
    #[cfg(target_arch = "x86_64")]
    pub fn take_mem_slot(&mut self) -> Result<u32> {
        let slot = self.next_mem_slot;
        if i64::from(slot) >= i64::from(self.fd.check_extension_int(NrMemslots)) {
            return Err(Error::NotEnoughMemorySlots);
        }
        self.next_mem_slot += 1;
        Ok(slot)
    }

    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    /// Saves and returns the Kvm Vm state.
    pub fn save_state(&self) -> Result<VmState> {
        let pitstate = self.fd.get_pit2().map_err(Error::VmGetPit2)?;

        let mut clock = self.fd.get_clock().map_err(Error::VmGetClock)?;
        // SET_CLOCK refuses TSC_STABLE. With REALTIME (and HOST_TSC), which a newer kernel
        // reports, it would advance the clock by the host time since the snapshot; without
        // them the guest's clock resumes where the snapshot froze it, on any kernel (local
        // patch, see VENDOR.md).
        clock.flags &= !(KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC);

        let mut pic_master = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_MASTER,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut pic_master)
            .map_err(Error::VmGetIrqChip)?;

        let mut pic_slave = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_SLAVE,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut pic_slave)
            .map_err(Error::VmGetIrqChip)?;

        let mut ioapic = kvm_irqchip {
            chip_id: KVM_IRQCHIP_IOAPIC,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut ioapic)
            .map_err(Error::VmGetIrqChip)?;

        Ok(VmState {
            pitstate,
            clock,
            pic_master,
            pic_slave,
            ioapic,
        })
    }

    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    /// Restores the Kvm Vm state.
    pub fn restore_state(&self, state: &VmState) -> Result<()> {
        self.fd
            .set_pit2(&state.pitstate)
            .map_err(Error::VmSetPit2)?;
        self.fd.set_clock(&state.clock).map_err(Error::VmSetClock)?;
        self.fd
            .set_irqchip(&state.pic_master)
            .map_err(Error::VmSetIrqChip)?;
        self.fd
            .set_irqchip(&state.pic_slave)
            .map_err(Error::VmSetIrqChip)?;
        self.fd
            .set_irqchip(&state.ioapic)
            .map_err(Error::VmSetIrqChip)?;
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
/// Structure holding VM kvm state.
#[derive(Debug)]
#[cfg_attr(feature = "snapshot", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(test, derive(Default))]
pub struct VmState {
    pitstate: kvm_pit_state2,
    clock: kvm_clock_data,
    pic_master: kvm_irqchip,
    pic_slave: kvm_irqchip,
    ioapic: kvm_irqchip,
}

/// Encapsulates configuration parameters for the guest vCPUS.
#[derive(Debug, Eq, PartialEq)]
pub struct VcpuConfig {
    /// Number of guest VCPUs.
    pub vcpu_count: u8,
    /// Enable hyperthreading in the CPUID configuration.
    pub ht_enabled: bool,
    /// CPUID template to use.
    pub cpu_template: Option<CpuFeaturesTemplate>,
    /// Enable nested virtualization in the CPUID configuration.
    pub nested_enabled: bool,
    /// Expose the guest PMU in the CPUID configuration (local patch, see VENDOR.md).
    pub pmu_enabled: bool,
    /// Present Hyper-V enlightenments (local patch, see VENDOR.md).
    pub hyperv_enabled: bool,
}

/// Whether the vCPUs take the guest's #DB exits, to step over `int1` themselves
/// ([`Vcpu::step_over_int1`]). An AMD processor raises the #DB of an `int1` past SVM's #DB
/// intercept; under Hyper-V's nested SVM (WSL2, Azure) it comes to KVM as an intercepted #DB
/// with RIP still on the `int1` instead, KVM injects it there, and the guest executes the
/// `int1` again, forever. Windows' PatchGuard runs one now and then, and the guest hangs. On for
/// a Windows guest (`windows`) where [`int1_fault`] finds the fault, or as
/// `KRUN_INT1_WORKAROUND` says (`1` or `0`).
#[cfg(target_arch = "x86_64")]
fn int1_workaround(windows: bool) -> bool {
    match env::var("KRUN_INT1_WORKAROUND").as_deref() {
        Ok("1") => return true,
        Ok("0") => return false,
        _ => {}
    }
    windows && int1_fault()
}

/// The byte at linear address `va` of a guest whose CR3, CR4 and EFER are these, through its
/// long-mode page tables (4 or 5 levels, 1 GiB and 2 MiB pages). `None` outside long mode, or
/// for an address the tables do not map.
#[cfg(target_arch = "x86_64")]
pub(super) fn guest_linear_byte(
    mem: &GuestMemoryMmap,
    cr3: u64,
    cr4: u64,
    efer: u64,
    va: u64,
) -> Option<u8> {
    use vm_memory::Bytes;
    const PRESENT: u64 = 1;
    const PAGE_SIZE_BIT: u64 = 1 << 7;
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    const EFER_LMA: u64 = 1 << 10;
    const CR4_LA57: u64 = 1 << 12;

    if efer & EFER_LMA == 0 {
        return None;
    }
    let levels: u32 = if cr4 & CR4_LA57 != 0 { 5 } else { 4 };
    let mut table = cr3 & ADDRESS;
    for level in (1..=levels).rev() {
        let shift = 12 + 9 * (level - 1);
        let index = (va >> shift) & 0x1ff;
        let entry: u64 = mem.read_obj(GuestAddress(table + index * 8)).ok()?;
        if entry & PRESENT == 0 {
            return None;
        }
        // A 1 GiB or 2 MiB page.
        if (level == 3 || level == 2) && entry & PAGE_SIZE_BIT != 0 {
            let size = 1u64 << shift;
            let pa = (entry & ADDRESS & !(size - 1)) | (va & (size - 1));
            return mem.read_obj(GuestAddress(pa)).ok();
        }
        table = entry & ADDRESS;
    }
    mem.read_obj(GuestAddress(table | (va & 0xfff))).ok()
}

/// Whether this host delivers an `int1` back onto itself, the fault [`int1_workaround`] steps
/// over: [`probe_int1`], once per process. If the probe cannot run, the hosts where the fault
/// has been seen: an AMD processor with the hypervisor bit (Hyper-V's nested SVM).
#[cfg(target_arch = "x86_64")]
fn int1_fault() -> bool {
    static FAULT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FAULT.get_or_init(|| match probe_int1() {
        Ok(fault) => {
            info!(
                "this host delivers int1 {}",
                if fault { "onto itself" } else { "correctly" }
            );
            fault
        }
        Err(e) => {
            let vendor = std::arch::x86_64::__cpuid(0);
            let amd =
                (vendor.ebx, vendor.edx, vendor.ecx) == (0x6874_7541, 0x6974_6e65, 0x444d_4163);
            let nested = std::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0;
            warn!(
                "could not probe how this host delivers int1 ({e}); taking it to {} the fault, \
                 as an AMD host that is itself a VM may",
                if amd && nested { "have" } else { "lack" }
            );
            amd && nested
        }
    })
}

/// Run `int1` in a throwaway one-page VM, in real mode, under a #DB handler that reports on an
/// I/O port the return address the #DB pushed: past the `int1` as it should be (false), or the
/// `int1` itself (true), where the guest would execute it again forever. The real-mode answer
/// stands for long mode, where Windows runs its `int1`: the faulty hosts seen so far answer
/// the same in both.
#[cfg(target_arch = "x86_64")]
fn probe_int1() -> std::result::Result<bool, String> {
    use vm_memory::Bytes;
    const SIZE: usize = 0x1000;
    const CODE: u16 = 0x100;
    const HANDLER: u16 = 0x200;
    const STACK: u64 = 0xff0;
    const PORT: u16 = 0x80;
    // The real-mode IVT's #DB entry (offset, segment), the code, and the #DB handler.
    const IVT_DB: u64 = 4;
    const PROGRAM: [u8; 2] = [0xf1, 0xf4]; // int1; hlt
    // mov bp, sp; mov ax, [bp]; mov dx, 0x80 (PORT); out dx, ax; iret
    const DB_HANDLER: [u8; 10] = [0x89, 0xe5, 0x8b, 0x46, 0x00, 0xba, 0x80, 0x00, 0xef, 0xcf];

    // Before the VM, so that it outlives the VM whatever returns early: locals drop in reverse.
    let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), SIZE)])
        .map_err(|e| format!("its memory: {e}"))?;
    let kvm = Kvm::new().map_err(|e| format!("opening KVM: {e}"))?;
    let vm = kvm.create_vm().map_err(|e| format!("creating a VM: {e}"))?;
    let mut ivt = [0u8; 4];
    ivt[..2].copy_from_slice(&HANDLER.to_le_bytes());
    for (addr, bytes) in [
        (IVT_DB, &ivt[..]),
        (u64::from(CODE), &PROGRAM[..]),
        (u64::from(HANDLER), &DB_HANDLER[..]),
    ] {
        mem.write_slice(bytes, GuestAddress(addr))
            .map_err(|e| format!("writing its code: {e}"))?;
    }
    let host = mem
        .get_host_address(GuestAddress(0))
        .map_err(|e| format!("its memory: {e}"))?;
    let region = kvm_bindings::kvm_userspace_memory_region {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: SIZE as u64,
        userspace_addr: host as u64,
    };
    // SAFETY: the region is `mem`'s mapping, declared before the VM and so dropped after it.
    unsafe { vm.set_user_memory_region(region) }.map_err(|e| format!("its memory: {e}"))?;
    let mut vcpu = vm.create_vcpu(0).map_err(|e| format!("a vCPU: {e}"))?;
    let mut sregs = vcpu.get_sregs().map_err(|e| format!("its sregs: {e}"))?;
    for seg in [&mut sregs.cs, &mut sregs.ds, &mut sregs.ss] {
        seg.base = 0;
        seg.selector = 0;
    }
    vcpu.set_sregs(&sregs)
        .map_err(|e| format!("its sregs: {e}"))?;
    let regs = kvm_regs {
        rip: u64::from(CODE),
        rsp: STACK,
        rflags: 2,
        ..Default::default()
    };
    vcpu.set_regs(&regs).map_err(|e| format!("its regs: {e}"))?;
    for _ in 0..16 {
        match vcpu.run() {
            Ok(VcpuExit::IoOut(port, data)) if port == PORT && data.len() == 2 => {
                return match u16::from_le_bytes([data[0], data[1]]) {
                    ip if ip == CODE + 1 => Ok(false),
                    ip if ip == CODE => Ok(true),
                    ip => Err(format!("its #DB returned to {ip:#x}")),
                };
            }
            Ok(VcpuExit::Hlt) => return Err("it halted without its #DB".to_string()),
            Ok(_) => {}
            Err(e) if matches!(e.errno(), libc::EINTR | libc::EAGAIN) => {}
            Err(e) => return Err(format!("running it: {e}")),
        }
    }
    Err("no answer from it".to_string())
}

// Using this for easier explicit type-casting to help IDEs interpret the code.
type VcpuCell = Cell<Option<*mut Vcpu>>;

/// A wrapper around creating and using a kvm-based VCPU.
pub struct Vcpu {
    fd: VcpuFd,
    id: u8,
    mmio_bus: Option<devices::Bus>,
    #[allow(dead_code)]
    #[cfg_attr(all(test, target_arch = "aarch64"), allow(unused))]
    exit_evt: EventFd,

    #[cfg(target_arch = "x86_64")]
    io_bus: devices::Bus,
    #[cfg(target_arch = "x86_64")]
    cpuid: CpuId,
    #[cfg(target_arch = "x86_64")]
    msr_list: MsrList,
    /// Whether the guest sees Hyper-V, whose MSRs a snapshot then keeps too.
    #[cfg(target_arch = "x86_64")]
    hyperv: bool,
    #[cfg(target_arch = "x86_64")]
    kernel_enomem_workaround: bool,
    /// The guest's memory, when this vCPU takes the guest's #DB exits to step over `int1`
    /// ([`Vcpu::step_over_int1`]).
    #[cfg(target_arch = "x86_64")]
    int1_memory: Option<GuestMemoryMmap>,

    #[cfg(target_arch = "x86_64")]
    virtiofs_test: Option<super::virtiofs_test::EnqueueProbe>,

    #[cfg(target_arch = "aarch64")]
    mpidr: u64,

    // The receiving end of events channel owned by the vcpu side.
    event_receiver: Receiver<VcpuEvent>,
    // The transmitting end of the events channel which will be given to the handler.
    event_sender: Option<Sender<VcpuEvent>>,
    // The receiving end of the responses channel which will be given to the handler.
    response_receiver: Option<Receiver<VcpuResponse>>,
    // The transmitting end of the responses channel owned by the vcpu side.
    response_sender: Sender<VcpuResponse>,

    #[cfg(feature = "tee")]
    pm_sender: Sender<WorkerMessage>,
}

impl Vcpu {
    thread_local!(static TLS_VCPU_PTR: VcpuCell = const { Cell::new(None) });

    /// Associates `self` with the current thread.
    ///
    /// It is a prerequisite to successfully run `init_thread_local_data()` before using
    /// `run_on_thread_local()` on the current thread.
    /// This function will return an error if there already is a `Vcpu` present in the TLS.
    fn init_thread_local_data(&mut self) -> Result<()> {
        Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
            if cell.get().is_some() {
                return Err(Error::VcpuTlsInit);
            }
            cell.set(Some(self as *mut Vcpu));
            Ok(())
        })
    }

    /// Deassociates `self` from the current thread.
    ///
    /// Should be called if the current `self` had called `init_thread_local_data()` and
    /// now needs to move to a different thread.
    ///
    /// Fails if `self` was not previously associated with the current thread.
    fn reset_thread_local_data(&mut self) -> Result<()> {
        // Best-effort to clean up TLS. If the `Vcpu` was moved to another thread
        // _before_ running this, then there is nothing we can do.
        Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
            if let Some(vcpu_ptr) = cell.get()
                && std::ptr::eq(vcpu_ptr, self)
            {
                Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| cell.take());
                return Ok(());
            }
            Err(Error::VcpuTlsNotPresent)
        })
    }

    /// Runs `func` for the `Vcpu` associated with the current thread.
    ///
    /// It requires that `init_thread_local_data()` was run on this thread.
    ///
    /// Fails if there is no `Vcpu` associated with the current thread.
    ///
    /// # Safety
    ///
    /// This is marked unsafe as it allows temporary aliasing through
    /// dereferencing from pointer an already borrowed `Vcpu`.
    unsafe fn run_on_thread_local<F>(func: F) -> Result<()>
    where
        F: FnOnce(&mut Vcpu),
    {
        unsafe {
            Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
                if let Some(vcpu_ptr) = cell.get() {
                    // Dereferencing here is safe since `TLS_VCPU_PTR` is populated/non-empty,
                    // and it is being cleared on `Vcpu::drop` so there is no dangling pointer.
                    let vcpu_ref: &mut Vcpu = &mut *vcpu_ptr;
                    func(vcpu_ref);
                    Ok(())
                } else {
                    Err(Error::VcpuTlsNotPresent)
                }
            })
        }
    }

    /// Registers a signal handler which makes use of TLS and kvm immediate exit to
    /// kick the vcpu running on the current thread, if there is one.
    pub fn register_kick_signal_handler() {
        extern "C" fn handle_signal(_: c_int, _: *mut siginfo_t, _: *mut c_void) {
            // This is safe because it's temporarily aliasing the `Vcpu` object, but we are
            // only reading `vcpu.fd` which does not change for the lifetime of the `Vcpu`.
            unsafe {
                let _ = Vcpu::run_on_thread_local(|vcpu: &mut Vcpu| {
                    vcpu.fd.set_kvm_immediate_exit(1);
                    fence(Ordering::Release);
                });
            }
        }

        register_signal_handler(sigrtmin() + VCPU_RTSIG_OFFSET, handle_signal)
            .expect("Failed to register vcpu signal handler");
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `cpuid` - The `CpuId` listing the supported capabilities of this vcpu.
    /// * `msr_list` - The `MsrList` listing the supported MSRs for this vcpu.
    /// * `io_bus` - The io-bus used to access port-io devices.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    #[cfg(target_arch = "x86_64")]
    pub fn new_x86_64(
        id: u8,
        vm_fd: &VmFd,
        cpuid: CpuId,
        msr_list: MsrList,
        io_bus: devices::Bus,
        exit_evt: EventFd,
        #[cfg(feature = "tee")] pm_sender: Sender<WorkerMessage>,
    ) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        let kernel_enomem_workaround = if env::var_os("KRUN_ENOMEM_WORKAROUND").is_some() {
            debug!("Enabling ENOMEM workaround");
            true
        } else {
            false
        };

        // Initially the cpuid per vCPU is the one supported by this VM.
        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            io_bus,
            cpuid,
            msr_list,
            hyperv: false,
            kernel_enomem_workaround,
            int1_memory: None,
            virtiofs_test: None,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
            #[cfg(feature = "tee")]
            pm_sender,
        })
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    /// * `create_ts` - A timestamp used by the vcpu to calculate its lifetime.
    #[cfg(target_arch = "aarch64")]
    pub fn new_aarch64(id: u8, vm_fd: &VmFd, exit_evt: EventFd) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            mpidr: 0,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
        })
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    /// * `create_ts` - A timestamp used by the vcpu to calculate its lifetime.
    #[cfg(target_arch = "riscv64")]
    pub fn new_riscv64(id: u8, vm_fd: &VmFd, exit_evt: EventFd) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
        })
    }

    /// Returns the cpu index as seen by the guest OS.
    pub fn cpu_index(&self) -> u8 {
        self.id
    }

    /// Gets the MPIDR register value.
    #[cfg(target_arch = "aarch64")]
    pub fn get_mpidr(&self) -> u64 {
        self.mpidr
    }

    /// Sets a MMIO bus for this vcpu.
    pub fn set_mmio_bus(&mut self, mmio_bus: devices::Bus) {
        self.mmio_bus = Some(mmio_bus);
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(unused_variables)]
    /// Configures a x86_64 specific vcpu and should be called once per vcpu.
    ///
    /// # Arguments
    ///
    /// * `machine_config` - The machine configuration of this microvm needed for the CPUID configuration.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_start_addr` - Offset from `guest_mem` at which the kernel starts.
    pub fn configure_x86_64(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        kernel_start_addr: GuestAddress,
        vcpu_config: &VcpuConfig,
        kernel_boot: bool,
        pvh: bool,
    ) -> Result<()> {
        let cpuid_vm_spec = VmSpec::new(
            self.id,
            vcpu_config.vcpu_count,
            vcpu_config.ht_enabled,
            vcpu_config.nested_enabled,
        )
        .map_err(Error::CpuId)?
        .with_pmu_enabled(vcpu_config.pmu_enabled);

        filter_cpuid(&mut self.cpuid, &cpuid_vm_spec).map_err(|e| {
            error!("Failure in configuring CPUID for vcpu {}: {:?}", self.id, e);
            Error::CpuId(e)
        })?;

        if let Some(template) = vcpu_config.cpu_template {
            match template {
                CpuFeaturesTemplate::T2 => {
                    t2::set_cpuid_entries(&mut self.cpuid, &cpuid_vm_spec).map_err(Error::CpuId)?
                }
                CpuFeaturesTemplate::C3 => {
                    c3::set_cpuid_entries(&mut self.cpuid, &cpuid_vm_spec).map_err(Error::CpuId)?
                }
            }
        }

        hide_cet(&mut self.cpuid);

        if vcpu_config.hyperv_enabled {
            use arch::x86_64::linux::hyperv;
            let off = match hyperv::apply(&self.fd, &mut self.cpuid) {
                Ok(synic) => {
                    // Enlightened: a snapshot keeps the Hyper-V MSRs too.
                    self.hyperv = true;
                    (!synic).then(|| {
                        "Hyper-V SynIC unavailable on this host: synthetic timers off".to_string()
                    })
                }
                // A KVM built without Hyper-V emulation (CONFIG_KVM_HYPERV off): the guest
                // keeps the plain KVM CPUID.
                Err(hyperv::Error::SupportedHvCpuid(e)) => Some(format!(
                    "Hyper-V unavailable on this host ({e}): enlightenments off"
                )),
                Err(e) => return Err(Error::HyperV(e)),
            };
            if self.id == 0
                && let Some(msg) = off
            {
                warn!("{msg}");
            }
        }

        self.fd
            .set_cpuid2(&self.cpuid)
            .map_err(Error::VcpuSetCpuid)?;

        if int1_workaround(vcpu_config.hyperv_enabled) {
            // The guest's #DB exits come here (KVM_EXIT_DEBUG); no breakpoint of the host's
            // (DR7 0), so the guest's own hardware breakpoints are off while this is on.
            let debug = kvm_bindings::kvm_guest_debug {
                control: kvm_bindings::KVM_GUESTDBG_ENABLE | kvm_bindings::KVM_GUESTDBG_USE_HW_BP,
                ..Default::default()
            };
            self.fd
                .set_guest_debug(&debug)
                .map_err(Error::VcpuSetGuestDebug)?;
            self.int1_memory = Some(guest_mem.clone());
            if self.id == 0 {
                info!(
                    "the guest's #DB exits come to the VMM, to step over int1 (its hardware \
                     breakpoints are off)"
                );
            }
        }

        self.virtiofs_test = super::virtiofs_test::EnqueueProbe::configure(&self.fd, guest_mem)
            .map_err(Error::VcpuSetGuestDebug)?;

        if kernel_boot {
            arch::x86_64::msr::setup_msrs(&self.fd).map_err(Error::MSRSConfiguration)?;
            arch::x86_64::regs::setup_regs(&self.fd, kernel_start_addr.raw_value(), self.id, pvh)
                .map_err(Error::REGSConfiguration)?;
            arch::x86_64::regs::setup_fpu(&self.fd).map_err(Error::FPUConfiguration)?;
            arch::x86_64::regs::setup_sregs(guest_mem, &self.fd, self.id, pvh)
                .map_err(Error::SREGSConfiguration)?;
            arch::x86_64::interrupts::set_lint(&self.fd).map_err(Error::LocalIntConfiguration)?;
        } else {
            arch::x86_64::msr::enable_fast_strings(&self.fd).map_err(Error::MSRSConfiguration)?;
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Configures an aarch64 specific vcpu.
    ///
    /// # Arguments
    ///
    /// * `vm_fd` - The kvm `VmFd` for this microvm.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_load_addr` - Offset from `guest_mem` at which the kernel is loaded.
    pub fn configure_aarch64(
        &mut self,
        vm_fd: &VmFd,
        mem_info: &ArchMemoryInfo,
        kernel_load_addr: GuestAddress,
    ) -> Result<()> {
        let mut kvi: kvm_bindings::kvm_vcpu_init = kvm_bindings::kvm_vcpu_init::default();

        // This reads back the kernel's preferred target type.
        vm_fd
            .get_preferred_target(&mut kvi)
            .map_err(Error::VcpuArmPreferredTarget)?;
        // We already checked that the capability is supported.
        kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PSCI_0_2;
        // Non-boot cpus are powered off initially.
        if self.id > 0 {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_POWER_OFF;
        }

        if vm_fd.check_extension(kvm_ioctls::Cap::ArmPtrAuthAddress) {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PTRAUTH_ADDRESS;
        }
        if vm_fd.check_extension(kvm_ioctls::Cap::ArmPtrAuthGeneric) {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PTRAUTH_GENERIC;
        }

        // Expose SVE to the guest when the host can virtualise it.
        let sve = vm_fd.check_extension(kvm_ioctls::Cap::ArmSve);
        if sve {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_SVE;
        }

        self.fd.vcpu_init(&kvi).map_err(Error::VcpuArmInit)?;

        // Must precede any register access; KVM returns -EPERM until finalized.
        if sve {
            self.fd
                .vcpu_finalize(&(kvm_bindings::KVM_ARM_VCPU_SVE as std::os::raw::c_int))
                .map_err(Error::VcpuArmFinalize)?;
        }

        arch::aarch64::regs::setup_regs(&self.fd, self.id, kernel_load_addr.raw_value(), mem_info)
            .map_err(Error::REGSConfiguration)?;

        self.mpidr = arch::aarch64::regs::read_mpidr(&self.fd).map_err(Error::REGSConfiguration)?;

        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    /// Configures an riscv64 specific vcpu.
    ///
    /// # Arguments
    ///
    /// * `vm_fd` - The kvm `VmFd` for this microvm.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_load_addr` - Offset from `guest_mem` at which the kernel is loaded.
    pub fn configure_riscv64(
        &mut self,
        _vm_fd: &VmFd,
        guest_mem: &GuestMemoryMmap,
        kernel_load_addr: GuestAddress,
    ) -> Result<()> {
        arch::riscv64::regs::setup_regs(&self.fd, self.id, kernel_load_addr.raw_value(), guest_mem)
            .map_err(Error::REGSConfiguration)?;
        Ok(())
    }

    /// Moves the vcpu to its own thread and constructs a VcpuHandle.
    /// The handle can be used to control the remote vcpu.
    pub fn start_threaded(mut self) -> Result<VcpuHandle> {
        let event_sender = self.event_sender.take().unwrap();
        let response_receiver = self.response_receiver.take().unwrap();
        let (init_tls_sender, init_tls_receiver) = unbounded();
        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", self.cpu_index()))
            .spawn(move || {
                self.init_thread_local_data()
                    .expect("Cannot cleanly initialize vcpu TLS.");

                init_tls_sender
                    .send(true)
                    .expect("Cannot notify vcpu TLS initialization.");

                self.run();
            })
            .map_err(Error::VcpuSpawn)?;

        init_tls_receiver
            .recv()
            .expect("Error waiting for TLS initialization.");

        Ok(VcpuHandle::new(
            event_sender,
            response_receiver,
            vcpu_thread,
        ))
    }

    /// The values of the MSRs `indices` that this vCPU's KVM implements: `KVM_GET_MSRS` stops
    /// at the first one it refuses, which is left out.
    #[cfg(target_arch = "x86_64")]
    fn read_msrs(&self, indices: &[u32]) -> Result<Vec<kvm_msr_entry>> {
        let mut read = Vec::with_capacity(indices.len());
        let mut rest = indices;
        while !rest.is_empty() {
            let entries: Vec<kvm_msr_entry> = rest
                .iter()
                .map(|&index| kvm_msr_entry {
                    index,
                    ..Default::default()
                })
                .collect();
            let mut msrs = Msrs::from_entries(&entries).map_err(Error::VcpuFam)?;
            let n = self.fd.get_msrs(&mut msrs).map_err(Error::VcpuGetMsrs)?;
            read.extend_from_slice(&msrs.as_slice()[..n]);
            // Skip the one refused, if any, and carry on past it.
            rest = &rest[(n + 1).min(rest.len())..];
        }
        Ok(read)
    }

    /// Write `entries` in order, every one of which KVM must take.
    #[cfg(target_arch = "x86_64")]
    fn write_msrs(&self, entries: &[kvm_msr_entry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let msrs = Msrs::from_entries(entries).map_err(Error::VcpuFam)?;
        let n = self.fd.set_msrs(&msrs).map_err(Error::VcpuSetMsrs)?;
        match entries.get(n) {
            Some(refused) => Err(Error::VcpuSetMsrsRefused(refused.index)),
            None => Ok(()),
        }
    }

    /// This vCPU's state, to rebuild it with [`Vcpu::restore_state`]. The vCPU must not be
    /// running, nor any other vCPU of the VM.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn save_state(&self) -> Result<VcpuState> {
        /*
         * Ordering requirements:
         *
         * KVM_GET_MP_STATE calls kvm_apic_accept_events(), which might modify
         * vCPU/LAPIC state. As such, it must be done before most everything
         * else, otherwise we cannot restore everything and expect it to work.
         *
         * KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
         * still running.
         *
         * KVM_GET_LAPIC may change state of LAPIC before returning it.
         *
         * GET_VCPU_EVENTS should probably be last to save. The code looks as
         * it might as well be affected by internal state modifications of the
         * GET ioctls.
         *
         * SREGS saves/restores a pending interrupt, similar to what
         * VCPU_EVENTS also does.
         *
         * GET_MSRS requires a pre-populated data structure to do something
         * meaningful. For SET_MSRS it will then contain good data.
         */

        let mp_state = self.fd.get_mp_state().map_err(Error::VcpuGetMpState)?;
        let regs = self.fd.get_regs().map_err(Error::VcpuGetRegs)?;
        let sregs = self.fd.get_sregs().map_err(Error::VcpuGetSregs)?;
        let xsave = self.fd.get_xsave().map_err(Error::VcpuGetXsave)?;
        let xcrs = self.fd.get_xcrs().map_err(Error::VcpuGetXcrs)?;
        let debug_regs = self.fd.get_debug_regs().map_err(Error::VcpuGetDebugRegs)?;
        let lapic = self.fd.get_lapic().map_err(Error::VcpuGetLapic)?;
        let msrs = self.read_msrs(self.msr_list.as_slice())?;
        let hyperv_msrs = if self.hyperv {
            self.read_msrs(arch::x86_64::linux::hyperv::SNAPSHOT_MSRS)?
        } else {
            Vec::new()
        };
        let vcpu_events = self
            .fd
            .get_vcpu_events()
            .map_err(Error::VcpuGetVcpuEvents)?;
        // The CPUID KVM runs the vCPU with, not the one it was configured with: a restored
        // vCPU runs the snapshot's, and a snapshot of it must keep that one (local patch).
        let cpuid = self
            .fd
            .get_cpuid2(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VcpuGetCpuid)?;
        Ok(VcpuState {
            cpuid: cpuid.as_slice().to_vec(),
            msrs,
            hyperv_msrs,
            debug_regs,
            lapic,
            mp_state,
            regs,
            sregs,
            vcpu_events,
            xcrs,
            xsave,
        })
    }

    /// Put back the state [`Vcpu::save_state`] took, on a vCPU configured as the saved one was
    /// (its CPUID, Hyper-V and SynIC included).
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn restore_state(&self, state: &VcpuState) -> Result<()> {
        /*
         * Ordering requirements:
         *
         * KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
         * still running.
         *
         * Some SET ioctls (like set_mp_state) depend on kvm_vcpu_is_bsp(), so
         * if we ever change the BSP, we have to do that before restoring anything.
         * The same seems to be true for CPUID stuff.
         *
         * SREGS saves/restores a pending interrupt, similar to what
         * VCPU_EVENTS also does.
         *
         * SET_REGS clears pending exceptions unconditionally, thus, it must be
         * done before SET_VCPU_EVENTS, which restores it.
         *
         * SET_LAPIC must come after SET_SREGS, because the latter restores
         * the apic base msr.
         *
         * SET_LAPIC must come before SET_MSRS, because the TSC deadline MSR
         * only restores successfully, when the LAPIC is correctly configured.
         */
        let cpuid = CpuId::from_entries(&state.cpuid).map_err(Error::VcpuFam)?;
        self.fd.set_cpuid2(&cpuid).map_err(Error::VcpuSetCpuid)?;
        self.fd
            .set_mp_state(state.mp_state)
            .map_err(Error::VcpuSetMpState)?;
        self.fd.set_regs(&state.regs).map_err(Error::VcpuSetRegs)?;
        self.fd
            .set_sregs(&state.sregs)
            .map_err(Error::VcpuSetSregs)?;
        unsafe {
            self.fd
                .set_xsave(&state.xsave)
                .map_err(Error::VcpuSetXsave)?;
        }
        self.fd.set_xcrs(&state.xcrs).map_err(Error::VcpuSetXcrs)?;
        self.fd
            .set_debug_regs(&state.debug_regs)
            .map_err(Error::VcpuSetDebugRegs)?;
        self.fd
            .set_lapic(&state.lapic)
            .map_err(Error::VcpuSetLapic)?;
        self.write_msrs(&state.msrs)?;
        // In their own order, after the rest: see `SNAPSHOT_MSRS`.
        self.write_msrs(&state.hyperv_msrs)?;
        self.fd
            .set_vcpu_events(&state.vcpu_events)
            .map_err(Error::VcpuSetVcpuEvents)?;
        Ok(())
    }

    /// The byte at the guest's linear address `va`, through the guest's long-mode page tables
    /// ([`guest_linear_byte`]). Not KVM_TRANSLATE: its walk is a supervisor access, which SMAP
    /// refuses on a user page.
    #[cfg(target_arch = "x86_64")]
    fn guest_byte(&self, mem: &GuestMemoryMmap, va: u64) -> Option<u8> {
        let sregs = self.fd.get_sregs().ok()?;
        guest_linear_byte(mem, sregs.cr3, sregs.cr4, sregs.efer, va)
    }

    /// Deliver a #DB of the guest's that this vCPU took ([`int1_workaround`]) as the hardware
    /// would. An `int1` raises its #DB after the instruction, but this host reports it with RIP
    /// still on the `int1`, so RIP moves past it first; any other #DB is delivered where it
    /// came. Then DR6 takes the exit's bits, as KVM sets it when it delivers a #DB itself, and
    /// KVM injects the #DB.
    ///
    /// Known limits: an `int1` behind a prefix (`66 f1`), or one outside long mode, is not
    /// recognized and still loops; and a single-step trap (TF) that lands on an `int1` cannot be
    /// told from the `int1`'s own #DB on the faulty host, so the `int1` is stepped over unrun and
    /// the guest's debugger sees one trap instead of two. Nor is KVM's own single-step over an
    /// NMI window (SVM without vNMI) absorbed any more once this is on: the guest may get a
    /// single-step trap it never asked for, should an NMI arrive during another's IRET.
    #[cfg(target_arch = "x86_64")]
    fn step_over_int1(&self, debug: kvm_bindings::kvm_debug_exit_arch) -> Result<()> {
        const INT1: u8 = 0xf1;
        const DR6_ACTIVE_LOW: u64 = 0xffff_0ff0;
        const DR6_TRAP_BITS: u64 = 0xf;
        const DR6_RESERVED_12: u64 = 1 << 12;

        let at_int1 = self
            .int1_memory
            .as_ref()
            .and_then(|mem| self.guest_byte(mem, debug.pc))
            == Some(INT1);
        if at_int1 {
            let mut regs = self.fd.get_regs().map_err(Error::VcpuStepInt1)?;
            regs.rip += 1;
            self.fd.set_regs(&regs).map_err(Error::VcpuStepInt1)?;
        }
        debug!(
            "vcpu {}: #DB at {:#x}, dr6 {:#x}{}",
            self.id,
            debug.pc,
            debug.dr6,
            if at_int1 { ", stepped over int1" } else { "" }
        );
        // kvm_deliver_exception_payload's DR6 for a #DB.
        let mut regs = self.fd.get_debug_regs().map_err(Error::VcpuStepInt1)?;
        let payload = debug.dr6 ^ DR6_ACTIVE_LOW;
        regs.dr6 = (regs.dr6 & !DR6_TRAP_BITS) | DR6_ACTIVE_LOW;
        regs.dr6 |= payload;
        regs.dr6 ^= payload & DR6_ACTIVE_LOW;
        regs.dr6 &= !DR6_RESERVED_12;
        self.fd.set_debug_regs(&regs).map_err(Error::VcpuStepInt1)?;
        let inject = kvm_bindings::kvm_guest_debug {
            control: kvm_bindings::KVM_GUESTDBG_ENABLE
                | kvm_bindings::KVM_GUESTDBG_USE_HW_BP
                | kvm_bindings::KVM_GUESTDBG_INJECT_DB,
            ..Default::default()
        };
        match self.fd.set_guest_debug(&inject) {
            // An exception already pending: KVM refuses to queue the #DB beside it. The guest
            // takes the pending one; this #DB is lost, which beats ending the VM over it.
            Err(e) if e.errno() == libc::EBUSY => {
                warn!(
                    "vcpu {}: #DB at {:#x} dropped: an exception is pending",
                    self.id, debug.pc
                );
                Ok(())
            }
            r => r.map_err(Error::VcpuStepInt1),
        }
    }

    /// Whether the vCPU runs real-mode code (CR0.PE clear), as BIOS callers do; an error reads
    /// as not, so the BIOS port fails closed (local patch).
    #[cfg(target_arch = "x86_64")]
    fn in_real_mode(&self) -> bool {
        self.fd.get_sregs().is_ok_and(|sregs| sregs.cr0 & 1 == 0)
    }

    /// Logs a KVM_EXIT_INTERNAL_ERROR: which vCPU, KVM's suberror and data words, and on
    /// x86_64 where the vCPU was (local patch).
    fn log_internal_error(&mut self) {
        // SAFETY: only called on a KVM_EXIT_INTERNAL_ERROR exit, for which `internal` is the
        // union member KVM filled; its integer fields accept any bit pattern.
        let internal = unsafe { self.fd.get_kvm_run().__bindgen_anon_1.internal };
        error!(
            "Received KVM_EXIT_INTERNAL_ERROR signal: vcpu={}, {}{}",
            self.id,
            internal_error_detail(internal.suberror, internal.ndata, &internal.data),
            self.internal_error_place()
        );
    }

    /// Where the vCPU was at an internal error; each register set that cannot be read is
    /// reported in place of its values (local patch).
    #[cfg(target_arch = "x86_64")]
    fn internal_error_place(&self) -> String {
        let regs = match self.fd.get_regs() {
            Ok(regs) => format!("rip={:#x}", regs.rip),
            Err(e) => format!("regs unreadable: {e}"),
        };
        let sregs = match self.fd.get_sregs() {
            Ok(sregs) => format!(
                "cs={:#x} cs.base={:#x} cr0={:#x} cr3={:#x} efer={:#x}",
                sregs.cs.selector, sregs.cs.base, sregs.cr0, sregs.cr3, sregs.efer
            ),
            Err(e) => format!("sregs unreadable: {e}"),
        };
        format!(", {regs}, {sregs}")
    }

    /// Nothing is reported off x86_64: no registers are read there (local patch).
    #[cfg(not(target_arch = "x86_64"))]
    fn internal_error_place(&self) -> String {
        String::new()
    }

    /// Runs the vCPU in KVM context and handles the kvm exit reason.
    ///
    /// Returns error or enum specifying whether emulation was handled or interrupted.
    fn run_emulation(&mut self) -> Result<VcpuEmulation> {
        // This is a workaround for a kernel bug in the Linux
        // kernel (6.12 and 6.13).
        // https://github.com/containers/libkrun/issues/314#issuecomment-2818154193
        #[cfg(target_arch = "x86_64")]
        {
            if self.kernel_enomem_workaround {
                thread::sleep(Duration::from_millis(5));
            }
        }

        match self.fd.run() {
            Ok(run) => match run {
                #[cfg(feature = "tee")]
                VcpuExit::Hypercall(hypercall) => {
                    if hypercall.nr != 12
                    /* KVM_HC_MAP_GPA_RANGE */
                    {
                        return Err(Error::VcpuUnsupportedHypercall);
                    }

                    let gpa = hypercall.args[0];
                    let size = hypercall.args[1] * 0x1000; /* TARGET_PAGE_SIZE */
                    let attributes = hypercall.args[2];

                    let private = !matches!(attributes, 0);

                    let mem_properties = MemoryProperties { gpa, size, private };

                    let (response_sender, response_receiver) = unbounded();
                    self.pm_sender
                        .send(WorkerMessage::ConvertMemory(
                            response_sender.clone(),
                            mem_properties,
                        ))
                        .unwrap();
                    if !response_receiver.recv().unwrap() {
                        error!(
                            "Unable to convert memory with properties: gpa: 0x{gpa:x} size: 0x{size:x} to_private: {private}"
                        );
                        return Err(Error::VcpuUnhandledKvmExit);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoIn(addr, data) => {
                    self.io_bus.read(0, u64::from(addr), data);
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoOut(addr, data) => {
                    // The paravirtual BIOS serves real-mode boot code only (local patch): a
                    // protected-mode OS, or its x86 emulator running the stub, never reaches it.
                    let port = u64::from(addr);
                    let bios = devices::legacy::PVBIOS_PORT
                        ..devices::legacy::PVBIOS_PORT + devices::legacy::PVBIOS_PORT_LEN;
                    if bios.contains(&port) {
                        // Off the vCPU's run area first: reading its mode needs the fd again.
                        let mut call = [0u8; 4];
                        let len = data.len().min(call.len());
                        call[..len].copy_from_slice(&data[..len]);
                        if self.in_real_mode() {
                            self.io_bus.write(0, port, &call[..len]);
                        }
                    } else {
                        self.io_bus.write(0, port, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(feature = "tee")]
                VcpuExit::MemoryFault { gpa, size, flags } => {
                    if flags & !kvm_bindings::KVM_MEMORY_EXIT_FLAG_PRIVATE as u64 != 0 {
                        println!("KVM_EXIT_MEMORY_FAULT: Unknown flag {flags}");
                        Err(Error::VcpuUnhandledKvmExit)
                    } else {
                        let private = (flags & (KVM_MEMORY_EXIT_FLAG_PRIVATE as u64)) != 0;
                        let mem_properties = MemoryProperties { gpa, size, private };
                        let (response_sender, response_receiver) = unbounded();
                        self.pm_sender
                            .send(WorkerMessage::ConvertMemory(
                                response_sender.clone(),
                                mem_properties,
                            ))
                            .unwrap();
                        if !response_receiver.recv().unwrap() {
                            error!(
                                "Unable to convert memory with properties: gpa: 0x{gpa:x} size: 0x{size:x} to_private: {private}"
                            );
                            return Err(Error::VcpuUnhandledKvmExit);
                        }
                        Ok(VcpuEmulation::Handled)
                    }
                }
                VcpuExit::MmioRead(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.read(0, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::MmioWrite(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.write(0, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                // The SynIC's MSR writes and the Hyper-V hypercalls KVM leaves to userspace
                // (local patch). With no VMBus there is nothing to set up for the former; a
                // hypercall is refused as one the hypervisor does not implement.
                #[cfg(target_arch = "x86_64")]
                VcpuExit::Hyperv => {
                    let run = self.fd.get_kvm_run();
                    // SAFETY: on KVM_EXIT_HYPERV the `hyperv` member of the exit union is the
                    // one KVM filled in.
                    let hyperv = unsafe { &mut run.__bindgen_anon_1.hyperv };
                    debug!("vcpu {}: Hyper-V exit, type {}", self.id, hyperv.type_);
                    if hyperv.type_ == kvm_bindings::KVM_EXIT_HYPERV_HCALL {
                        hyperv.u.hcall.result =
                            arch::x86_64::linux::hyperv::HV_STATUS_INVALID_HYPERCALL_CODE;
                    }
                    Ok(VcpuEmulation::Handled)
                }
                // A #DB of the guest's, on a host where this vCPU takes them (local patch).
                #[cfg(target_arch = "x86_64")]
                VcpuExit::Debug(debug) => {
                    if let Some(probe) = &mut self.virtiofs_test {
                        probe
                            .handle(&self.fd, debug.pc, self.id)
                            .map_err(Error::VcpuSetGuestDebug)?;
                    } else {
                        self.step_over_int1(debug)?;
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::Hlt => {
                    info!("Received KVM_EXIT_HLT signal");
                    Ok(VcpuEmulation::Stopped)
                }
                VcpuExit::Shutdown => {
                    // A triple fault: the guest's own reset path (reboot=triple), or the last
                    // resort when reboot=acpi/kbd could not be taken. Reported as a reset so a
                    // supervisor can reboot in place (local patch, see VENDOR.md).
                    info!("Received KVM_EXIT_SHUTDOWN signal");
                    Ok(VcpuEmulation::Reset)
                }
                // Documentation specifies that below kvm exits are considered
                // errors.
                VcpuExit::FailEntry(reason, vcpu) => {
                    error!("Received KVM_EXIT_FAIL_ENTRY signal: reason={reason}, vcpu={vcpu}");
                    Err(Error::VcpuUnhandledKvmExit)
                }
                VcpuExit::InternalError => {
                    self.log_internal_error();
                    Err(Error::VcpuUnhandledKvmExit)
                }
                VcpuExit::SystemEvent(event, _reason) => match event {
                    KVM_SYSTEM_EVENT_SHUTDOWN => {
                        info!("Received KVM_SYSTEM_EVENT_SHUTDOWN");
                        Ok(VcpuEmulation::Stopped)
                    }
                    KVM_SYSTEM_EVENT_RESET => {
                        // Reported as a reset (local patch, see VENDOR.md).
                        info!("Received KVM_SYSTEM_EVENT_RESET");
                        Ok(VcpuEmulation::Reset)
                    }
                    _ => {
                        error!("Received an unexpected System Event: {event}");
                        Ok(VcpuEmulation::Stopped)
                    }
                },
                r => {
                    // TODO: Are we sure we want to finish running a vcpu upon
                    // receiving a vm exit that is not necessarily an error?
                    error!("Unexpected exit reason on vcpu run: {r:?}");
                    Err(Error::VcpuUnhandledKvmExit)
                }
            },
            // The unwrap on raw_os_error can only fail if we have a logic
            // error in our code in which case it is better to panic.
            Err(ref e) => {
                match e.errno() {
                    libc::EAGAIN => Ok(VcpuEmulation::Handled),
                    libc::EINTR => {
                        self.fd.set_kvm_immediate_exit(0);
                        // Notify that this KVM_RUN was interrupted.
                        Ok(VcpuEmulation::Interrupted)
                    }
                    _ => {
                        error!("Failure during vcpu run: {e}");
                        Err(Error::VcpuUnhandledKvmExit)
                    }
                }
            }
        }
    }

    /// Main loop of the vCPU thread.
    ///
    /// Runs the vCPU in KVM context in a loop. Handles KVM_EXITs then goes back in.
    /// Note that the state of the VCPU and associated VM must be setup first for this to do
    /// anything useful.
    pub fn run(&mut self) {
        // Start running the machine state in the `Paused` state.
        StateMachine::run(self, Self::paused);
    }

    // This is the main loop of the `Running` state.
    fn running(&mut self) -> StateMachine<Self> {
        // This loop is here just for optimizing the emulation path.
        // No point in ticking the state machine if there are no external events.
        loop {
            match self.run_emulation() {
                // Emulation ran successfully, continue.
                Ok(VcpuEmulation::Handled) => (),
                // Emulation was interrupted, check external events.
                Ok(VcpuEmulation::Interrupted) => break,
                // If the guest was rebooted or halted:
                // - vCPU0 will always exit out of `KVM_RUN` with KVM_EXIT_SHUTDOWN or
                //   KVM_EXIT_HLT.
                // - the other vCPUs won't ever exit out of `KVM_RUN`, but they won't consume CPU.
                // Moreover if we allow the vCPU0 thread to finish execution, this might generate a
                // seccomp failure because musl calls `sigprocmask` as part of `pthread_exit`.
                // So we pause vCPU0 and send a signal to the emulation thread to stop the VMM.
                Ok(VcpuEmulation::Stopped) => return self.exit(FC_EXIT_CODE_OK),
                // The guest asked to reset: exit with a code the supervisor can relaunch on.
                // Same rendezvous as Stopped (see above).
                Ok(VcpuEmulation::Reset) => return self.exit(KRUN_EXIT_GUEST_RESET),
                // Emulation errors lead to vCPU exit.
                Err(_) => return self.exit(FC_EXIT_CODE_GENERIC_ERROR),
            }
        }

        // By default don't change state.
        let mut state = StateMachine::next(Self::running);

        // Break this emulation loop on any transition request/external event.
        match self.event_receiver.try_recv() {
            // Running ---- Pause ----> Paused
            Ok(VcpuEvent::Pause) => {
                // Tell the guest's kvmclock it was stopped (local patch, see VENDOR.md), so its
                // soft lockup and RCU stall detectors do not count the pause as a stall on
                // resume. EINVAL: the guest does not use kvmclock.
                #[cfg(target_arch = "x86_64")]
                if let Err(e) = self.fd.kvmclock_ctrl()
                    && e.errno() != libc::EINVAL
                {
                    warn!("vcpu {}: KVM_KVMCLOCK_CTRL: {e}", self.cpu_index());
                }
                self.response_sender
                    .send(VcpuResponse::Paused)
                    .expect("failed to send pause status");

                // Move to 'paused' state.
                state = StateMachine::next(Self::paused);
            }
            Ok(VcpuEvent::Resume) => {
                self.response_sender
                    .send(VcpuResponse::Resumed)
                    .expect("failed to send resume status");
            }
            // A running vCPU's state is not consistent: pause it first.
            #[cfg(target_arch = "x86_64")]
            Ok(VcpuEvent::SaveState | VcpuEvent::RestoreState(_)) => {
                self.response_sender
                    .send(VcpuResponse::Error("the vcpu is running".into()))
                    .expect("failed to send the vcpu state status");
            }
            // Unhandled exit of the other end.
            Err(TryRecvError::Disconnected) => {
                // Move to 'exited' state.
                state = self.exit(FC_EXIT_CODE_GENERIC_ERROR);
            }
            // All other events or lack thereof have no effect on current 'running' state.
            Err(TryRecvError::Empty) => (),
        }

        state
    }

    // This is the main loop of the `Paused` state.
    fn paused(&mut self) -> StateMachine<Self> {
        match self.event_receiver.recv() {
            // Paused ---- Resume ----> Running
            Ok(VcpuEvent::Resume) => {
                // Nothing special to do.
                self.response_sender
                    .send(VcpuResponse::Resumed)
                    .expect("failed to send resume status");
                // Move to 'running' state.
                StateMachine::next(Self::running)
            }
            // Already paused: say so, so a second pause is answered rather than left waiting.
            Ok(VcpuEvent::Pause) => {
                self.response_sender
                    .send(VcpuResponse::Paused)
                    .expect("failed to send pause status");
                StateMachine::next(Self::paused)
            }
            // Only a paused vCPU's state is consistent: the others are paused too by then.
            #[cfg(target_arch = "x86_64")]
            Ok(VcpuEvent::SaveState) => {
                let response = match self.save_state() {
                    Ok(state) => VcpuResponse::State(Box::new(state)),
                    Err(e) => VcpuResponse::Error(e.to_string()),
                };
                self.response_sender
                    .send(response)
                    .expect("failed to send the vcpu state");
                StateMachine::next(Self::paused)
            }
            #[cfg(target_arch = "x86_64")]
            Ok(VcpuEvent::RestoreState(state)) => {
                let response = match self.restore_state(&state) {
                    Ok(()) => VcpuResponse::Restored,
                    Err(e) => VcpuResponse::Error(e.to_string()),
                };
                self.response_sender
                    .send(response)
                    .expect("failed to send the vcpu restore status");
                StateMachine::next(Self::paused)
            }
            // Unhandled exit of the other end.
            Err(_) => {
                // Move to 'exited' state.
                self.exit(FC_EXIT_CODE_GENERIC_ERROR)
            }
        }
    }

    #[cfg(not(test))]
    // Transition to the exited state.
    fn exit(&mut self, exit_code: u8) -> StateMachine<Self> {
        self.response_sender
            .send(VcpuResponse::Exited(exit_code))
            .expect("failed to send Exited status");

        if let Err(e) = self.exit_evt.write(1) {
            error!("Failed signaling vcpu exit event: {e}");
        }

        // State machine reached its end.
        StateMachine::next(Self::exited)
    }

    #[cfg(not(test))]
    // This is the main loop of the `Exited` state.
    fn exited(&mut self) -> StateMachine<Self> {
        // Wait indefinitely.
        // The VMM thread will kill the entire process.
        let barrier = Barrier::new(2);
        barrier.wait();

        StateMachine::finish()
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare(&self, launcher: &mut tdx::launch::Launcher) {
        use std::os::fd::AsRawFd;
        launcher.add_vcpu_fd(self.fd.as_raw_fd());
    }

    #[cfg(test)]
    // In tests the main/vmm thread exits without 'exit()'ing the whole process.
    // All channels get closed on the other side while this Vcpu thread is still running.
    // This Vcpu thread should just do a clean finish without reporting back to the main thread.
    fn exit(&mut self, _: u8) -> StateMachine<Self> {
        // State machine reached its end.
        StateMachine::finish()
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        let _ = self.reset_thread_local_data();
    }
}

#[cfg(target_arch = "x86_64")]
/// Structure holding VCPU kvm state.
#[derive(Debug)]
#[cfg_attr(feature = "snapshot", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(test, derive(Default))]
pub struct VcpuState {
    cpuid: Vec<kvm_cpuid_entry2>,
    msrs: Vec<kvm_msr_entry>,
    /// Restored after `msrs`, in the order of [`arch::x86_64::linux::hyperv::SNAPSHOT_MSRS`].
    hyperv_msrs: Vec<kvm_msr_entry>,
    debug_regs: kvm_debugregs,
    lapic: kvm_lapic_state,
    mp_state: kvm_mp_state,
    regs: kvm_regs,
    sregs: kvm_sregs,
    vcpu_events: kvm_vcpu_events,
    xcrs: kvm_xcrs,
    xsave: kvm_xsave,
}

// Allow currently unused Pause and Exit events. These will be used by the vmm later on.
#[allow(unused)]
#[derive(Debug, Clone)]
/// List of events that the Vcpu can receive.
pub enum VcpuEvent {
    /// Pause the Vcpu.
    Pause,
    /// Event that should resume the Vcpu.
    Resume,
    /// Report the paused vCPU's state ([`VcpuResponse::State`]).
    #[cfg(target_arch = "x86_64")]
    SaveState,
    /// Put this state back into the paused vCPU ([`VcpuResponse::Restored`]).
    #[cfg(target_arch = "x86_64")]
    RestoreState(Arc<VcpuState>),
    // Serialize and Deserialize to follow after we get the support from kvm-ioctls.
}

#[derive(Debug)]
#[allow(dead_code)]
/// List of responses that the Vcpu reports.
pub enum VcpuResponse {
    /// Vcpu is paused.
    Paused,
    /// Vcpu is resumed.
    Resumed,
    /// Vcpu is stopped.
    Exited(u8),
    /// The paused vCPU's state.
    #[cfg(target_arch = "x86_64")]
    State(Box<VcpuState>),
    /// The paused vCPU took the state it was given.
    Restored,
    /// A state request failed.
    Error(String),
}

/// Wrapper over Vcpu that hides the underlying interactions with the Vcpu thread.
pub struct VcpuHandle {
    event_sender: Sender<VcpuEvent>,
    response_receiver: Receiver<VcpuResponse>,
    // Rust JoinHandles have to be wrapped in Option if you ever plan on 'join()'ing them.
    // We want to be able to join these threads in tests.
    vcpu_thread: Option<thread::JoinHandle<()>>,
}

impl VcpuHandle {
    pub fn new(
        event_sender: Sender<VcpuEvent>,
        response_receiver: Receiver<VcpuResponse>,
        vcpu_thread: thread::JoinHandle<()>,
    ) -> Self {
        Self {
            event_sender,
            response_receiver,
            vcpu_thread: Some(vcpu_thread),
        }
    }

    pub fn send_event(&self, event: VcpuEvent) -> Result<()> {
        // Use expect() to crash if the other thread closed this channel.
        self.event_sender
            .send(event)
            .expect("event sender channel closed on vcpu end.");
        // Kick the vcpu so it picks up the message.
        self.vcpu_thread
            .as_ref()
            // Safe to unwrap since constructor make this 'Some'.
            .unwrap()
            .kill(sigrtmin() + VCPU_RTSIG_OFFSET)
            .map_err(Error::SignalVcpu)?;
        Ok(())
    }

    pub fn response_receiver(&self) -> &Receiver<VcpuResponse> {
        &self.response_receiver
    }
}

/// A KVM_EXIT_INTERNAL_ERROR's suberror (`KVM_INTERNAL_ERROR_EMULATION`, 1, is an instruction
/// KVM could not emulate) and the `ndata` data words KVM set, bounded by the words there are
/// (local patch).
fn internal_error_detail(suberror: u32, ndata: u32, data: &[u64]) -> String {
    let words: Vec<String> = data
        .iter()
        .take(ndata as usize)
        .map(|word| format!("{word:#x}"))
        .collect();
    format!("suberror={suberror}, data=[{}]", words.join(", "))
}

enum VcpuEmulation {
    Handled,
    Interrupted,
    Stopped,
    /// The guest requested a reset (reboot), as opposed to a halt or power-off.
    Reset,
}

#[cfg(test)]
mod tests {
    use crossbeam_channel::unbounded;
    use std::sync::{Arc, Barrier};

    use super::*;
    #[cfg(target_arch = "aarch64")]
    use crate::vmm::builder::Payload;
    #[cfg(target_arch = "aarch64")]
    use crate::vmm::builder::create_guest_memory;
    use devices;
    #[cfg(target_arch = "x86_64")]
    use devices::legacy::KvmIoapic;

    use utils::signal::validate_signal_num;

    /// An internal error's detail lists the data words KVM set, and no more than there are.
    #[test]
    fn internal_error_detail_bounds_the_data_words() {
        let data = [0x10, 0xdead_beef, 0x3];
        assert_eq!(internal_error_detail(3, 0, &data), "suberror=3, data=[]");
        assert_eq!(
            internal_error_detail(1, 2, &data),
            "suberror=1, data=[0x10, 0xdeadbeef]"
        );
        assert_eq!(
            internal_error_detail(1, u32::MAX, &data),
            "suberror=1, data=[0x10, 0xdeadbeef, 0x3]"
        );
    }

    /// The int1 workaround's page walk, on hand-built tables: 4 and 5 levels, 4 KiB, 2 MiB and
    /// 1 GiB pages, a hole, and a guest outside long mode.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_int1_page_walk_follows_the_guest_tables() {
        use vm_memory::Bytes;
        const P: u64 = 1;
        const PS: u64 = 1 << 7;
        const LMA: u64 = 1 << 10;
        const LA57: u64 = 1 << 12;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x80_0000)]).unwrap();
        let put = |at: u64, v: u64| mem.write_obj(v, GuestAddress(at)).unwrap();
        let byte = |at: u64, v: u8| mem.write_obj(v, GuestAddress(at)).unwrap();
        // 4 levels at 0x1000: PML4[0] -> PDPT 0x2000; PDPT[0] -> PD 0x3000; PD[0] -> PT 0x4000;
        // PT[1] -> 0x5000 (4 KiB); PD[1] a 2 MiB page at 0x20_0000; PDPT[1] a 1 GiB page at 0.
        put(0x1000, 0x2000 | P);
        put(0x2000, 0x3000 | P);
        put(0x3000, 0x4000 | P);
        put(0x4000 + 8, 0x5000 | P);
        put(0x3000 + 8, 0x20_0000 | P | PS);
        put(0x2000 + 8, P | PS);
        byte(0x5123, 0xf1);
        byte(0x20_0456, 0xaa);
        byte(0x7_8000, 0xbb);
        let walk = |cr3, cr4, efer, va| guest_linear_byte(&mem, cr3, cr4, efer, va);
        assert_eq!(walk(0x1000, 0, LMA, 0x1123), Some(0xf1));
        assert_eq!(walk(0x1000, 0, LMA, 0x20_0456), Some(0xaa));
        assert_eq!(walk(0x1000, 0, LMA, (1 << 30) + 0x7_8000), Some(0xbb));
        assert_eq!(walk(0x1000, 0, LMA, 0x2000), None, "PT[2] is not present");
        assert_eq!(walk(0x1000, 0, 0, 0x1123), None, "not in long mode");
        // 5 levels: a PML5 at 0x6000 over the same PML4.
        put(0x6000, 0x1000 | P);
        assert_eq!(walk(0x6000, LA57, LMA, 0x1123), Some(0xf1));
    }

    // In tests we need to close any pending Vcpu threads on test completion.
    impl Drop for VcpuHandle {
        fn drop(&mut self) {
            // Make sure the Vcpu is out of KVM_RUN.
            self.send_event(VcpuEvent::Pause).unwrap();
            // Close the original channel so that the Vcpu thread errors and goes to exit state.
            let (event_sender, _event_receiver) = unbounded();
            self.event_sender = event_sender;
            // Wait for the Vcpu thread to finish execution
            self.vcpu_thread.take().unwrap().join().unwrap();
        }
    }

    // Auxiliary function being used throughout the tests.
    fn setup_vcpu(mem_size: usize) -> (Vm, Vcpu, GuestMemoryMmap) {
        let kvm = KvmContext::new().unwrap();
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let mut vm = Vm::new(kvm.fd()).expect("Cannot create new vm");
        #[cfg(target_arch = "x86_64")]
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();
        assert!(vm.memory_init(&gm, kvm.max_memslots()).is_ok());

        let exit_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap();

        let vcpu;
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            vcpu = Vcpu::new_x86_64(
                1,
                vm.fd(),
                vm.supported_cpuid().clone(),
                vm.supported_msrs().clone(),
                devices::Bus::new(),
                exit_evt,
            )
            .unwrap();
        }
        #[cfg(target_arch = "aarch64")]
        {
            vcpu = Vcpu::new_aarch64(1, vm.fd(), exit_evt).unwrap();
        }

        (vm, vcpu, gm)
    }

    #[test]
    fn test_set_mmio_bus() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);
        assert!(vcpu.mmio_bus.is_none());
        vcpu.set_mmio_bus(devices::Bus::new());
        assert!(vcpu.mmio_bus.is_some());
    }

    #[ignore]
    #[test]
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn test_get_supported_cpuid() {
        let kvm = KvmContext::new().unwrap();
        let vm = Vm::new(kvm.fd()).expect("Cannot create new vm");
        let cpuid = kvm
            .kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .expect("Cannot get supported cpuid");
        assert_eq!(vm.supported_cpuid().as_slice(), cpuid.as_slice());
    }

    #[test]
    fn test_vm_memory_init() {
        let mut kvm_context = KvmContext::new().unwrap();
        let mut vm = Vm::new(kvm_context.fd()).expect("Cannot create new vm");

        // Create valid memory region and test that the initialization is successful.
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        assert!(vm.memory_init(&gm, kvm_context.max_memslots()).is_ok());

        // A region mapped after guest RAM takes the next slot, up to KVM's limit.
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(vm.take_mem_slot().unwrap(), 1);
            vm.next_mem_slot = kvm_context.max_memslots() as u32 - 1;
            let last = vm.next_mem_slot;
            assert_eq!(vm.take_mem_slot().unwrap(), last);
            assert!(matches!(
                vm.take_mem_slot(),
                Err(Error::NotEnoughMemorySlots)
            ));
        }

        // Set the maximum number of memory slots to 1 in KvmContext to check the error
        // path of memory_init. Create 2 non-overlapping memory slots.
        kvm_context.max_memslots = 1;
        let gm = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0x0), 0x1000),
            (GuestAddress(0x1001), 0x2000),
        ])
        .unwrap();
        assert!(vm.memory_init(&gm, kvm_context.max_memslots()).is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_configure_vcpu() {
        let (_vm, mut vcpu, vm_mem) = setup_vcpu(0x10000);

        let mut vcpu_config = VcpuConfig {
            vcpu_count: 1,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            pmu_enabled: false,
            hyperv_enabled: false,
        };

        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );

        // Test configure while using the T2 template.
        vcpu_config.cpu_template = Some(CpuFeaturesTemplate::T2);
        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );

        // Test configure while using the C3 template.
        vcpu_config.cpu_template = Some(CpuFeaturesTemplate::C3);
        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_int1_probe_answers() {
        // Either answer is a host's (true under Hyper-V's nested SVM on AMD); what matters is
        // that the probe's VM runs to one.
        let fault = probe_int1().expect("the int1 probe answers");
        println!("this host delivers int1 onto itself: {fault}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_configure_vcpu_with_hyperv() {
        use arch::x86_64::linux::hyperv;
        let (_vm, mut vcpu, vm_mem) = setup_vcpu(0x10000);
        let vcpu_config = VcpuConfig {
            vcpu_count: 1,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            pmu_enabled: false,
            hyperv_enabled: true,
        };
        vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
            .unwrap();

        let cpuid = vcpu.fd.get_cpuid2(KVM_MAX_CPUID_ENTRIES).unwrap();
        let leaf = |function| cpuid.as_slice().iter().find(|e| e.function == function);
        let signature = |e: &kvm_bindings::kvm_cpuid_entry2| {
            [e.ebx, e.ecx, e.edx]
                .iter()
                .flat_map(|r| r.to_le_bytes())
                .collect::<Vec<u8>>()
        };
        // A KVM built without Hyper-V emulation keeps its own leaves at the base.
        if signature(leaf(hyperv::HYPERVISOR_BASE).unwrap()).starts_with(b"KVMKVMKVM") {
            eprintln!("skipped: this KVM offers no Hyper-V");
            return;
        }
        // KVM names itself; Windows checks the interface signature in 0x40000001.
        let base = leaf(hyperv::HYPERVISOR_BASE).unwrap();
        assert_eq!(signature(base), b"Linux KVM Hv");
        assert!(
            base.eax < *hyperv::HV_SYNDBG_LEAVES.start(),
            "max leaf below the synthetic debugger's"
        );
        assert_eq!(
            &leaf(hyperv::HYPERVISOR_BASE + 1).unwrap().eax.to_le_bytes(),
            b"Hv#1"
        );
        assert_eq!(
            &signature(leaf(hyperv::KVM_RELOCATED_BASE).unwrap())[..9],
            b"KVMKVMKVM"
        );
        let features = leaf(hyperv::HV_FEATURES).unwrap();
        assert_eq!(
            features.ebx & hyperv::HV_ENABLE_EXTENDED_HYPERCALLS,
            0,
            "extended hypercalls hidden"
        );
        assert_eq!(
            features.edx & hyperv::HV_FEATURE_GUEST_CRASH_MSR_AVAILABLE,
            0,
            "crash MSRs hidden"
        );
        assert_eq!(
            features.edx & hyperv::HV_FEATURE_DEBUG_MSRS_AVAILABLE,
            0,
            "synthetic debugger hidden"
        );
        assert!(
            leaf(*hyperv::HV_SYNDBG_LEAVES.start()).is_none(),
            "synthetic debugger leaves dropped"
        );
    }

    /// A configured vCPU, with Hyper-V enlightenments or not.
    #[cfg(target_arch = "x86_64")]
    fn configured_vcpu(hyperv: bool) -> (Vm, Vcpu, GuestMemoryMmap) {
        let config = VcpuConfig {
            vcpu_count: 1,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            pmu_enabled: false,
            hyperv_enabled: hyperv,
        };
        let (vm, mut vcpu, mem) = setup_vcpu(0x10000);
        vcpu.configure_x86_64(&mem, GuestAddress(0), &config, true, false)
            .unwrap();
        (vm, vcpu, mem)
    }

    /// `saved` through JSON into a fresh vCPU configured alike, and that vCPU's state back.
    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    fn through_json_into_a_fresh_vcpu(saved: &VcpuState, hyperv: bool) -> VcpuState {
        let back: VcpuState = serde_json::from_str(&serde_json::to_string(saved).unwrap()).unwrap();
        let (_vm, fresh, _mem) = configured_vcpu(hyperv);
        fresh.restore_state(&back).unwrap();
        fresh.save_state().unwrap()
    }

    /// KVM structs compared through their serialized form: not all of them are `PartialEq`.
    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    fn json<T: serde::Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).unwrap()
    }

    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    fn msr(index: u32, data: u64) -> kvm_msr_entry {
        kvm_msr_entry {
            index,
            data,
            ..Default::default()
        }
    }

    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    #[test]
    fn a_vcpu_state_survives_serialization_into_a_fresh_vcpu() {
        let (_vm, vcpu, _mem) = configured_vcpu(false);
        let mut regs = vcpu.fd.get_regs().unwrap();
        regs.rax = 0x1122_3344_5566_7788;
        regs.rip = 0x1234;
        vcpu.fd.set_regs(&regs).unwrap();
        // LSTAR, the syscall entry point a guest kernel sets.
        vcpu.write_msrs(&[msr(0xc000_0082, 0xffff_8000_0000_1000)])
            .unwrap();
        let saved = vcpu.save_state().unwrap();
        assert!(saved.hyperv_msrs.is_empty());

        let again = through_json_into_a_fresh_vcpu(&saved, false);
        assert_eq!(again.regs.rax, 0x1122_3344_5566_7788);
        assert_eq!(again.regs.rip, 0x1234);
        let lstar = |state: &VcpuState| {
            state
                .msrs
                .iter()
                .find(|m| m.index == 0xc000_0082)
                .map(|m| m.data)
        };
        assert_eq!(lstar(&again), Some(0xffff_8000_0000_1000));
        assert_eq!(json(&again.regs), json(&saved.regs));
        assert_eq!(json(&again.sregs), json(&saved.sregs));
        assert_eq!(json(&again.lapic), json(&saved.lapic));
        assert_eq!(json(&again.xcrs), json(&saved.xcrs));
        assert_eq!(json(&again.cpuid), json(&saved.cpuid));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_guest_is_given_no_cet() {
        let entry = |function, index, ecx, edx| kvm_cpuid_entry2 {
            function,
            index,
            ecx,
            edx,
            ..Default::default()
        };
        let mut cpuid = CpuId::from_entries(&[
            entry(0x7, 0, u32::MAX, u32::MAX),
            entry(0x7, 1, u32::MAX, u32::MAX),
            entry(0xd, 1, u32::MAX, u32::MAX),
        ])
        .unwrap();
        hide_cet(&mut cpuid);
        let got = cpuid.as_slice();
        // Shadow stacks and IBT, nothing else of leaf 7.
        assert_eq!(got[0].ecx, !LEAF7_ECX_SHSTK);
        assert_eq!(got[0].edx, !LEAF7_EDX_IBT);
        assert_eq!((got[1].ecx, got[1].edx), (u32::MAX, u32::MAX));
        // Nor the XSAVE components of CET's user and supervisor state.
        assert_eq!(got[2].ecx, !(XSS_CET_U | XSS_CET_S));
        assert_eq!(got[2].edx, u32::MAX);
    }

    /// A configured vCPU runs without CET, whatever this host's KVM offers.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_configured_vcpu_runs_without_cet() {
        let (_vm, vcpu, _mem) = configured_vcpu(false);
        let cpuid = vcpu.fd.get_cpuid2(KVM_MAX_CPUID_ENTRIES).unwrap();
        for e in cpuid.as_slice() {
            match (e.function, e.index) {
                (0x7, 0) => {
                    assert_eq!(e.ecx & LEAF7_ECX_SHSTK, 0);
                    assert_eq!(e.edx & LEAF7_EDX_IBT, 0);
                }
                (0xd, 1) => assert_eq!(e.ecx & (XSS_CET_U | XSS_CET_S), 0),
                _ => {}
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    #[test]
    fn a_hyperv_vcpu_state_survives_serialization_into_a_fresh_vcpu() {
        let (_vm, vcpu, _mem) = configured_vcpu(true);
        // A KVM built without Hyper-V emulation (CONFIG_KVM_HYPERV off) keeps its own leaves
        // at the base, and has no Hyper-V MSRs to test.
        let cpuid = vcpu.fd.get_cpuid2(KVM_MAX_CPUID_ENTRIES).unwrap();
        let base = cpuid
            .as_slice()
            .iter()
            .find(|e| e.function == arch::x86_64::linux::hyperv::HYPERVISOR_BASE)
            .unwrap();
        if base.ebx.to_le_bytes() == *b"KVMK" {
            eprintln!("skipped: this KVM offers no Hyper-V");
            return;
        }
        // What a Windows guest sets up early: its OS ID, the hypercall page, the SynIC.
        vcpu.write_msrs(&[
            msr(0x4000_0000, 0x8100_0a00_0000_4f7c),
            msr(0x4000_0001, 0x1001),
            msr(0x4000_0080, 1),
        ])
        .unwrap();
        let saved = vcpu.save_state().unwrap();
        let hv = |state: &VcpuState, index| {
            state
                .hyperv_msrs
                .iter()
                .find(|m| m.index == index)
                .map(|m| m.data)
        };
        assert_eq!(hv(&saved, 0x4000_0001), Some(0x1001));
        assert_eq!(hv(&saved, 0x4000_0080), Some(1));

        let again = through_json_into_a_fresh_vcpu(&saved, true);
        // VP_RUNTIME reads as the calling thread's run time plus the offset a restore sets, so
        // it moves on whenever the scheduler accounts that time between restore and save.
        const VP_RUNTIME: u32 = 0x4000_0010;
        assert!(hv(&again, VP_RUNTIME) >= hv(&saved, VP_RUNTIME));
        let others = |state: &VcpuState| {
            let msrs: Vec<_> = state
                .hyperv_msrs
                .iter()
                .filter(|m| m.index != VP_RUNTIME)
                .collect();
            json(&msrs)
        };
        assert_eq!(others(&again), others(&saved));
        assert_eq!(json(&again.regs), json(&saved.regs));
        assert_eq!(json(&again.sregs), json(&saved.sregs));
        assert_eq!(json(&again.lapic), json(&saved.lapic));
    }

    #[cfg(all(target_arch = "x86_64", feature = "snapshot"))]
    #[test]
    fn a_vm_state_freezes_the_clock_at_the_snapshot() {
        let (vm, _vcpu, _mem) = setup_vcpu(0x1000);
        let saved = vm.save_state().unwrap();
        let unaccepted = KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC;
        assert_eq!(saved.clock.flags & unaccepted, 0);
        let back: VmState = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        let (fresh, _vcpu, _mem) = setup_vcpu(0x1000);
        fresh.restore_state(&back).unwrap();
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_configure_vcpu() {
        let kvm = KvmContext::new().unwrap();
        let (guest_memory, arch_memory_info, _shm_manager, _payload_config) = create_guest_memory(
            128,
            None,
            #[cfg(feature = "tee")]
            None,
            #[cfg(feature = "tee")]
            None,
            None,
            &[],
            None,
            false,
            &Payload::Empty,
            #[cfg(feature = "tee")]
            None,
        )
        .unwrap();
        let mut vm = Vm::new(kvm.fd()).expect("new vm failed");
        assert!(vm.memory_init(&guest_memory, kvm.max_memslots()).is_ok());

        // Try it for when vcpu id is 0.
        let mut vcpu = Vcpu::new_aarch64(
            0,
            vm.fd(),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();

        assert!(
            vcpu.configure_aarch64(vm.fd(), &arch_memory_info, GuestAddress(0))
                .is_ok()
        );

        // Try it for when vcpu id is NOT 0.
        let mut vcpu = Vcpu::new_aarch64(
            1,
            vm.fd(),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();

        assert!(
            vcpu.configure_aarch64(vm.fd(), &arch_memory_info, GuestAddress(0))
                .is_ok()
        );
    }

    #[test]
    fn test_vcpu_tls() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);

        // Running on the TLS vcpu should fail before we actually initialize it.
        unsafe {
            assert!(Vcpu::run_on_thread_local(|_| ()).is_err());
        }

        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();

        // Validate TLS vcpu is the local vcpu by changing the `id` then validating against
        // the one in TLS.
        vcpu.id = 12;
        unsafe {
            assert!(Vcpu::run_on_thread_local(|v| assert_eq!(v.id, 12)).is_ok());
        }

        // Reset vcpu TLS.
        assert!(vcpu.reset_thread_local_data().is_ok());

        // Running on the TLS vcpu after TLS reset should fail.
        unsafe {
            assert!(Vcpu::run_on_thread_local(|_| ()).is_err());
        }

        // Second reset should return error.
        assert!(vcpu.reset_thread_local_data().is_err());
    }

    #[test]
    fn test_invalid_tls() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);
        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();
        // Trying to initialize non-empty TLS should error.
        vcpu.init_thread_local_data().unwrap_err();
    }

    #[test]
    fn test_vcpu_kick() {
        Vcpu::register_kick_signal_handler();
        let (vm, mut vcpu, _mem) = setup_vcpu(0x1000);

        let mut kvm_run =
            KvmRunWrapper::mmap_from_fd(&vcpu.fd, vm.fd.run_size()).expect("cannot mmap kvm-run");
        let success = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let vcpu_success = success.clone();
        let barrier = Arc::new(Barrier::new(2));
        let vcpu_barrier = barrier.clone();
        // Start Vcpu thread which will be kicked with a signal.
        let handle = std::thread::Builder::new()
            .name("test_vcpu_kick".to_string())
            .spawn(move || {
                vcpu.init_thread_local_data().unwrap();
                // Notify TLS was populated.
                vcpu_barrier.wait();
                // Wait up to 60 seconds for the signal handler to run.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                while std::time::Instant::now() < deadline {
                    if kvm_run.as_mut_ref().immediate_exit == 1 {
                        // Signal handler has run and set immediate_exit to 1.
                        vcpu_success.store(true, Ordering::Release);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            })
            .expect("cannot start thread");

        // Wait for the vcpu to initialize its TLS.
        barrier.wait();
        // Kick the Vcpu using the custom signal.
        handle
            .kill(sigrtmin() + VCPU_RTSIG_OFFSET)
            .expect("failed to signal thread");
        handle.join().expect("failed to join thread");
        // Verify that the Vcpu saw its kvm immediate-exit as set.
        assert!(success.load(Ordering::Acquire));
    }

    /// Pause and Resume each get their answer, from a parked vCPU as from a running one, and
    /// a second Pause in a row is answered too.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vcpu_pause_resume() {
        Vcpu::register_kick_signal_handler();
        let (_vm, vcpu, mem) = setup_vcpu(0x1000);
        // A guest spinning at 0 (`jmp $`): a running vCPU leaves KVM_RUN only when kicked.
        vm_memory::Bytes::write_slice(&mem, &[0xeb, 0xfe], GuestAddress(0)).unwrap();
        let mut sregs = vcpu.fd.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.fd.set_sregs(&sregs).unwrap();
        let mut regs = vcpu.fd.get_regs().unwrap();
        regs.rip = 0;
        regs.rflags = 2;
        vcpu.fd.set_regs(&regs).unwrap();

        let handle = vcpu.start_threaded().unwrap();
        let ask = |event, want| {
            handle.send_event(event).unwrap();
            let got = handle
                .response_receiver()
                .recv_timeout(std::time::Duration::from_secs(60))
                .unwrap();
            assert_eq!(
                std::mem::discriminant(&got),
                std::mem::discriminant(&want),
                "{got:?}"
            );
        };
        // A vCPU starts parked.
        ask(VcpuEvent::Pause, VcpuResponse::Paused);
        ask(VcpuEvent::Resume, VcpuResponse::Resumed);
        // Running the guest now.
        ask(VcpuEvent::Pause, VcpuResponse::Paused);
        ask(VcpuEvent::Pause, VcpuResponse::Paused);
        ask(VcpuEvent::Resume, VcpuResponse::Resumed);
        ask(VcpuEvent::Pause, VcpuResponse::Paused);
    }

    /// `KVM_KVMCLOCK_CTRL`, which a pausing vCPU calls, fails with EINVAL (ignored) until the
    /// guest enables kvmclock, and succeeds once it has.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_kvmclock_ctrl_needs_the_guests_kvmclock() {
        const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
        let (_vm, vcpu, _mem) = setup_vcpu(0x1000);
        let err = vcpu.fd.kvmclock_ctrl().unwrap_err();
        assert_eq!(err.errno(), libc::EINVAL);
        // The guest's pvclock structure at 0x800, enabled (bit 0).
        vcpu.write_msrs(&[kvm_msr_entry {
            index: MSR_KVM_SYSTEM_TIME_NEW,
            data: 0x800 | 1,
            ..Default::default()
        }])
        .unwrap();
        vcpu.fd.kvmclock_ctrl().unwrap();
    }

    #[test]
    fn test_vcpu_rtsig_offset() {
        assert!(validate_signal_num(sigrtmin() + VCPU_RTSIG_OFFSET).is_ok());
    }
}
