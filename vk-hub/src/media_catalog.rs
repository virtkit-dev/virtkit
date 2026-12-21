//! [`CATALOG`] pins the URL, size and sha256 of Microsoft's Windows Server evaluation ISOs
//! and the matching virtio-win driver ISOs.
//!
//! The hub streams downloads through [`crate::media::send`] like `vk-hub media add`,
//! keeping no copy. Redirects must stay on HTTPS. The hub hashes each download as it
//! arrives and holds the last chunk until the size and sha256 match. On failure the
//! request body ends short with an error, so the registry stores nothing. For new media
//! the hub records the source, product, licence, download date and any version and build.
//!
//! The hub allows one background run at a time for a single entry or all entries missing
//! from the selected registry and repository path. Each entry waits for the shared upload
//! slot ([`crate::media::slot`]). A failure does not stop later entries. The Media page
//! shows progress and results live. The hub audits the start of the run, its cancellation,
//! each failure and each successful upload.
//!
//! [`cancel`] skips later entries and cuts the current upload short like a failed check.
//! Once the hub releases the last chunk, cancellation must let the upload and recording
//! finish or the registry could hold a medium the hub never recorded.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use futures::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::server::Hub;
use crate::store::{LicenseKind, MediumEdit, MediumInfo, MediumKind};

/// A medium the hub can download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The entry ID submitted by the Media page.
    pub id: &'static str,
    /// The file name used for the registry tag and location record.
    pub name: &'static str,
    pub kind: MediumKind,
    pub product: &'static str,
    pub version: &'static str,
    pub build: &'static str,
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
    pub license: LicenseKind,
    pub license_terms: &'static str,
    pub notes: &'static str,
    /// The language of a Windows ISO, such as `en-us`.
    pub language: &'static str,
    /// The Windows image the Dockerfile example selects with `--edition`.
    pub edition: &'static str,
    /// The catalog ID of the matching virtio-win drivers.
    pub drivers: &'static str,
}

impl Entry {
    /// A Dockerfile `FROM winiso:` stage for Windows and its drivers, or just the
    /// `--drivers` option for a drivers ISO.
    pub fn usage(&self) -> String {
        let pin = |e: &Entry| format!("{}@sha256:{}", e.name, e.sha256);
        if self.kind != MediumKind::Windows {
            return format!("--drivers={}", pin(self));
        }
        let drivers = CATALOG.iter().find(|e| e.id == self.drivers);
        let mut line = format!(
            "FROM winiso:{} \\\n    --edition=\"{}\"",
            pin(self),
            self.edition
        );
        if let Some(d) = drivers {
            line.push_str(&format!(" \\\n    --drivers={}", pin(d)));
        }
        line
    }

    /// Catalog metadata with download date `obtained` (`YYYY-MM-DD`).
    pub fn info(&self, obtained: &str) -> MediumInfo {
        let windows = self.kind == MediumKind::Windows;
        MediumInfo {
            kind: self.kind,
            sources: vec![self.url.to_string()],
            obtained: obtained.to_string(),
            product: self.product.to_string(),
            edition: if windows { "Evaluation" } else { "" }.to_string(),
            version: self.version.to_string(),
            build: self.build.to_string(),
            language: self.language.to_string(),
            arch: if windows { "x64" } else { "" }.to_string(),
            license: self.license,
            license_terms: self.license_terms.to_string(),
            renewal: String::new(),
            expires: String::new(),
            notes: self.notes.to_string(),
        }
    }
}

const EVALUATION_TERMS: &str = "Microsoft evaluation licence: for evaluation only, not \
                                production use. Activate online within 10 days of \
                                installation; expires 180 days after activation.";
const VIRTIO_TERMS: &str = "Drivers under the BSD 3-clause licence (virtio-win_license.txt on \
                            the ISO), built by Red Hat without Microsoft's WHQL signature; \
                            the QEMU guest agent under the GPL v2.";
const LEGACY_NOTES: &str = "Install with virtio-win 0.1.208, and --edition naming the release, \
                            such as \"Windows Server 2012 R2 SERVERSTANDARD\".";

/// Microsoft's en-us and fr-fr x64 evaluation ISOs and matching virtio-win drivers. For Windows
/// Server 2012 and 2012 R2, 0.1.208 is the last known working release. From 0.1.217,
/// virtio-win test-signs those drivers. The examples pin 0.1.302 for later releases.
pub const CATALOG: &[Entry] = &[
    Entry {
        id: "ws2025",
        name: "windows-server-2025-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2025",
        version: "24H2",
        build: "26100.1742",
        url: "https://go.microsoft.com/fwlink/?linkid=2293312&clcid=0x409&culture=en-us&country=us",
        size: 6_014_152_704,
        sha256: "d0ef4502e350e3c6c53c15b1b3020d38a5ded011bf04998e950720ac8579b23d",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "en-us",
        edition: "Windows Server 2025 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2022",
        name: "windows-server-2022-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2022",
        version: "21H2",
        build: "20348.587",
        url: "https://go.microsoft.com/fwlink/?linkid=2195280&clcid=0x409&culture=en-us&country=us",
        size: 5_044_094_976,
        sha256: "3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "en-us",
        edition: "Windows Server 2022 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2022-fr",
        name: "windows-server-2022-eval-x64-fr-fr.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2022",
        version: "21H2",
        build: "20348.587",
        url: "https://go.microsoft.com/fwlink/?linkid=2195280&clcid=0x40c&culture=fr-fr&country=fr",
        size: 5_061_216_256,
        sha256: "a32de43bd5201f3665d323d3f384c6eec4091e8b7eb4e7f35ae18455274e3ee8",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "fr-fr",
        edition: "Windows Server 2022 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2019",
        name: "windows-server-2019-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2019",
        version: "1809",
        build: "17763.3650",
        url: "https://go.microsoft.com/fwlink/?linkid=2195167&clcid=0x409&culture=en-us&country=us",
        size: 5_652_088_832,
        sha256: "6dae072e7f78f4ccab74a45341de0d6e2d45c39be25f1f5920a2ab4f51d7bcbb",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "en-us",
        edition: "Windows Server 2019 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2019-fr",
        name: "windows-server-2019-eval-x64-fr-fr.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2019",
        version: "1809",
        build: "17763.3650",
        url: "https://go.microsoft.com/fwlink/?linkid=2195167&clcid=0x40c&culture=fr-fr&country=fr",
        size: 5_675_120_640,
        sha256: "6a2b373321408f8509151b00daf07bea4fe7fd7d7c3435415b2d0cc0117a11ff",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "fr-fr",
        edition: "Windows Server 2019 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2016",
        name: "windows-server-2016-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2016",
        version: "1607",
        build: "14393.0",
        url: "https://go.microsoft.com/fwlink/?linkid=2195174&clcid=0x409&culture=en-us&country=us",
        size: 6_972_221_440,
        sha256: "1ce702a578a3cb1ac3d14873980838590f06d5b7101c5daaccbac9d73f1fb50f",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "en-us",
        edition: "Windows Server 2016 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "ws2016-fr",
        name: "windows-server-2016-eval-x64-fr-fr.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2016",
        version: "1607",
        build: "14393.0",
        url: "https://go.microsoft.com/fwlink/?linkid=2195174&clcid=0x40c&culture=fr-fr&country=fr",
        size: 7_003_871_232,
        sha256: "a8a60cdd3eb7a76962e4168bb61ae5eae2fbc40074aa32f8595b47f4b7fb9936",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: "",
        language: "fr-fr",
        edition: "Windows Server 2016 SERVERSTANDARD",
        drivers: "virtio-win-0.1.302",
    },
    Entry {
        id: "virtio-win-0.1.302",
        name: "virtio-win-0.1.302.iso",
        kind: MediumKind::Drivers,
        product: "virtio-win",
        version: "0.1.302",
        build: "",
        url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/\
              virtio-win-0.1.302-1/virtio-win-0.1.302.iso",
        size: 877_373_440,
        sha256: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
        license: LicenseKind::OpenSource,
        license_terms: VIRTIO_TERMS,
        notes: "For Windows Server 2016 and later.",
        language: "",
        edition: "",
        drivers: "",
    },
    Entry {
        id: "ws2012r2",
        name: "windows-server-2012-r2-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2012 R2",
        version: "",
        build: "9600.17050",
        url: "https://download.microsoft.com/download/6/2/A/62A76ABB-9990-4EFC-A4FE-C7D698DAEB96/\
              9600.17050.WINBLUE_REFRESH.140317-1640_X64FRE_SERVER_EVAL_EN-US-IR3_SSS_X64FREE_EN-US_DV9.ISO",
        size: 4_542_291_968,
        sha256: "6612b5b1f53e845aacdf96e974bb119a3d9b4dcb5b82e65804ab7e534dc7b4d5",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: LEGACY_NOTES,
        language: "en-us",
        edition: "Windows Server 2012 R2 SERVERSTANDARD",
        drivers: "virtio-win-0.1.208",
    },
    Entry {
        id: "ws2012",
        name: "windows-server-2012-eval-x64-en-us.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2012",
        version: "",
        build: "9200.16384",
        url: "https://download.microsoft.com/download/6/D/A/6DAB58BA-F939-451D-9101-7DE07DC09C03/\
              9200.16384.WIN8_RTM.120725-1247_X64FRE_SERVER_EVAL_EN-US-HRM_SSS_X64FREE_EN-US_DV5.ISO",
        size: 3_694_962_688,
        sha256: "19c627b6a24554bce45a3b03fc913a0d791d117088c7e953b9c07e866fd88b67",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: LEGACY_NOTES,
        language: "en-us",
        edition: "Windows Server 2012 SERVERSTANDARD",
        drivers: "virtio-win-0.1.208",
    },
    Entry {
        id: "ws2012-fr",
        name: "windows-server-2012-eval-x64-fr-fr.iso",
        kind: MediumKind::Windows,
        product: "Windows Server 2012",
        version: "",
        build: "9200.16384",
        url: "https://download.microsoft.com/download/C/8/3/C8330E01-F91D-4232-9BC8-BBC75514B1D2/\
              9200.16384.WIN8_RTM.120725-1247_X64FRE_SERVER_EVAL_FR-FR-HRM_SSS_X64FREE_FR-FR_DV5.ISO",
        size: 3_738_200_064,
        sha256: "e06a75131d044b4a4088fa722a36061c6a7217f54c68f25ecf26f3b53f94bbf7",
        license: LicenseKind::Evaluation,
        license_terms: EVALUATION_TERMS,
        notes: LEGACY_NOTES,
        language: "fr-fr",
        edition: "Windows Server 2012 SERVERSTANDARD",
        drivers: "virtio-win-0.1.208",
    },
    Entry {
        id: "virtio-win-0.1.208",
        name: "virtio-win-0.1.208.iso",
        kind: MediumKind::Drivers,
        product: "virtio-win",
        version: "0.1.208",
        build: "",
        url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/\
              virtio-win-0.1.208-1/virtio-win-0.1.208.iso",
        size: 556_431_360,
        sha256: "d376cf5fa015471f17e2896f1a3538188f37ac7bb0e73ad6bf463d66005cf3fb",
        license: LicenseKind::OpenSource,
        license_terms: VIRTIO_TERMS,
        notes: "For Windows Server 2012 and 2012 R2: later releases test-sign the drivers for \
                them.",
        language: "",
        edition: "",
        drivers: "",
    },
];

/// Minimum interval between download progress updates on the Media page.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Destination and approval settings for a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub registry: String,
    /// The repository path, as [`crate::media::Request::under`].
    pub under: Option<String>,
    /// Whether to approve each for jobs fleet-wide.
    pub approve: bool,
}

/// A run, as the page shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub order: Order,
    pub by: String,
    pub started_at: u64,
    /// Who canceled the run, if anyone did.
    pub canceled_by: Option<String>,
    /// All requested entries in processing order.
    pub items: Vec<Item>,
}

impl Status {
    pub fn running(&self) -> bool {
        self.items.iter().any(|i| i.phase.running())
    }
}

/// One entry within a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub entry: Entry,
    pub phase: Phase,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Behind an earlier entry, or an upload.
    Waiting,
    /// `got` counts downloaded bytes, including the chunk held back for verification.
    Downloading {
        got: u64,
    },
    Added {
        at: u64,
    },
    /// Already present at the selected registry and path when its turn came.
    Present,
    Failed {
        reason: String,
        at: u64,
    },
    /// The run was canceled before the hub released this entry's last chunk.
    Canceled {
        at: u64,
    },
}

impl Phase {
    pub fn running(&self) -> bool {
        matches!(self, Phase::Waiting | Phase::Downloading { .. })
    }
}

/// Catalog entries and the latest run.
pub struct Catalog {
    entries: Vec<Entry>,
    status: Mutex<Option<Status>>,
    /// The latest run's cancellation handle, replaced along with its status.
    stop: Mutex<Arc<Stop>>,
    /// Notifies the Media page of status changes.
    changes: watch::Sender<u64>,
}

impl Default for Catalog {
    fn default() -> Self {
        Catalog::new(CATALOG.to_vec())
    }
}

impl Catalog {
    pub fn new(entries: Vec<Entry>) -> Self {
        Catalog {
            entries,
            status: Mutex::new(None),
            stop: Mutex::default(),
            changes: watch::Sender::new(0),
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The latest run, if any since the hub started.
    pub fn status(&self) -> Option<Status> {
        lock(&self.status).clone()
    }

    /// Subscribe to run status changes.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// Cancellation always skips later entries. It stops the current entry only before
/// the hub releases its last chunk.
#[derive(Default)]
struct Stop {
    state: Mutex<StopState>,
    /// Becomes `true` on cancellation.
    signal: watch::Sender<bool>,
}

#[derive(Default)]
struct StopState {
    canceled: bool,
    /// The current entry, counted from 1.
    entry: u64,
    /// The last chunk has been released, so cancellation can no longer stop this entry.
    released: bool,
    /// The current entry's last chunk was held back because the run was canceled.
    refused: bool,
}

impl Stop {
    fn cancel(&self) {
        lock(&self.state).canceled = true;
        self.signal.send_replace(true);
    }

    fn canceled(&self) -> bool {
        lock(&self.state).canceled
    }

    /// Whether the current entry's last chunk was held back on cancellation.
    fn refused(&self) -> bool {
        lock(&self.state).refused
    }

    /// Reset the release state and return the gate for the next entry's last chunk.
    fn next(self: &Arc<Self>) -> Gate {
        let mut state = lock(&self.state);
        state.entry += 1;
        state.released = false;
        state.refused = false;
        Gate {
            stop: self.clone(),
            entry: state.entry,
        }
    }

    /// Wait for cancellation. Never resolve if the last chunk was already released.
    async fn dropped(&self) {
        let mut signal = self.signal.subscribe();
        // The sender lives in `self`, so the wait ends only on cancellation.
        let _ = signal.wait_for(|canceled| *canceled).await;
        if lock(&self.state).released {
            std::future::pending::<()>().await;
        }
    }
}

/// Ties the last chunk to the current entry in [`Stop`].
#[derive(Clone, Default)]
struct Gate {
    stop: Arc<Stop>,
    entry: u64,
}

impl Gate {
    /// Release the last chunk, unless the run was canceled or another entry is current.
    fn release(&self) -> bool {
        let mut state = lock(&self.stop.state);
        if state.entry != self.entry {
            return false;
        }
        if state.canceled {
            state.refused = true;
            return false;
        }
        state.released = true;
        true
    }
}

/// Each assignment replaces a whole value, so a panic leaves no value half-written.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `registry` holds medium `sha256` at repository path `under`.
fn present(hub: &Hub, sha256: &str, registry: &str, under: Option<&str>) -> Result<bool> {
    Ok(hub.db.medium(sha256)?.is_some_and(|m| {
        m.row
            .locations
            .iter()
            .any(|l| l.registry == registry && l.under.as_deref() == under)
    }))
}

/// Format `under` for a message, naming the registry root for `None`.
fn at_path(under: Option<&str>) -> String {
    match under {
        Some(u) => format!("under {}", vk_hub_proto::display_safe(u)),
        None => "at its root".to_string(),
    }
}

/// Start a background run as `actor` for `id`, or `None` for all entries missing at
/// `order`'s registry and path. Refuse if another run is active or the registry cannot
/// accept media.
pub fn start(
    hub: &Arc<Hub>,
    actor: &str,
    id: Option<&str>,
    order: Order,
) -> Result<tokio::task::JoinHandle<()>> {
    let catalog = &hub.media_catalog;
    let under = crate::media::under_path(order.under.as_deref())?.map(str::to_string);
    let order = Order { under, ..order };
    let (able, _) = crate::media::choices(hub)?;
    if !able.iter().any(|(r, _)| *r == order.registry) {
        bail!(
            "registry {} cannot take media now: it must be connected, take hub tokens and \
             uploads, and have its URL bound",
            vk_hub_proto::display_safe(&order.registry)
        );
    }
    hub.db.media_room(order.approve)?;
    let entries: Vec<Entry> = match id {
        Some(id) => {
            let Some(entry) = catalog.entries().iter().find(|e| e.id == id) else {
                bail!(
                    "the catalog has no medium {:?}",
                    vk_hub_proto::display_safe(id)
                );
            };
            if present(hub, entry.sha256, &order.registry, order.under.as_deref())? {
                bail!(
                    "that registry holds {} {} already",
                    entry.name,
                    at_path(order.under.as_deref())
                );
            }
            vec![entry.clone()]
        }
        None => {
            let mut missing = Vec::new();
            for e in catalog.entries() {
                if !present(hub, e.sha256, &order.registry, order.under.as_deref())? {
                    missing.push(e.clone());
                }
            }
            if missing.is_empty() {
                bail!(
                    "that registry holds every medium of the catalog {} already",
                    at_path(order.under.as_deref())
                );
            }
            missing
        }
    };
    // Block hub updates for the entire run to avoid interrupting it.
    let long = hub.handover.long_call()?;
    let stop = begin(hub, actor, &entries, &order)?;
    let (hub, actor) = (hub.clone(), actor.to_string());
    let targeting: Targeting = Arc::new(|hub, actor, order, size| {
        crate::media::target(
            hub,
            actor,
            Some(&order.registry),
            order.under.as_deref(),
            size,
        )
    });
    Ok(tokio::spawn(async move {
        let _long = long;
        run(hub, actor, entries, order, targeting, stop).await;
    }))
}

/// Choose an upload target for `size` bytes as `actor` at `order`'s registry.
type Targeting = Arc<dyn Fn(&Hub, &str, &Order, u64) -> Result<crate::media::Target> + Send + Sync>;

/// Publish `actor`'s pending entries and destination unless a run is already active.
/// Return the new run's cancellation handle.
fn begin(hub: &Hub, actor: &str, entries: &[Entry], order: &Order) -> Result<Arc<Stop>> {
    let catalog = &hub.media_catalog;
    let stop = Arc::new(Stop::default());
    {
        let mut status = lock(&catalog.status);
        match status.as_ref().filter(|s| s.running()) {
            Some(s) if s.canceled_by.is_some() => {
                bail!("the catalog run under way is being canceled; wait for it to end")
            }
            Some(_) => bail!(
                "media are being added from the catalog already; wait for that to end or \
                 cancel it"
            ),
            None => {}
        }
        *lock(&catalog.stop) = stop.clone();
        *status = Some(Status {
            order: order.clone(),
            by: actor.to_string(),
            started_at: crate::now_secs(),
            canceled_by: None,
            items: entries
                .iter()
                .map(|entry| Item {
                    entry: entry.clone(),
                    phase: Phase::Waiting,
                })
                .collect(),
        });
    }
    catalog.changed();
    Ok(stop)
}

/// Cancel the active run as `actor`. Skip later entries and stop the current upload
/// unless its last chunk has been released. Refuse if no run is active.
pub fn cancel(hub: &Hub, actor: &str) -> Result<()> {
    let catalog = &hub.media_catalog;
    let registry = {
        let mut status = lock(&catalog.status);
        let Some(s) = status.as_mut().filter(|s| s.running()) else {
            bail!("no media are being added from the catalog");
        };
        if s.canceled_by.is_some() {
            return Ok(());
        }
        s.canceled_by = Some(actor.to_string());
        lock(&catalog.stop).cancel();
        s.order.registry.clone()
    };
    catalog.changed();
    let event =
        format!("{actor} canceled adding media to registry {registry} from the media catalog");
    eprintln!("vk-hub: {event}");
    if let Err(e) = hub.db.audit(actor, &event, crate::now_secs()) {
        eprintln!("vk-hub: writing the audit log: {e:#}");
    }
    Ok(())
}

/// On drop, mark waiting and downloading entries in the shared status as failed
/// to let another run start after a panic or an aborted task.
struct Ending(Arc<Hub>);

impl Drop for Ending {
    fn drop(&mut self) {
        let catalog = &self.0.media_catalog;
        if let Some(status) = lock(&catalog.status).as_mut() {
            for item in &mut status.items {
                if item.phase.running() {
                    item.phase = Phase::Failed {
                        reason: "interrupted".into(),
                        at: crate::now_secs(),
                    };
                }
            }
        }
        catalog.changed();
    }
}

/// Process the entries registered by [`begin`] in order as `actor`.
async fn run(
    hub: Arc<Hub>,
    actor: String,
    entries: Vec<Entry>,
    order: Order,
    targeting: Targeting,
    stop: Arc<Stop>,
) {
    let _ending = Ending(hub.clone());
    let names = entries
        .iter()
        .map(|e| e.name)
        .collect::<Vec<_>>()
        .join(", ");
    let started = format!(
        "{actor} started adding {names} to registry {} from the media catalog",
        order.registry
    );
    eprintln!("vk-hub: {started}");
    let audited = crate::local::audit(&hub, &actor, started).await;
    for (index, entry) in entries.iter().enumerate() {
        if stop.canceled() {
            set_phase(
                &hub,
                index,
                Phase::Canceled {
                    at: crate::now_secs(),
                },
            );
            continue;
        }
        let gate = stop.next();
        let mut dropped = false;
        let result = match &audited {
            // Dropping `add` before the last chunk is released cuts the upload short.
            Ok(()) => tokio::select! {
                added = add(&hub, index, &actor, entry, &order, &targeting, gate) => added,
                () = stop.dropped() => {
                    dropped = true;
                    Err(anyhow!("canceled"))
                }
            },
            Err(e) => Err(anyhow!("writing the audit log: {e:#}")),
        };
        let at = crate::now_secs();
        let phase = match result {
            Ok(true) => Phase::Added { at },
            Ok(false) => Phase::Present,
            // The registry never received the last chunk.
            Err(_) if dropped || stop.refused() => Phase::Canceled { at },
            Err(e) => {
                let reason = vk_hub_proto::display_safe(&format!("{e:#}"));
                let event = format!(
                    "{actor} failed to add {} to registry {} from the media catalog: {reason}",
                    entry.name, order.registry
                );
                eprintln!("vk-hub: {event}");
                if let Err(e) = crate::local::audit(&hub, &actor, event).await {
                    eprintln!("vk-hub: writing the audit log: {e:#}");
                }
                Phase::Failed { reason, at }
            }
        };
        set_phase(&hub, index, phase);
    }
}

/// Publish the phase of entry `index` to the Media page.
fn set_phase(hub: &Hub, index: usize, phase: Phase) {
    if let Some(item) = lock(&hub.media_catalog.status)
        .as_mut()
        .and_then(|s| s.items.get_mut(index))
    {
        item.phase = phase;
    }
    hub.media_catalog.changed();
}

/// Add `entry` to `order`'s registry as `actor`. Return `false` if the entry is
/// already present when its turn comes.
async fn add(
    hub: &Arc<Hub>,
    index: usize,
    actor: &str,
    entry: &Entry,
    order: &Order,
    targeting: &Targeting,
    gate: Gate,
) -> Result<bool> {
    // Catalog entries wait for an active upload to finish.
    let _slot = hub
        .media_uploads
        .clone()
        .acquire_owned()
        .await
        .context("waiting for the upload under way")?;
    let (held, a, e, o) = (hub.clone(), actor.to_string(), entry.clone(), order.clone());
    let targeting = targeting.clone();
    let target = tokio::task::spawn_blocking(move || {
        if present(&held, e.sha256, &o.registry, o.under.as_deref())? {
            return Ok(None);
        }
        // Check approval capacity before uploading. Recording the medium checks it again.
        held.db.media_room(o.approve)?;
        targeting(&held, &a, &o, e.size).map(Some)
    })
    .await
    .context("choosing the registry")??;
    let Some(target) = target else {
        return Ok(false);
    };
    set_phase(hub, index, Phase::Downloading { got: 0 });
    let info = entry.info(&crate::utc(crate::now_secs())[..10]);
    let progress = {
        let (hub, mut noted) = (hub.clone(), Instant::now());
        move |got: u64| {
            if noted.elapsed() >= PROGRESS_EVERY {
                noted = Instant::now();
                set_phase(&hub, index, Phase::Downloading { got });
            }
        }
    };
    let annotations = crate::media::annotations(&info);
    let sent = transfer(&target, entry, &annotations, progress, gate).await?;
    let request = crate::media::Request {
        registry: Some(order.registry.clone()),
        under: order.under.clone(),
        name: entry.name.to_string(),
        approve: order.approve,
        edit: MediumEdit::whole(info),
    };
    let (hub, actor, name) = (hub.clone(), actor.to_string(), entry.name.to_string());
    tokio::task::spawn_blocking(move || {
        crate::media::record(
            &hub,
            &actor,
            &target,
            &name,
            &sent,
            &request,
            crate::now_secs(),
        )
    })
    .await
    .context("recording the medium")??;
    Ok(true)
}

/// Stream `entry` to `target` with `annotations` and report downloaded bytes to `progress`.
/// Return the registry's result after verifying the size and sha256, unless `gate` holds
/// back the last chunk.
async fn transfer(
    target: &crate::media::Target,
    entry: &Entry,
    annotations: &std::collections::BTreeMap<String, String>,
    progress: impl FnMut(u64) + Send + 'static,
    gate: Gate,
) -> Result<crate::media::Sent> {
    let client = vk_selfupdate::client(concat!("vk-hub/", env!("CARGO_PKG_VERSION")))?;
    let url = entry.url;
    let resp = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("downloading {url}"))?;
    if let Some(n) = resp.content_length()
        && n != entry.size
    {
        bail!(
            "downloading {url}: it is {n} bytes, not the {} expected",
            entry.size
        );
    }
    let mismatch = Arc::new(Mutex::new(None));
    let body = checked(
        resp.bytes_stream(),
        url,
        entry.size,
        entry.sha256,
        progress,
        mismatch.clone(),
        gate,
    );
    let sent = crate::media::send(target, entry.name, entry.size, annotations, body).await;
    // Report the download failure that interrupted the upload.
    if let Some(why) = lock(&mismatch).take() {
        bail!("{why}");
    }
    let sent = sent?;
    if sent.put.sha256 != entry.sha256 {
        bail!(
            "registry {} stored {}, not {}",
            target.registry,
            sent.put.sha256,
            entry.sha256
        );
    }
    Ok(sent)
}

/// Stream `body` from `url`, withholding the last chunk until EOF at `size` bytes with
/// digest `sha256` and permission from `gate`. On failure, save the reason in `failed`
/// and yield an error in place of the last chunk.
fn checked<S, E>(
    body: S,
    url: &'static str,
    size: u64,
    sha256: &'static str,
    progress: impl FnMut(u64) + Send + 'static,
    failed: Arc<Mutex<Option<String>>>,
    gate: Gate,
) -> impl Stream<Item = Result<Bytes>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Into<anyhow::Error>,
{
    struct State<S, P> {
        body: std::pin::Pin<Box<S>>,
        hasher: Sha256,
        got: u64,
        held: Option<Bytes>,
        progress: P,
        ended: bool,
    }
    let state = State {
        body: Box::pin(body),
        hasher: Sha256::new(),
        got: 0,
        held: None,
        progress,
        ended: false,
    };
    futures::stream::unfold(state, move |mut s| {
        let (failed, gate) = (failed.clone(), gate.clone());
        async move {
            if s.ended {
                return None;
            }
            let fail = |s: State<S, _>, why: String| {
                *lock(&failed) = Some(why.clone());
                Some((Err(anyhow!(why)), State { ended: true, ..s }))
            };
            loop {
                match s.body.next().await {
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        s.got = s.got.saturating_add(chunk.len() as u64);
                        if s.got > size {
                            let why =
                                format!("downloading {url}: more than the {size} bytes expected");
                            return fail(s, why);
                        }
                        s.hasher.update(&chunk);
                        (s.progress)(s.got);
                        if let Some(prev) = s.held.replace(chunk) {
                            return Some((Ok(prev), s));
                        }
                    }
                    Some(Err(e)) => {
                        let e: anyhow::Error = e.into();
                        let why = format!("downloading {url}: {e:#}");
                        return fail(s, why);
                    }
                    None => {
                        if s.got != size {
                            let why = format!(
                                "downloading {url}: it ended at {} of the {size} bytes expected",
                                s.got
                            );
                            return fail(s, why);
                        }
                        let got = vk_hub_proto::to_hex(&std::mem::take(&mut s.hasher).finalize());
                        if got != sha256 {
                            let why = format!(
                                "downloading {url}: it hashes to {got}, not the {sha256} expected"
                            );
                            return fail(s, why);
                        }
                        if !gate.release() {
                            return fail(s, "canceled".to_string());
                        }
                        s.ended = true;
                        return s.held.take().map(|last| (Ok(last), s));
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_body_util::BodyExt;

    use super::*;

    #[test]
    fn each_entry_says_how_a_dockerfile_uses_it() {
        let by = |id: &str| CATALOG.iter().find(|e| e.id == id).unwrap();
        let drivers = by("virtio-win-0.1.208");
        assert_eq!(
            by("ws2012-fr").usage(),
            format!(
                "FROM winiso:windows-server-2012-eval-x64-fr-fr.iso@sha256:{} \\\n    \
                 --edition=\"Windows Server 2012 SERVERSTANDARD\" \\\n    \
                 --drivers=virtio-win-0.1.208.iso@sha256:{}",
                by("ws2012-fr").sha256,
                drivers.sha256
            )
        );
        assert_eq!(
            drivers.usage(),
            format!("--drivers=virtio-win-0.1.208.iso@sha256:{}", drivers.sha256)
        );
    }

    #[test]
    fn the_catalog_holds_what_vk_installs_with() {
        let mut seen = std::collections::HashSet::new();
        for e in CATALOG {
            for key in [e.id, e.name, e.sha256, e.url] {
                assert!(seen.insert(key), "{key} twice");
            }
            assert!(vk_hub_proto::valid_sha256(e.sha256), "{}", e.id);
            assert!(e.url.starts_with("https://"), "{}", e.url);
            assert!(!e.url.contains(char::is_whitespace), "{}", e.url);
            assert!(e.size > 0);
            assert_eq!(crate::media::tag_name(e.name).unwrap(), e.name);
            let info = e.info("2026-12-12");
            info.check().unwrap();
            assert_eq!(info.sources, [e.url]);
            match e.kind {
                MediumKind::Windows => {
                    assert_eq!(info.license, LicenseKind::Evaluation);
                    assert!(e.product.starts_with("Windows Server 20"), "{}", e.product);
                    assert!(["en-us", "fr-fr"].contains(&e.language), "{}", e.id);
                    assert!(
                        e.name.ends_with(&format!("-{}.iso", e.language)),
                        "{}",
                        e.id
                    );
                    assert_eq!(e.edition, format!("{} SERVERSTANDARD", e.product));
                    let drivers = CATALOG.iter().find(|d| d.id == e.drivers).expect(e.id);
                    assert_eq!(drivers.kind, MediumKind::Drivers, "{}", e.id);
                    // 2012 and 2012 R2 need 0.1.208 (`docs/windows.md`).
                    let legacy = e.product.starts_with("Windows Server 2012");
                    assert_eq!(drivers.version == "0.1.208", legacy, "{}", e.id);
                }
                MediumKind::Drivers => {
                    assert_eq!(e.product, "virtio-win");
                    assert!(e.language.is_empty() && e.edition.is_empty() && e.drivers.is_empty());
                }
                MediumKind::Other => panic!("{}: neither Windows nor drivers", e.id),
            }
        }
        let products: Vec<&str> = CATALOG.iter().map(|e| e.product).collect();
        for want in ["2025", "2022", "2019", "2016", "2012 R2"] {
            let want = format!("Windows Server {want}");
            assert!(products.contains(&want.as_str()), "{want}");
        }
        assert!(products.contains(&"Windows Server 2012"));
        for want in ["2022", "2019", "2016", "2012"] {
            let want = format!("Windows Server {want}");
            assert!(
                CATALOG
                    .iter()
                    .any(|e| e.product == want && e.language == "fr-fr"),
                "{want} fr-fr"
            );
        }
        // The drivers Windows Server 2012 and 2012 R2 install with (`docs/windows.md`).
        assert!(CATALOG.iter().any(|e| e.version == "0.1.208"));
    }

    /// A download server that returns `body` and `status` for every request.
    async fn download(body: Vec<u8>, status: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let body = body.clone();
                let svc = hyper::service::service_fn(move |_req| {
                    let body = body.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(status)
                                .body(http_body_util::Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc),
                );
            }
        });
        format!("http://{addr}/medium.iso")
    }

    /// A test registry that counts only uploads received in full.
    async fn registry() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stored = Arc::new(AtomicUsize::new(0));
        let count = stored.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let count = count.clone();
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let count = count.clone();
                        async move {
                            let got = req.into_body().collect().await?.to_bytes();
                            count.fetch_add(1, Ordering::SeqCst);
                            let put = vk_hub_proto::registry::FilePut {
                                sha256: vk_hub_proto::to_hex(&Sha256::digest(&got)),
                                size: got.len() as u64,
                                manifest: format!("sha256:{}", "0".repeat(64)),
                            };
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(201)
                                    .body(http_body_util::Full::new(Bytes::from(
                                        serde_json::to_vec(&put).unwrap(),
                                    )))
                                    .unwrap(),
                            )
                        }
                    },
                );
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc),
                );
            }
        });
        (format!("http://{addr}"), stored)
    }

    fn entry(url: String, bytes: &[u8]) -> Entry {
        Entry {
            url: Box::leak(url.into_boxed_str()),
            size: bytes.len() as u64,
            sha256: Box::leak(vk_hub_proto::to_hex(&Sha256::digest(bytes)).into_boxed_str()),
            ..CATALOG[CATALOG.len() - 1].clone()
        }
    }

    async fn transferred(e: &Entry, registry: &str) -> Result<crate::media::Sent> {
        let target = crate::media::tests::fake_target(registry.to_string());
        transfer(&target, e, &Default::default(), |_| {}, Gate::default()).await
    }

    #[tokio::test]
    async fn a_download_reaches_the_registry_only_as_pinned() {
        let _ = vk_tls::install_default();
        let medium: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (reg, stored) = registry().await;

        let good = entry(download(medium.clone(), 200).await, &medium);
        let sent = transferred(&good, &reg).await.unwrap();
        assert_eq!(sent.put.sha256, good.sha256);
        assert_eq!(stored.load(Ordering::SeqCst), 1);

        // A digest mismatch with the right size still withholds the last chunk.
        let mut other = medium.clone();
        other[1000] ^= 1;
        let tampered = entry(download(other, 200).await, &medium);
        let err = format!("{:#}", transferred(&tampered, &reg).await.unwrap_err());
        assert!(err.contains("not the") && err.contains("expected"), "{err}");
        // Reject a wrong Content-Length before forwarding any bytes.
        let short = entry(download(medium[..1000].to_vec(), 200).await, &medium);
        let err = format!("{:#}", transferred(&short, &reg).await.unwrap_err());
        assert!(err.contains("not the 300000 expected"), "{err}");
        // An HTTP error also stops the upload before it starts.
        let gone = entry(download(Vec::new(), 404).await, &medium);
        let err = format!("{:#}", transferred(&gone, &reg).await.unwrap_err());
        assert!(err.contains("404"), "{err}");
        // Give the registry's side time to see the request cut.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(stored.load(Ordering::SeqCst), 1);
    }

    /// The run waits for an active upload, then processes entries in order. It continues
    /// after failures, skips entries recorded meanwhile and saves catalog metadata for
    /// new media.
    #[tokio::test]
    async fn a_run_adds_each_entry_in_turn() {
        let _ = vk_tls::install_default();
        let hub = Arc::new(Hub::new(
            Arc::new(crate::store::Db::open_memory().unwrap()),
            None,
        ));
        let medium: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
        let (reg, stored) = registry().await;
        let url = download(medium.clone(), 200).await;
        let good = entry(url.clone(), &medium);
        let bad = Entry {
            id: "bad",
            name: "bad.iso",
            sha256: CATALOG[0].sha256,
            ..good.clone()
        };
        let entries = vec![bad, good.clone(), good.clone()];
        let order = Order {
            registry: "r".into(),
            under: None,
            approve: false,
        };
        let targeting: Targeting =
            Arc::new(move |_, _, _, _| Ok(crate::media::tests::fake_target(reg.clone())));
        let stop = begin(&hub, "uid 7", &entries, &order).unwrap();
        assert!(begin(&hub, "uid 7", &entries, &order).is_err());
        let upload = hub.media_uploads.clone().try_acquire_owned().unwrap();
        let task = tokio::spawn(run(
            hub.clone(),
            "uid 7".into(),
            entries,
            order,
            targeting,
            stop,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let status = hub.media_catalog.status().unwrap();
        assert!(status.items.iter().all(|i| i.phase == Phase::Waiting));
        drop(upload);
        task.await.unwrap();
        let status = hub.media_catalog.status().unwrap();
        assert!(!status.running());
        let phases: Vec<&Phase> = status.items.iter().map(|i| &i.phase).collect();
        assert!(
            matches!(phases[0], Phase::Failed { reason, .. } if reason.contains("not the")),
            "{phases:?}"
        );
        assert!(matches!(phases[1], Phase::Added { .. }), "{phases:?}");
        assert_eq!(phases[2], &Phase::Present);
        assert_eq!(stored.load(Ordering::SeqCst), 1);
        let m = hub.db.medium(good.sha256).unwrap().unwrap();
        assert_eq!(m.row.file_name, good.name);
        assert_eq!(m.row.info.sources, [url]);
        assert_eq!(m.row.info.product, "virtio-win");
        assert_eq!(m.row.info.license, LicenseKind::OpenSource);
        assert_eq!(m.row.locations[0].registry, "r");
        assert!(!m.approved);
        let audit = hub.db.audits(None, 20).unwrap();
        for want in ["started adding bad.iso", "failed to add bad.iso"] {
            assert!(audit.iter().any(|a| a.event.contains(want)), "{want}");
        }
    }

    /// Count connections and stream 64 KiB every 20 ms indefinitely.
    async fn endless_download() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let svc = hyper::service::service_fn(|_req| async {
                    let chunks = futures::stream::unfold((), |()| async {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let frame = hyper::body::Frame::data(Bytes::from(vec![7u8; 65_536]));
                        Some((Ok::<_, std::convert::Infallible>(frame), ()))
                    });
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::StreamBody::new(chunks),
                    ))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc),
                );
            }
        });
        (format!("http://{addr}/medium.iso"), hits)
    }

    /// Canceling mid-download stores nothing, skips later entries and frees the upload slot.
    #[tokio::test]
    async fn a_canceled_run_stores_nothing_and_frees_the_slot() {
        let _ = vk_tls::install_default();
        let hub = Arc::new(Hub::new(
            Arc::new(crate::store::Db::open_memory().unwrap()),
            None,
        ));
        let (reg, stored) = registry().await;
        let (slow_url, slow_hits) = endless_download().await;
        let (later_url, later_hits) = endless_download().await;
        let slow = Entry {
            url: Box::leak(slow_url.into_boxed_str()),
            size: 1 << 40,
            ..CATALOG[0].clone()
        };
        let later = Entry {
            url: Box::leak(later_url.into_boxed_str()),
            ..CATALOG[1].clone()
        };
        let order = order_r();
        let targeting: Targeting =
            Arc::new(move |_, _, _, _| Ok(crate::media::tests::fake_target(reg.clone())));
        assert!(cancel(&hub, "uid 8").is_err(), "nothing to cancel yet");
        let entries = vec![slow.clone(), later.clone()];
        let stop = begin(&hub, "uid 7", &entries, &order).unwrap();
        let task = tokio::spawn(run(
            hub.clone(),
            "uid 7".into(),
            entries,
            order,
            targeting,
            stop,
        ));
        // Downloading starts at zero. Wait for a progress callback to confirm bytes arrived.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = hub.media_catalog.status().unwrap();
            if matches!(status.items[0].phase, Phase::Downloading { got } if got > 0) {
                break;
            }
            assert!(Instant::now() < deadline, "{status:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(hub.media_uploads.clone().try_acquire_owned().is_err());
        cancel(&hub, "uid 8").unwrap();
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("the run ends at once")
            .unwrap();
        let status = hub.media_catalog.status().unwrap();
        assert!(!status.running());
        assert_eq!(status.canceled_by.as_deref(), Some("uid 8"));
        for item in &status.items {
            assert!(matches!(item.phase, Phase::Canceled { .. }), "{status:?}");
        }
        assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
        assert_eq!(later_hits.load(Ordering::SeqCst), 0);
        // Give the registry time to detect the interrupted upload.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(stored.load(Ordering::SeqCst), 0);
        assert!(hub.db.medium(slow.sha256).unwrap().is_none());
        assert!(hub.db.media().unwrap().is_empty());
        let audit = hub.db.audits(None, 20).unwrap();
        assert!(audit.iter().any(|a| {
            a.event
                .contains("uid 8 canceled adding media to registry r")
        }));
        drop(crate::media::slot(&hub).unwrap());
        begin(&hub, "uid 7", &CATALOG[..1], &order_r()).unwrap();
    }

    fn order_r() -> Order {
        Order {
            registry: "r".into(),
            under: None,
            approve: false,
        }
    }

    /// Cancellation can stop an entry only before its last chunk is released.
    #[tokio::test]
    async fn a_released_entry_is_past_canceling() {
        let stop = Arc::new(Stop::default());
        let first = stop.next();
        assert!(first.release());
        stop.cancel();
        let dropped = tokio::time::timeout(Duration::from_millis(50), stop.dropped()).await;
        assert!(dropped.is_err(), "a released entry is never dropped");
        let second = stop.next();
        assert!(!first.release(), "a past entry's gate releases nothing");
        assert!(!stop.refused());
        assert!(!second.release(), "nothing is released once canceled");
        assert!(stop.refused());
        tokio::time::timeout(Duration::from_millis(50), stop.dropped())
            .await
            .unwrap();
    }

    /// An interrupted run marks unfinished entries failed so another run can start.
    #[tokio::test]
    async fn an_interrupted_run_does_not_hold_the_next() {
        let hub = Arc::new(Hub::new(
            Arc::new(crate::store::Db::open_memory().unwrap()),
            None,
        ));
        let order = Order {
            registry: "r".into(),
            under: None,
            approve: false,
        };
        begin(&hub, "uid 7", &CATALOG[..2], &order).unwrap();
        drop(Ending(hub.clone()));
        let status = hub.media_catalog.status().unwrap();
        assert!(!status.running());
        begin(&hub, "uid 7", &CATALOG[..1], &order).unwrap();
    }

    /// Short, oversized or interrupted downloads report an error in place of the last chunk.
    #[tokio::test]
    async fn a_download_is_checked_before_its_last_chunk() {
        let chunks = |parts: Vec<Result<Bytes>>| futures::stream::iter(parts);
        let run = |parts: Vec<Result<Bytes>>, size: u64, sha: &'static str| async move {
            let failed = Arc::new(Mutex::new(None));
            let out: Vec<Result<Bytes>> = checked(
                chunks(parts),
                "u",
                size,
                sha,
                |_| {},
                failed.clone(),
                Gate::default(),
            )
            .collect()
            .await;
            let why = lock(&failed).take();
            (out, why)
        };
        let sha: &'static str =
            Box::leak(vk_hub_proto::to_hex(&Sha256::digest(b"abcdef")).into_boxed_str());
        let ok = || {
            vec![
                Ok(Bytes::from_static(b"abc")),
                Ok(Bytes::from_static(b"def")),
            ]
        };
        let (out, why) = run(ok(), 6, sha).await;
        assert!(why.is_none() && out.len() == 2 && out.iter().all(Result::is_ok));
        for (parts, size, want) in [
            (ok(), 7, "ended at 6 of the 7"),
            (ok(), 5, "more than the 5"),
            (
                vec![Ok(Bytes::from_static(b"abc")), Err(anyhow!("reset"))],
                6,
                "reset",
            ),
            (
                vec![
                    Ok(Bytes::from_static(b"abc")),
                    Ok(Bytes::from_static(b"deg")),
                ],
                6,
                "not the",
            ),
        ] {
            let (out, why) = run(parts, size, sha).await;
            let why = why.unwrap();
            assert!(why.contains(want), "{why}");
            assert!(out.last().unwrap().is_err(), "{want}");
            let passed: usize = out.iter().flatten().map(Bytes::len).sum();
            assert!(passed < 6, "{want}: {passed}");
        }
    }
}
