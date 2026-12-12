use contracts::{
    ObjectService,
    containers::{Container, Create, Kind, RetireKind},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

pub(super) const MAX_ACTIVE: usize = 128;

const CLOSED_GATE: usize = usize::MAX;

#[derive(Default)]
pub(super) struct Gate(Arc<AtomicUsize>);

pub struct AdmissionLease(Arc<AtomicUsize>);

pub(super) struct ClosedGate(Arc<AtomicUsize>);

impl Gate {
    pub(super) fn enter(&self) -> Result<AdmissionLease> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n >= CLOSED_GATE - 1 {
                    None
                } else {
                    Some(n + 1)
                }
            })
            .map_err(|_| Error::Conflict("container is closing".into()))?;
        Ok(AdmissionLease(self.0.clone()))
    }

    pub(super) fn close(&self) -> Result<ClosedGate> {
        self.0
            .compare_exchange(0, CLOSED_GATE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                Error::Conflict("container has active requests; retry when idle".into())
            })?;
        Ok(ClosedGate(self.0.clone()))
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for ClosedGate {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct ContainerRecord {
    pub(super) container: Container,
    pub(super) phase: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetirePhase {
    DrainPayload,
    PurgeMetadata,
    PurgeFilesystem,
    Finalize,
    /// Storage, quota counter, and container record are gone; release the durable route pin.
    /// The pin outlives every keyed residual so a retry always resolves the original owner.
    ReleaseRoute,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct RetiredRecord {
    pub(super) kind: RetireKind,
    pub(super) dataset: u64,
    pub(super) container_key: Option<String>,
    pub(super) phase: RetirePhase,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ControlRecord {
    pub(super) root_dataset: Option<u64>,
    pub(super) next: u64,
    pub(super) slot: u32,
    pub(super) epoch: u64,
}

pub(super) struct FileEntry {
    pub(super) files: Arc<pool::Files>,
    pub(super) objects: Arc<dyn ObjectService>,
}

impl FileEntry {
    pub(super) fn new(files: Arc<pool::Files>) -> Result<Self> {
        let objects = Arc::new(objects::FileObjects::new(files.clone())?);
        Ok(Self { files, objects })
    }
}

#[derive(Clone, Default)]
pub(super) struct DatasetEntry {
    pub(super) buckets: BTreeSet<Arc<str>>,
    pub(super) share: Option<Arc<Container>>,
    pub(super) route: Option<Arc<dyn ObjectService>>,
}

#[derive(Clone, Default)]
pub(super) struct ActiveSet {
    pub(super) buckets: BTreeMap<String, Arc<Container>>,
    pub(super) shares: BTreeMap<String, Arc<Container>>,
    pub(super) datasets: BTreeMap<u64, DatasetEntry>,
    pub(super) slots: BTreeMap<u32, Arc<Container>>,
}

impl ActiveSet {
    fn map(&self, kind: Kind) -> &BTreeMap<String, Arc<Container>> {
        match kind {
            Kind::Bucket => &self.buckets,
            Kind::Share => &self.shares,
        }
    }

    fn map_mut(&mut self, kind: Kind) -> &mut BTreeMap<String, Arc<Container>> {
        match kind {
            Kind::Bucket => &mut self.buckets,
            Kind::Share => &mut self.shares,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.buckets.len() + self.shares.len()
    }

    pub(super) fn count(&self, kind: Kind) -> usize {
        self.map(kind).len()
    }

    pub(super) fn list(&self, kind: Kind) -> Vec<Container> {
        self.map(kind)
            .values()
            .map(|c| c.as_ref().clone())
            .collect()
    }

    pub(super) fn get(&self, kind: Kind, name: &str) -> Option<&Arc<Container>> {
        self.map(kind).get(name)
    }

    pub(super) fn reserved(&self, name: &str) -> bool {
        self.shares.get(name).is_some_and(|c| c.slot != 0)
    }

    pub(super) fn validate_insert(&self, c: &Container) -> Result<()> {
        if c.dataset == u64::MAX || c.slot > 0xff_ffff || (c.kind == Kind::Bucket && c.slot != 0) {
            return Err(Error::Corruption(
                "invalid active container dataset or slot".into(),
            ));
        }
        if c.id != c.name {
            return Err(Error::Corruption("container id must match its name".into()));
        }
        if self.get(c.kind, &c.name).is_some() {
            return Err(Error::Corruption("duplicate active container name".into()));
        }
        if c.kind == Kind::Share
            && (self.slots.contains_key(&c.slot)
                || self
                    .datasets
                    .get(&c.dataset)
                    .is_some_and(|d| d.share.is_some()))
        {
            return Err(Error::Corruption(
                "duplicate active share dataset or slot".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn insert(
        &mut self,
        c: Container,
        route: Option<Arc<dyn ObjectService>>,
    ) -> Result<()> {
        self.validate_insert(&c)?;
        if c.kind == Kind::Share && c.slot != 0 && route.is_none() {
            return Err(Error::Corruption("dynamic share route missing".into()));
        }
        let c = Arc::new(c);
        self.map_mut(c.kind).insert(c.name.clone(), c.clone());
        let dataset = self.datasets.entry(c.dataset).or_default();
        match c.kind {
            Kind::Bucket => {
                dataset.buckets.insert(Arc::from(c.name.as_str()));
            }
            Kind::Share => {
                dataset.share = Some(c.clone());
                dataset.route = route;
                self.slots.insert(c.slot, c);
            }
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, kind: Kind, name: &str) -> Option<Arc<Container>> {
        let c = self.map_mut(kind).remove(name)?;
        let dataset = self.datasets.get_mut(&c.dataset)?;
        match kind {
            Kind::Bucket => {
                dataset.buckets.remove(c.name.as_str());
            }
            Kind::Share => {
                dataset.share = None;
                dataset.route = None;
                self.slots.remove(&c.slot);
            }
        }
        if dataset.buckets.is_empty() && dataset.share.is_none() {
            self.datasets.remove(&c.dataset);
        }
        Some(c)
    }
}

pub(super) fn container_key(kind: Kind, name: &str) -> String {
    format!("{}/{name}", kind.prefix())
}

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(Error::backend)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 4096 {
        return Err(Error::Corruption("oversized container record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid container record".into()))
}

pub(super) fn validate_create(r: &Create) -> Result<()> {
    let name = &r.name;
    if !(3..=63).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
        || r.mode.is_some_and(|m| m > 0o777)
        || r.creation_token
            .as_deref()
            .is_some_and(|t| t.is_empty() || t.len() > 128 || t.chars().any(char::is_control))
        || (r.kind == Kind::Bucket
            && (r.read_only || r.uid.is_some() || r.gid.is_some() || r.mode.is_some()))
    {
        return Err(Error::InvalidArgument(
            "invalid container name or settings".into(),
        ));
    }
    Ok(())
}

/// Whether `e` means the container cannot be created until capacity frees up.
pub(super) fn capacity_error(e: &Error) -> bool {
    match e {
        Error::ResourceExhausted(_) => true,
        Error::Io(e) => e.kind() == std::io::ErrorKind::StorageFull,
        _ => false,
    }
}
