//! Lock-free per-bucket S3 object-event subscriber registry (`_gamja.s3.notifications` + Auto-RAG).
//!
//! Serves two roles:
//! 1. Commit-time fast path (`S3EventSubscriberLookup::has_subscribers`): `O(1)` lock-free check
//!    so unsubscribed buckets write zero `\x82s3evt/` keys on object mutations.
//! 2. Dispatcher-time lookup: supplies each live bucket's name, live instance ID, function
//!    notification rules, and enabled Auto-RAG policy prefixes without scanning platform tables.

use crate::{
    catalog::Catalog,
    table_runtime::{AgentAutoRagRpc, PolicyKeyFilter},
};
use arc_swap::ArcSwapOption;
use contracts::{
    containers::{Directory, Kind},
    s3_events::{BucketNotificationConfig, FunctionNotificationRule, S3EventSubscriberLookup},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, TableId, TableKey,
        platform_specs::S3_NOTIFICATIONS_TABLE,
    },
};
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Weak},
};

/// Active subscriber configuration for one live S3 bucket dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketSubscriberConfig {
    pub dataset: DatasetId,
    pub bucket_name: Arc<str>,
    /// `<dataset>:<revision>` binding checked against `BucketOwnerRecord` and `rule.bucket_generation`.
    pub live_id: String,
    pub function_rules: Vec<FunctionNotificationRule>,
    pub auto_rag_filters: Vec<PolicyKeyFilter>,
}

impl BucketSubscriberConfig {
    pub fn matches_auto_rag_key(&self, key: &str) -> bool {
        self.auto_rag_filters
            .iter()
            .any(|filter| filter.matches(key))
    }
}

#[derive(Default)]
struct RegistrySnapshot {
    auto_rag_by_bucket: HashMap<String, Vec<PolicyKeyFilter>>,
    by_bucket: HashMap<String, BucketSubscriberConfig>,
}

/// Commit-time lookup over live bucket identity and the hydrated subscriber configuration.
pub struct S3EventSubscriberLookupView {
    catalog: Weak<Catalog>,
    registry: Weak<S3EventSubscriberRegistry>,
    controller_enabled: bool,
    snapshot: Arc<ArcSwapOption<RegistrySnapshot>>,
}

impl S3EventSubscriberLookup for S3EventSubscriberLookupView {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        let catalog = self.catalog.upgrade().ok_or_else(registry_unavailable)?;
        let Some(bucket) = catalog.active_bucket_name(dataset) else {
            return Ok(None);
        };
        let snapshot = self.snapshot.load();
        let snapshot = snapshot.as_ref().ok_or_else(registry_unavailable)?;
        let subscribed = self.controller_enabled
            || snapshot.auto_rag_by_bucket.contains_key(bucket.as_ref())
            || snapshot
                .by_bucket
                .get(bucket.as_ref())
                .is_some_and(|config| {
                    config.dataset == dataset && !config.function_rules.is_empty()
                });
        Ok(subscribed.then_some(bucket))
    }

    fn current_principal(&self) -> Option<String> {
        contracts::shield::current_caller_principal()
    }

    fn refresh(&self) -> Result<()> {
        let registry = self.registry.upgrade().ok_or_else(registry_unavailable)?;
        registry.refresh()
    }
}

fn registry_unavailable() -> Error {
    Error::ResourceExhausted("S3 subscriber registry is unavailable".into())
}

/// Lock-free cached view of live buckets with active S3 function or Auto-RAG subscribers.
pub struct S3EventSubscriberRegistry {
    catalog: Arc<Catalog>,
    tables: PlatformTableClient,
    auto_rag: Arc<AgentAutoRagRpc>,
    controller_enabled: bool,
    refresh_lock: Mutex<()>,
    snapshot: Arc<ArcSwapOption<RegistrySnapshot>>,
}

impl S3EventSubscriberRegistry {
    pub fn new(
        catalog: Arc<Catalog>,
        tables: PlatformTableClient,
        auto_rag: Arc<AgentAutoRagRpc>,
        controller_enabled: bool,
    ) -> Self {
        Self {
            catalog,
            tables,
            auto_rag,
            controller_enabled,
            refresh_lock: Mutex::new(()),
            snapshot: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Return an acyclic commit-time lookup handle suitable for attachment to every shard's
    /// `MetadataStore`.
    pub fn lookup_view(self: &Arc<Self>) -> Arc<dyn S3EventSubscriberLookup> {
        Arc::new(S3EventSubscriberLookupView {
            catalog: Arc::downgrade(&self.catalog),
            registry: Arc::downgrade(self),
            controller_enabled: self.controller_enabled,
            snapshot: Arc::clone(&self.snapshot),
        })
    }

    /// Refresh the cached subscriber snapshot from `Catalog`, `_gamja.s3.notifications` (via
    /// O(1) `TablePort::get_item` per live bucket), and enabled Auto-RAG policies.
    pub fn refresh(&self) -> Result<()> {
        let _guard = self.refresh_lock.lock();
        match self.load_snapshot() {
            Ok(snapshot) => {
                self.snapshot.store(Some(Arc::new(snapshot)));
                Ok(())
            }
            Err(err) => {
                self.snapshot.store(None);
                Err(err)
            }
        }
    }

    fn load_snapshot(&self) -> Result<RegistrySnapshot> {
        let buckets = self.catalog.containers(Kind::Bucket)?;
        let notif_table_id = self.tables.resolve_readonly(S3_NOTIFICATIONS_TABLE)?;
        let auto_rag_by_bucket = self.load_enabled_auto_rag_filters()?;

        let mut by_bucket = HashMap::with_capacity(buckets.len());

        for bucket in buckets {
            let dataset = DatasetId(bucket.dataset);
            let live_id = format!("{}:{}", bucket.dataset, bucket.revision);
            let function_rules = match notif_table_id {
                Some(table_id) => self.load_bucket_function_rules(table_id, &bucket.name)?,
                None => Vec::new(),
            };
            let auto_rag_filters = auto_rag_by_bucket
                .get(&bucket.name)
                .cloned()
                .unwrap_or_default();
            let bucket_name: Arc<str> = Arc::from(bucket.name.as_str());
            let cfg = BucketSubscriberConfig {
                dataset,
                bucket_name: Arc::clone(&bucket_name),
                live_id,
                function_rules,
                auto_rag_filters,
            };
            by_bucket.insert(bucket.name, cfg);
        }

        Ok(RegistrySnapshot {
            auto_rag_by_bucket,
            by_bucket,
        })
    }

    /// Look up the current bucket metadata and subscriber config for `bucket`.
    pub fn bucket_config(&self, bucket: &str) -> Result<Option<BucketSubscriberConfig>> {
        let snapshot = self.snapshot.load();
        let snapshot = snapshot.as_ref().ok_or_else(registry_unavailable)?;
        Ok(snapshot.by_bucket.get(bucket).cloned())
    }

    pub fn lease_live_bucket(
        &self,
        bucket: &str,
        dataset: DatasetId,
    ) -> Result<Option<Box<dyn Send + Sync>>> {
        match self.catalog.bucket(bucket) {
            Ok(live_dataset) if live_dataset == dataset => match self.catalog.enter(dataset) {
                Ok(lease) => Ok(Some(lease)),
                Err(Error::NotFound) => Ok(None),
                Err(err) => Err(err),
            },
            Ok(_) | Err(Error::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn load_bucket_function_rules(
        &self,
        table_id: TableId,
        bucket: &str,
    ) -> Result<Vec<FunctionNotificationRule>> {
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(bucket.to_owned()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        let Some(item) = resp.item else {
            return Ok(Vec::new());
        };
        let Some(AttributeValue::S(json)) = item.get("config_json") else {
            return Err(Error::corruption(
                "S3 notification row has no configuration",
            ));
        };
        serde_json::from_str::<BucketNotificationConfig>(json)
            .map(|cfg| cfg.function_configurations)
            .map_err(|err| {
                Error::corruption(format!("invalid S3 notification configuration: {err}"))
            })
    }

    fn load_enabled_auto_rag_filters(&self) -> Result<HashMap<String, Vec<PolicyKeyFilter>>> {
        self.auto_rag.enabled_policy_filters()
    }
}
