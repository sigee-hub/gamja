mod config;
mod deadline;
mod http;
mod lifecycle;
mod md5_batch;
mod middleware;
mod request;
mod router;
pub(crate) mod staging;
pub(crate) mod util;

pub use config::{
    Config, MemoryReserve, PersistentState, PutMemoryReserve, S3AdmissionConfig, S3LimitsConfig,
    S3MultipartConfig, S3SecurityConfig,
};
pub use middleware::{
    HttpMiddleware, MiddlewareDecision, MiddlewareError, RequestMeta, RequestScope,
    current_request_scope, with_request_scope_async, with_request_scope_sync,
};

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use contracts::ObjectService;
use model::{
    CachePadded, Result,
    io::{
        Class,
        trace::{Stage, with_trace},
    },
};
use s3s::S3Result;
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard, Semaphore};

pub(crate) use http::ClientTransportMeta;
pub(crate) use middleware::{
    bind_request_identity, capture_request_principal, capture_request_scope,
    with_request_principal_sync,
};
pub(crate) use request::{hold as hold_request, trace as request_trace};
pub(crate) use staging::{Quota, StagedBody};
pub(crate) use util::{internal, random_id, safe_id};

tokio::task_local! {
    static PUBLICATION_KIND: contracts::s3_events::ObjectCreatedKind;
}

pub(super) async fn with_publication_kind<F: std::future::Future>(
    kind: contracts::s3_events::ObjectCreatedKind,
    work: F,
) -> F::Output {
    PUBLICATION_KIND.scope(kind, work).await
}

pub(crate) fn storage_task<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let request = hold_request();
    let upload = request::UPLOAD.try_with(Clone::clone).ok();
    let trace = request.as_ref().and_then(|io| io.trace.clone());
    let scope = middleware::capture_request_scope();
    let principal = middleware::capture_request_principal();
    let kind = contracts::s3_events::publication_kind()
        .or_else(|| PUBLICATION_KIND.try_with(|kind| *kind).ok());
    let owner = middleware::capture_publication_owner();
    let queue = trace.as_ref().map(|trace| trace.span(Stage::StorageQueue));
    tokio::task::spawn_blocking(move || {
        drop(queue);
        let _request = request;
        if let Some(trace) = &trace {
            trace.mark(Stage::WorkerStart);
        }
        let storage = trace.as_ref().map(|trace| trace.span(Stage::Storage));
        let result = middleware::with_request_scope_sync(scope, || {
            middleware::with_request_principal_sync(principal.as_deref(), || {
                contracts::s3_events::with_publication_owner(owner, || {
                    contracts::s3_events::with_publication_kind(kind, || {
                        with_trace(trace.clone(), || {
                            model::io::with_class(Class::S3, || {
                                if let Some(upload) = upload {
                                    upload.with_sync(work)
                                } else {
                                    work()
                                }
                            })
                        })
                    })
                })
            })
        });
        drop(storage);
        if let Some(trace) = &trace {
            trace.mark(Stage::WorkerDone);
        }
        result
    })
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct CleanupCursors {
    pub(crate) pending_charges: Option<String>,
    pub(crate) pending_intents: Option<String>,
    pub(crate) gc_jobs: Option<String>,
    pub(crate) ttl_uploads: Option<String>,
}

pub(crate) struct State {
    pub internal: bool,
    pub web_workers: Arc<Semaphore>,
    pub web_jobs: Arc<crate::multipart::web::Jobs>,
    pub storage: Arc<dyn ObjectService>,
    pub(crate) s3_tables: Arc<crate::multipart::S3Tables>,
    pub config: Config,
    pub quota: Arc<Quota>,
    pub workers: Arc<Semaphore>,
    pub read_workers: Arc<Semaphore>,
    md5_queue: md5_batch::Queue,
    closing: AtomicBool,
    upload_locks: Vec<Arc<Mutex<CachePadded<()>>>>,
    pub(crate) create_combiner: crate::multipart::MultipartCreateCombiner,
    cleanup_lock: parking_lot::Mutex<()>,
    cleanup_cursors: parking_lot::Mutex<CleanupCursors>,
    instance_id: String,
    active_charge_reservations: parking_lot::Mutex<HashSet<String>>,
}

impl State {
    fn upload_stripe(upload_id: &str) -> usize {
        upload_id.bytes().fold(0usize, |value, byte| {
            value.wrapping_mul(31).wrapping_add(byte as usize)
        }) % 64
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    pub(crate) fn begin_closing(&self) {
        self.closing.store(true, Ordering::Release);
    }

    pub(crate) async fn lock_upload(&self, upload_id: &str) -> OwnedMutexGuard<CachePadded<()>> {
        self.upload_locks[Self::upload_stripe(upload_id)]
            .clone()
            .lock_owned()
            .await
    }

    pub(crate) fn try_lock_upload(
        &self,
        upload_id: &str,
    ) -> Option<MutexGuard<'_, CachePadded<()>>> {
        self.upload_locks[Self::upload_stripe(upload_id)]
            .try_lock()
            .ok()
    }

    pub(crate) fn lock_cleanup(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.cleanup_lock.lock()
    }

    pub(crate) fn cleanup_cursors(&self) -> CleanupCursors {
        self.cleanup_cursors.lock().clone()
    }

    pub(crate) fn set_pending_charge_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().pending_charges = cursor;
    }

    pub(crate) fn set_pending_intent_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().pending_intents = cursor;
    }

    pub(crate) fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub(crate) fn mark_charge_reservation_active(&self, id: &str) {
        self.active_charge_reservations.lock().insert(id.to_owned());
    }

    pub(crate) fn unmark_charge_reservation_active(&self, id: &str) {
        self.active_charge_reservations.lock().remove(id);
    }

    pub(crate) fn is_charge_reservation_active(&self, id: &str) -> bool {
        self.active_charge_reservations.lock().contains(id)
    }

    pub(crate) fn set_gc_job_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().gc_jobs = cursor;
    }

    pub(crate) fn set_ttl_upload_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().ttl_uploads = cursor;
    }
}

#[derive(Clone)]
pub struct Gateway {
    pub(crate) background: bool,
    pub(crate) state: Arc<State>,
}

impl contracts::puts::PutWorker for Gateway {
    fn run(&self, work: contracts::puts::PutWork) -> contracts::puts::PutFuture<'_, ()> {
        Box::pin(async move {
            self.blocking(move || {
                work();
                Ok(())
            })
            .await
            .map_err(|error| model::Error::OutcomeUnknown(error.to_string().into()))
        })
    }
}

impl Gateway {
    pub fn new(storage: Arc<dyn ObjectService>, config: Config) -> Result<Self> {
        Self::build(storage, config, false)
    }

    pub(crate) fn build(
        storage: Arc<dyn ObjectService>,
        config: Config,
        internal: bool,
    ) -> Result<Self> {
        config::validate(&config, internal)?;
        let (quota, s3_tables) = config::prepare_workspace(&config)?;
        let instance_id = random_id()
            .map_err(|_| model::Error::backend_message("failed to generate S3 instance id"))?;
        let workers = Arc::new(Semaphore::new(config.limits.storage_workers));
        let read_workers = Arc::new(Semaphore::new(config.limits.read_workers));
        Ok(Self {
            background: false,
            state: Arc::new(State {
                storage,
                s3_tables: Arc::new(s3_tables),
                internal,
                web_workers: Arc::new(Semaphore::new(1)),
                web_jobs: Arc::new(crate::multipart::web::Jobs::default()),
                config,
                quota,
                workers,
                read_workers,
                md5_queue: md5_batch::Queue::default(),
                closing: AtomicBool::new(false),
                upload_locks: (0..64)
                    .map(|_| Arc::new(Mutex::new(CachePadded::new(()))))
                    .collect(),
                create_combiner: crate::multipart::MultipartCreateCombiner::new(),
                cleanup_lock: parking_lot::Mutex::new(()),
                cleanup_cursors: parking_lot::Mutex::new(CleanupCursors::default()),
                instance_id,
                active_charge_reservations: parking_lot::Mutex::new(HashSet::new()),
            }),
        })
    }

    pub fn config(&self) -> &Config {
        &self.state.config
    }

    pub(crate) async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let trace = request_trace();
        let queue = trace.as_ref().map(|trace| trace.span(Stage::StorageQueue));
        let permit = self.acquire_worker(false).await?;
        drop(queue);
        let slot = request::storage_slot().await?;
        let control = request::upload_control(self.state.config.limits.request_timeout);
        let cancel = control.cancel_on_drop();
        let result = request::UPLOAD
            .scope(control, async {
                storage_task(move || {
                    let _permit = permit;
                    let _slot = slot;
                    work()
                })
                .await
            })
            .await;
        cancel.disarm();
        result.map_err(|_| s3s::s3_error!(InternalError))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_locks_are_cache_line_padded() {
        assert!(std::mem::align_of::<Mutex<CachePadded<()>>>() >= model::CACHE_LINE_ALIGN);
        assert!(std::mem::size_of::<Mutex<CachePadded<()>>>() >= model::CACHE_LINE_ALIGN);
    }

    #[tokio::test]
    async fn state_encapsulates_closing_locks_and_cleanup_cursors() {
        let persistent = crate::test_support::in_memory_persistent_state();
        let storage = persistent.parts.clone();
        let cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::empty(),
        );
        let gw = Gateway::build(storage, cfg, true).unwrap();

        assert!(!gw.state.is_closing());
        gw.state.begin_closing();
        assert!(gw.state.is_closing());

        let guard = gw.state.lock_upload("upload-1").await;
        assert!(gw.state.try_lock_upload("upload-1").is_none());
        drop(guard);
        assert!(gw.state.try_lock_upload("upload-1").is_some());

        gw.state.set_pending_charge_cursor(Some("c/0".into()));
        gw.state.set_pending_intent_cursor(Some("q/1".into()));
        gw.state.set_gc_job_cursor(Some("g/2".into()));
        gw.state.set_ttl_upload_cursor(Some("t/3".into()));
        assert_eq!(
            gw.state.cleanup_cursors(),
            CleanupCursors {
                pending_charges: Some("c/0".into()),
                pending_intents: Some("q/1".into()),
                gc_jobs: Some("g/2".into()),
                ttl_uploads: Some("t/3".into()),
            }
        );
    }
}
