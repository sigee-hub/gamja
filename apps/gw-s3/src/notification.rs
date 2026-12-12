//! `gamja-gw-s3` adapters persisting bucket notification rules in `_gamja.s3.notifications`
//! (`TablePort`) and dispatching `aws:s3` event payloads directly into `gamja-sqs` (`SqsPort`).

use contracts::{
    sqs::{GetQueueUrlReq, SendMessageReq, SqsPort, parse_queue_arn},
    table::{
        AttributeValue, EnsurePlatformTablesRequest, GetItemReq, KeyScalar,
        PlatformTableEnsurePort, PutItemReq, ReturnValues, TableId, TableKey, TablePort,
        platform_specs::{S3_NOTIFICATIONS_TABLE, s3_notifications_spec},
    },
};
use model::Result;
use parking_lot::Mutex;
use s3::notification::{
    BucketNotificationConfig, NotificationConfigStore, NotificationFuture, SqsEventDispatcher,
};
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc};
use transport::{AgentPool, PooledTableClient, SqsRpcClient};

fn notifications_table_spec() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: vec![s3_notifications_spec()],
    }
}

/// Platform-table store for per-bucket S3 notification rules (`_gamja.s3.notifications`).
pub struct TableNotificationStore {
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    table_id: Mutex<Option<TableId>>,
}

impl TableNotificationStore {
    pub fn new(table: Arc<dyn TablePort>, ensure: Arc<dyn PlatformTableEnsurePort>) -> Self {
        Self {
            table,
            ensure,
            table_id: Mutex::new(None),
        }
    }

    fn ensure_table_id(&self) -> Result<TableId> {
        let mut guard = self.table_id.lock();
        if let Some(id) = *guard {
            return Ok(id);
        }
        let reply = self
            .ensure
            .ensure_platform_tables(&notifications_table_spec())?;
        let id = reply
            .tables
            .into_iter()
            .find(|t| t.name == S3_NOTIFICATIONS_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| model::Error::Backend("missing _gamja.s3.notifications table".into()))?;
        *guard = Some(id);
        Ok(id)
    }
}

impl NotificationConfigStore for TableNotificationStore {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, Option<BucketNotificationConfig>> {
        let bucket = bucket.to_owned();
        Box::pin(async move {
            let table_id = self.ensure_table_id()?;
            let table = Arc::clone(&self.table);
            tokio::task::spawn_blocking(move || {
                let resp = table.get_item(&GetItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(bucket),
                        sk: None,
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })?;
                let Some(item) = resp.item else {
                    return Ok(None);
                };
                let Some(AttributeValue::S(json)) = item.get("config_json") else {
                    return Ok(None);
                };
                let parsed: BucketNotificationConfig = serde_json::from_str(json)
                    .map_err(|_| model::Error::corruption("invalid bucket notification JSON"))?;
                Ok(Some(parsed))
            })
            .await
            .map_err(|e| {
                model::Error::Backend(format!("notification get join error: {e}").into())
            })?
        })
    }

    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()> {
        let bucket = bucket.to_owned();
        let json = serde_json::to_string(cfg);
        Box::pin(async move {
            let json = json.map_err(|e| model::Error::InvalidArgument(e.to_string().into()))?;
            let table_id = self.ensure_table_id()?;
            let table = Arc::clone(&self.table);
            tokio::task::spawn_blocking(move || {
                let mut item = BTreeMap::new();
                item.insert("pk".into(), AttributeValue::S(bucket));
                item.insert("config_json".into(), AttributeValue::S(json));
                table.put_item(&PutItemReq {
                    table_id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
                Ok(())
            })
            .await
            .map_err(|e| {
                model::Error::Backend(format!("notification put join error: {e}").into())
            })?
        })
    }
}

/// Direct `:7000` `/v1/sqs/*` event dispatcher for S3 object events.
pub struct RpcSqsEventDispatcher {
    sqs: Arc<dyn SqsPort>,
}

impl RpcSqsEventDispatcher {
    pub fn new(sqs: Arc<dyn SqsPort>) -> Self {
        Self { sqs }
    }
}

impl SqsEventDispatcher for RpcSqsEventDispatcher {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let sqs = Arc::clone(&self.sqs);
        Box::pin(async move {
            let (_, ns, qname) = parse_queue_arn(&queue_arn)
                .map_err(|e| model::Error::InvalidArgument(e.message.into()))?;
            let got = sqs
                .get_queue_url(&GetQueueUrlReq {
                    namespace: ns,
                    queue_name: qname.clone(),
                    queue_owner_aws_account_id: None,
                })
                .await
                .map_err(|e| model::Error::Backend(e.message.into()))?;
            let group_id = if qname.ends_with(".fifo") {
                Some(bucket)
            } else {
                None
            };
            sqs.send_message(&SendMessageReq {
                queue_url: got.queue_url,
                message_body: body_json,
                message_group_id: group_id,
                ..Default::default()
            })
            .await
            .map_err(|e| model::Error::Backend(e.message.into()))?;
            Ok(())
        })
    }
}

/// Build production notification store + SQS dispatcher adapters from an [`AgentPool`].
pub fn build_notification_adapters(
    pool: &AgentPool,
) -> Result<(
    Arc<dyn NotificationConfigStore>,
    Arc<dyn SqsEventDispatcher>,
)> {
    let table_client: Arc<PooledTableClient> = Arc::new(pool.pooled_platform_table());
    let store: Arc<dyn NotificationConfigStore> = Arc::new(TableNotificationStore::new(
        table_client.clone(),
        table_client,
    ));
    let sqs: Arc<SqsRpcClient> = Arc::new(pool.sqs_client()?);
    let sink: Arc<dyn SqsEventDispatcher> = Arc::new(RpcSqsEventDispatcher::new(sqs));
    Ok((store, sink))
}
