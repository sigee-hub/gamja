//! Conditional counter-stripe updates and strongly-consistent batch reads on [`AuthTable`].

use super::{AuthRecordMutation, AuthTable, MAX_BATCH_GET_RETRIES};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, Item, KeyScalar,
    MAX_BATCH_GET_ITEMS, TableKey, TransactWriteAction, TransactWriteReq, UpdateExpr,
};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const COUNTER_SK: &str = "v1";
const COUNTER_ATTR: &str = "cnt";
const LIMIT_ATTR: &str = "lim";
const DRAINING_ATTR: &str = "draining";
const POLICY_GEN_ATTR: &str = "policy_gen";

pub(crate) const INITIAL_POLICY_GENERATION: u64 = 1;

/// Durable per-stripe counter and quota-transition state stored on `(pk, sk = "v1")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CounterStripeState {
    pub count: u64,
    pub limit: u64,
    pub draining: bool,
    pub generation: u64,
}

impl CounterStripeState {
    fn draining_num(self) -> &'static str {
        if self.draining { "1" } else { "0" }
    }
}

/// Atomic conditional update against a single striped counter row (`pk`, `sk = "v1"`).
///
/// Counter rows omit `key_bucket`/`full_key` so stripe updates never write-amplify
/// the `by_key` GSI partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CounterStripeUpdate {
    /// Fresh-boot creation of a stripe row (`attribute_not_exists(pk)`).
    Init {
        pk: String,
        limit: u64,
        generation: u64,
    },
    /// Fast-path / slow-path admission increment:
    /// `ADD cnt 1` conditioned on `cnt <= max_pre AND lim = limit AND draining = 0 AND policy_gen = generation`.
    Increment {
        pk: String,
        max_pre: u64,
        limit: u64,
        generation: u64,
    },
    /// Release decrement: `ADD cnt -1` conditioned on `cnt >= 1`.
    Decrement { pk: String },
    /// Exact CAS transition for quota reconciliation across all stripes of a kind.
    /// Unchanged stripes emit a `ConditionCheck` verifying exact `(cnt, lim, draining, policy_gen)`.
    Reconcile {
        pk: String,
        expected: CounterStripeState,
        target: CounterStripeState,
    },
}

impl CounterStripeUpdate {
    pub(crate) fn init(pk: impl Into<String>, limit: u64, generation: u64) -> Self {
        Self::Init {
            pk: pk.into(),
            limit,
            generation,
        }
    }

    pub(crate) fn increment(
        pk: impl Into<String>,
        max_pre: u64,
        limit: u64,
        generation: u64,
    ) -> Self {
        Self::Increment {
            pk: pk.into(),
            max_pre,
            limit,
            generation,
        }
    }

    pub(crate) fn decrement(pk: impl Into<String>) -> Self {
        Self::Decrement { pk: pk.into() }
    }

    pub(crate) fn reconcile(
        pk: impl Into<String>,
        expected: CounterStripeState,
        target: CounterStripeState,
    ) -> Self {
        Self::Reconcile {
            pk: pk.into(),
            expected,
            target,
        }
    }
}

impl AuthTable {
    fn counter_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(COUNTER_SK.to_owned())),
        }
    }

    fn build_counter_action(
        &self,
        table_id: contracts::table::TableId,
        update: &CounterStripeUpdate,
    ) -> TransactWriteAction {
        match update {
            CounterStripeUpdate::Init {
                pk,
                limit,
                generation,
            } => TransactWriteAction::Put {
                table_id,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S(pk.clone())),
                    ("sk".to_owned(), AttributeValue::S(COUNTER_SK.to_owned())),
                    (COUNTER_ATTR.to_owned(), AttributeValue::N("0".to_owned())),
                    (LIMIT_ATTR.to_owned(), AttributeValue::N(limit.to_string())),
                    (DRAINING_ATTR.to_owned(), AttributeValue::N("0".to_owned())),
                    (
                        POLICY_GEN_ATTR.to_owned(),
                        AttributeValue::N(generation.to_string()),
                    ),
                ]),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(pk)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
            },
            CounterStripeUpdate::Increment {
                pk,
                max_pre,
                limit,
                generation,
            } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: UpdateExpr {
                    expression: format!("ADD {COUNTER_ATTR} :delta"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":delta".to_owned(),
                        AttributeValue::N("1".to_owned()),
                    )]),
                },
                condition: Some(ConditionExpr {
                    expression: format!(
                        "{COUNTER_ATTR} <= :max AND {LIMIT_ATTR} = :lim AND {DRAINING_ATTR} = :zero AND {POLICY_GEN_ATTR} = :gen"
                    ),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":max".to_owned(), AttributeValue::N(max_pre.to_string())),
                        (":lim".to_owned(), AttributeValue::N(limit.to_string())),
                        (":zero".to_owned(), AttributeValue::N("0".to_owned())),
                        (":gen".to_owned(), AttributeValue::N(generation.to_string())),
                    ]),
                }),
            },
            CounterStripeUpdate::Decrement { pk } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: UpdateExpr {
                    expression: format!("ADD {COUNTER_ATTR} :delta"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":delta".to_owned(),
                        AttributeValue::N("-1".to_owned()),
                    )]),
                },
                condition: Some(ConditionExpr {
                    expression: format!("{COUNTER_ATTR} >= :min"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":min".to_owned(),
                        AttributeValue::N("1".to_owned()),
                    )]),
                }),
            },
            CounterStripeUpdate::Reconcile {
                pk,
                expected,
                target,
            } => {
                let condition = ConditionExpr {
                    expression: format!(
                        "{COUNTER_ATTR} = :exp_cnt AND {LIMIT_ATTR} = :exp_lim AND {DRAINING_ATTR} = :exp_drain AND {POLICY_GEN_ATTR} = :exp_gen"
                    ),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (
                            ":exp_cnt".to_owned(),
                            AttributeValue::N(expected.count.to_string()),
                        ),
                        (
                            ":exp_lim".to_owned(),
                            AttributeValue::N(expected.limit.to_string()),
                        ),
                        (
                            ":exp_drain".to_owned(),
                            AttributeValue::N(expected.draining_num().to_owned()),
                        ),
                        (
                            ":exp_gen".to_owned(),
                            AttributeValue::N(expected.generation.to_string()),
                        ),
                    ]),
                };
                if expected == target {
                    TransactWriteAction::ConditionCheck {
                        table_id,
                        key: Self::counter_key(pk),
                        condition,
                    }
                } else {
                    TransactWriteAction::Update {
                        table_id,
                        key: Self::counter_key(pk),
                        update: UpdateExpr {
                            expression: format!(
                                "SET {COUNTER_ATTR} = :cnt, {LIMIT_ATTR} = :lim, {DRAINING_ATTR} = :drain, {POLICY_GEN_ATTR} = :gen"
                            ),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::from([
                                (
                                    ":cnt".to_owned(),
                                    AttributeValue::N(target.count.to_string()),
                                ),
                                (
                                    ":lim".to_owned(),
                                    AttributeValue::N(target.limit.to_string()),
                                ),
                                (
                                    ":drain".to_owned(),
                                    AttributeValue::N(target.draining_num().to_owned()),
                                ),
                                (
                                    ":gen".to_owned(),
                                    AttributeValue::N(target.generation.to_string()),
                                ),
                            ]),
                        },
                        condition: Some(condition),
                    }
                }
            }
        }
    }

    /// Atomically apply counter stripe updates and record mutations in one `TransactWriteReq`.
    pub(crate) fn apply_with_counters(
        &self,
        counters: &[CounterStripeUpdate],
        changes: &[AuthRecordMutation],
    ) -> Result<()> {
        if counters.is_empty() && changes.is_empty() {
            return Ok(());
        }
        let table_id = self.ensure_rw()?;
        let mut actions = Vec::with_capacity(counters.len() + changes.len());
        for counter in counters {
            actions.push(self.build_counter_action(table_id, counter));
        }
        for change in changes {
            let condition = self.build_condition(&change.condition);
            let action = match &change.value {
                Some(bytes) => TransactWriteAction::Put {
                    table_id,
                    item: self.build_item(&change.key, bytes, change.ttl_secs, change.epoch),
                    condition,
                },
                None => TransactWriteAction::Delete {
                    table_id,
                    key: self.table_key(&change.key),
                    condition,
                },
            };
            actions.push(action);
        }
        self.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    /// Fetch counter stripe state via strongly-consistent `BatchGet` chunks.
    ///
    /// Missing stripes are omitted from the returned map so callers can enforce layout completeness.
    /// Fails closed on unprocessed keys or missing/malformed `cnt`, `lim`, or `draining` values.
    pub(crate) fn load_counter_stripes(
        &self,
        pks: &[String],
    ) -> Result<BTreeMap<String, CounterStripeState>> {
        if pks.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(BTreeMap::new());
        };

        let mut seen = BTreeSet::new();
        let mut unique_keys = Vec::with_capacity(pks.len());
        for pk in pks {
            if seen.insert(pk.as_str()) {
                unique_keys.push(Self::counter_key(pk));
            }
        }

        let mut out = BTreeMap::new();
        for chunk in unique_keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _attempt in 0..=MAX_BATCH_GET_RETRIES {
                let resp = self.client.tables().batch_get(&BatchGetReq {
                    page_bytes: None,
                    tables: vec![BatchGetTableKeys {
                        table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: Some(format!(
                            "pk, {COUNTER_ATTR}, {LIMIT_ATTR}, {DRAINING_ATTR}, {POLICY_GEN_ATTR}"
                        )),
                        expr_attr_names: BTreeMap::new(),
                    }],
                })?;
                let mut next_pending = Vec::new();
                for table in resp.tables {
                    if table.table_id != table_id {
                        return Err(Error::Corruption(
                            "auth counter batch_get returned unexpected table_id".into(),
                        ));
                    }
                    for item in table.items {
                        let (pk, state) = Self::take_counter_row(item)?;
                        out.insert(pk, state);
                    }
                    next_pending.extend(table.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(Error::backend_message(
                    "auth counter batch_get left unprocessed keys",
                ));
            }
        }
        Ok(out)
    }

    fn take_counter_row(mut item: Item) -> Result<(String, CounterStripeState)> {
        let pk = match item.remove("pk") {
            Some(AttributeValue::S(pk)) => pk,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe missing string 'pk'".into(),
                ));
            }
        };
        let count = Self::take_u64_attr(&mut item, COUNTER_ATTR)?;
        let limit = Self::take_u64_attr(&mut item, LIMIT_ATTR)?;
        let draining = match Self::take_u64_attr(&mut item, DRAINING_ATTR)? {
            0 => false,
            1 => true,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe has invalid 'draining' state".into(),
                ));
            }
        };
        let generation = Self::take_u64_attr(&mut item, POLICY_GEN_ATTR)?;
        if generation < INITIAL_POLICY_GENERATION {
            return Err(Error::Corruption(
                "auth counter stripe has invalid 'policy_gen' state".into(),
            ));
        }
        Ok((
            pk,
            CounterStripeState {
                count,
                limit,
                draining,
                generation,
            },
        ))
    }

    fn take_u64_attr(item: &mut Item, attr: &str) -> Result<u64> {
        match item.remove(attr) {
            Some(AttributeValue::N(raw)) => raw.parse::<u64>().map_err(|_| {
                Error::Corruption(
                    format!("auth counter stripe has invalid numeric '{attr}'").into(),
                )
            }),
            _ => Err(Error::Corruption(
                format!("auth counter stripe missing numeric '{attr}'").into(),
            )),
        }
    }
}
