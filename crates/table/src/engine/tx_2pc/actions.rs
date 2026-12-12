//! Single-action key extraction, precondition checks, and projection application for 2PC and
//! single-node `TransactWriteItems`.

use crate::{
    engine::{
        cdc_gate::CdcEmission,
        projection::{
            ItemTransition, RowPreimage, apply_item_transition, validate_key_against_schema,
            validate_platform_key_not_reserved,
        },
        write_tx::TableWriteTx,
    },
    expr::{CompiledCondition, CompiledUpdate},
};
use contracts::table::{
    ConditionCheck, Item, PartitionId, ReturnValues, TableConflict, TableKey, TableSchema,
    TransactWriteAction,
};
use model::{Error, Result};
use std::borrow::Cow;

pub(super) fn extract_action_key<'a>(
    action: &'a TransactWriteAction,
    schema: &TableSchema,
) -> Result<Cow<'a, TableKey>> {
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_against_schema(key, &schema.key_schema)?;
            Ok(Cow::Borrowed(key))
        }
        TransactWriteAction::Put { item, .. } => {
            Ok(Cow::Owned(TableKey::from_item(item, &schema.key_schema)?))
        }
    }
}

pub(super) fn plan_action(
    action: &TransactWriteAction,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
) -> Result<Option<Item>> {
    let max_item_bytes = schema.max_item_bytes();
    match action {
        TransactWriteAction::ConditionCheck { condition, .. } => {
            if !CompiledCondition::compile_with_limit(condition, max_item_bytes)?
                .eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxConditionCheck).into());
            }
        }
        TransactWriteAction::Put { condition, .. } => {
            validate_platform_key_not_reserved(schema, key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxPut).into());
            }
        }
        TransactWriteAction::Update {
            update, condition, ..
        } => {
            validate_platform_key_not_reserved(schema, key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxUpdate).into());
            }
            let (item, _) = CompiledUpdate::compile_with_limit(update, max_item_bytes)?
                .apply_with_limit(
                    old_item,
                    key,
                    &schema.key_schema,
                    ReturnValues::None,
                    max_item_bytes,
                )?;
            return Ok(Some(item));
        }
        TransactWriteAction::Delete { condition, .. } => {
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxDelete).into());
            }
        }
    }
    Ok(None)
}

/// Put already owns its postimage. Only Update needs an additional resolved image.
pub(super) struct PlannedAction<'a> {
    pub action: &'a TransactWriteAction,
    pub update_image: Option<&'a Item>,
    pub key: &'a TableKey,
    pub old: &'a RowPreimage,
}

impl PlannedAction<'_> {
    pub fn project(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        partition_id: PartitionId,
        now_ms: u64,
    ) -> Result<()> {
        let new_item = match self.action {
            TransactWriteAction::ConditionCheck { .. } => return Ok(()),
            TransactWriteAction::Put { item, .. } => Some(item),
            TransactWriteAction::Update { .. } => Some(
                self.update_image
                    .ok_or_else(|| Error::corruption("missing prepared update image"))?,
            ),
            TransactWriteAction::Delete { .. } if self.old.item.is_none() => return Ok(()),
            TransactWriteAction::Delete { .. } => None,
        };
        apply_item_transition(
            tx,
            ItemTransition {
                schema,
                partition_id,
                key: self.key,
                old: self.old,
                new_item,
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            },
        )
    }
}
