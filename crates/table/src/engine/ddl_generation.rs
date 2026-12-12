//! Table generation catalog bindings (`swap_table_name_binding`, cross-shard bind/unbind,
//! and atomic activation-boundary stamping).

use crate::engine::{
    TableEngine, WriteContext, WriteOpKind,
    schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
    write_tx,
};
use contracts::table::{TableGeneration, TableId, TableName, TableSchema, decode_table_schema};
use model::{Error, Result};

fn stamp_generation_activated_at(
    tx: &mut write_tx::TableWriteTx,
    table_id: TableId,
    clock: &dyn Fn() -> u64,
) -> Result<()> {
    let gen_key = global_table_generation_key(table_id)?;
    let raw = tx.get(&gen_key)?.ok_or_else(|| {
        Error::corruption("generation binding is missing table generation metadata")
    })?;
    let mut meta = TableGeneration::decode(&raw)?;
    if meta.activated_at_ms.is_some() {
        return Err(Error::conflict("generation has already been activated"));
    }
    meta.activated_at_ms = Some(clock());
    tx.put(&gen_key, &meta.encode()?)
}

impl TableEngine {
    /// Atomically CAS-swaps the catalog name binding `name: expected_old_id -> new_id` on `main`
    /// and stamps `new_id`'s [`TableGeneration::activated_at_ms`] in the same committed write.
    ///
    /// Fails closed with [`Error::Conflict`] if the active binding does not equal
    /// `expected_old_id` or if `new_id` does not exist for `name`. When branches are active,
    /// `TableWriteTx` preserves the pre-image of `table_names/<name>` so forked branches keep
    /// their fork-time generation binding.
    pub fn swap_table_name_binding(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        expected_old_id.validate()?;
        new_id.validate()?;
        if expected_old_id == new_id {
            return Err(Error::InvalidArgument(
                "generation swap requires distinct old and new TableIds".into(),
            ));
        }
        let global_name_key = global_table_name_key(name.as_str())?;
        let new_global_id_key = global_table_id_key(new_id)?;
        let expected_bytes = expected_old_id.get().to_be_bytes();
        let new_bytes = new_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id: new_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (new_schema, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _guards = self.lock_write_shards(&[expected_old_id, new_id]);
            let (new_schema, pending) = self.run_write_tx_locked_deferred(new_id, &ctx, |tx| {
                let current = tx.get(&global_name_key)?.ok_or(Error::NotFound)?;
                if current.as_slice() != expected_bytes.as_slice() {
                    return Err(Error::Conflict(
                        format!(
                            "table '{}' generation swap CAS mismatch (expected {})",
                            name.as_str(),
                            expected_old_id.get()
                        )
                        .into(),
                    ));
                }
                let raw_new = tx.get(&new_global_id_key)?.ok_or(Error::NotFound)?;
                let new_schema = decode_table_schema(&raw_new)?;
                if new_schema.name != name.as_str() {
                    return Err(Error::Conflict(
                        format!(
                            "generation table {} belongs to '{}', not '{}'",
                            new_id.get(),
                            new_schema.name,
                            name.as_str()
                        )
                        .into(),
                    ));
                }
                self.ensure_no_prepared_rows(expected_old_id)?;
                self.ensure_no_prepared_rows(new_id)?;
                tx.put(&global_name_key, &new_bytes)?;
                stamp_generation_activated_at(tx, new_id, clock)?;
                Ok(new_schema)
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog.record_upserted(&new_schema, commit_gen);
            (new_schema, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(new_schema)
    }

    /// Binds `table_names/<name> -> table_id` on this shard for a cross-shard generation swap
    /// and stamps [`TableGeneration::activated_at_ms`] in the same committed write.
    pub fn bind_table_name_for_generation(
        &self,
        name: &TableName,
        table_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        table_id.validate()?;
        let global_name_key = global_table_name_key(name.as_str())?;
        let global_id_key = global_table_id_key(table_id)?;
        let id_bytes = table_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (schema, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(table_id);
            let (schema, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
                let raw = tx.get(&global_id_key)?.ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw)?;
                if schema.name != name.as_str() {
                    return Err(Error::Conflict(
                        format!("table {} name mismatch", table_id.get()).into(),
                    ));
                }
                if let Some(current) = tx.get(&global_name_key)? {
                    if current.as_slice() == id_bytes.as_slice() {
                        return Ok(schema);
                    }
                    return Err(Error::conflict(
                        "generation destination name is already bound",
                    ));
                }
                self.ensure_no_prepared_rows(table_id)?;
                tx.put(&global_name_key, &id_bytes)?;
                stamp_generation_activated_at(tx, table_id, clock)?;
                Ok(schema)
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog.record_upserted(&schema, commit_gen);
            (schema, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(schema)
    }

    /// Unbinds `table_names/<name>` on this shard only when it currently points to `expected_id`.
    pub fn unbind_table_name_if(&self, name: &TableName, expected_id: TableId) -> Result<bool> {
        expected_id.validate()?;
        let global_name_key = global_table_name_key(name.as_str())?;
        let expected_bytes = expected_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id: expected_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (removed, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(expected_id);
            let (removed, pending) =
                self.run_write_tx_locked_deferred(expected_id, &ctx, |tx| {
                    if tx.get(&global_name_key)?.as_deref() == Some(expected_bytes.as_slice()) {
                        self.ensure_no_prepared_rows(expected_id)?;
                        tx.delete(&global_name_key)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?;
            let commit_gen = self.store.generation()?;
            (removed, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(removed)
    }
}
