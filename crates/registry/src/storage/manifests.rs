use super::{
    encoded, extract_val, gc::gc_key, manifest_sk, map_table_err, referrer_prefix, referrer_sk,
    repos::repo_marker_item_preserving, rev_cond, tag_sk,
};
use crate::{
    manifest::{Record, Tag},
    server::State,
    wire::Result,
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, DeleteItemReq, GetItemReq, KeyCondition,
    KeyScalar, MAX_BATCH_GET_ITEMS, MAX_QUERY_LIMIT, QueryReq, ReturnValues, TableKey,
    TransactWriteAction, TransactWriteReq,
};
use model::ChunkId;
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_BATCH_GET_RETRIES: usize = 4;

fn manifest_key(repo: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(repo.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

fn tag_key(repo: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(repo.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

pub(crate) fn load_manifest(
    state: &State,
    repo: &str,
    digest: &str,
) -> Result<Option<(Record, ChunkId)>> {
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: manifest_key(repo, &manifest_sk(digest)),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<Record>).transpose()
}

pub(crate) fn batch_get_manifests(
    state: &State,
    repo: &str,
    digests: &[String],
) -> Result<HashMap<String, Record>> {
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(HashMap::new());
    };
    let mut seen = HashSet::with_capacity(digests.len());
    let mut unique_keys = Vec::with_capacity(digests.len());
    for digest in digests {
        if seen.insert(digest.as_str()) {
            unique_keys.push(manifest_key(repo, &manifest_sk(digest)));
        }
    }

    let mut out = HashMap::with_capacity(unique_keys.len());
    for chunk in unique_keys.chunks(MAX_BATCH_GET_ITEMS) {
        let mut pending = chunk.to_vec();
        for _attempt in 0..=MAX_BATCH_GET_RETRIES {
            let request = BatchGetReq {
                page_bytes: None,
                tables: vec![BatchGetTableKeys {
                    table_id: tid,
                    keys: pending,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                }],
            };
            let resp = state
                .tables
                .client
                .tables()
                .batch_get(&request)
                .map_err(map_table_err)?;
            let mut requested: HashSet<_> = request
                .tables
                .into_iter()
                .flat_map(|table| table.keys)
                .collect();
            let mut saw_table = false;
            let mut next_pending = Vec::new();
            for entry in resp.tables {
                if entry.table_id != tid {
                    return Err(map_table_err(model::Error::Corruption(
                        "registry manifests batch_get returned unexpected table_id".into(),
                    )));
                }
                saw_table = true;
                for item in entry.items {
                    let (rec, _) = extract_val::<Record>(&item)?;
                    out.insert(rec.digest.clone(), rec);
                }
                for key in entry.unprocessed_keys {
                    // Each retry must contain only distinct keys from this attempt.
                    if !requested.remove(&key) {
                        return Err(map_table_err(model::Error::Corruption(
                            "registry manifests batch_get returned an unexpected or duplicate unprocessed key"
                                .into(),
                        )));
                    }
                    next_pending.push(key);
                }
            }
            if !saw_table {
                return Err(map_table_err(model::Error::Corruption(
                    "registry manifests batch_get omitted requested table".into(),
                )));
            }
            if next_pending.is_empty() {
                pending = Vec::new();
                break;
            }
            pending = next_pending;
        }
        if !pending.is_empty() {
            return Err(map_table_err(model::Error::backend_message(
                "registry manifests batch_get left unprocessed keys",
            )));
        }
    }
    Ok(out)
}

pub(crate) fn load_tag(
    state: &State,
    repo: &str,
    tag_name: &str,
) -> Result<Option<(Tag, ChunkId)>> {
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: tag_key(repo, &tag_sk(tag_name)),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<Tag>).transpose()
}

pub(crate) fn list_manifests(
    state: &State,
    repo: &str,
    after_digest: Option<&str>,
    limit: usize,
) -> Result<(Vec<(Record, ChunkId)>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after_digest {
        Some(d) => (
            "repo = :r AND digest > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(manifest_sk(d))),
            ]),
        ),
        None => (
            "repo = :r AND begins_with(digest, :p)".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":p".to_owned(), AttributeValue::S("m/".to_owned())),
            ]),
        ),
    };
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get("digest") else {
            continue;
        };
        if !sk.starts_with("m/") {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Record>(&item)?);
    }
    Ok((out, more))
}

pub(crate) fn list_tags(
    state: &State,
    repo: &str,
    after_tag: Option<&str>,
    limit: usize,
) -> Result<(Vec<(Tag, ChunkId)>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after_tag {
        Some(t) => (
            "repo = :r AND tag > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(tag_sk(t))),
            ]),
        ),
        None => (
            "repo = :r".to_owned(),
            BTreeMap::from([(":r".to_owned(), AttributeValue::S(repo.to_owned()))]),
        ),
    };
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Tag>(&item)?);
    }
    Ok((out, more))
}

pub(crate) fn list_referrers(
    state: &State,
    repo: &str,
    subject: &str,
    after_digest: Option<&str>,
    limit: usize,
) -> Result<(Vec<Record>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let prefix = referrer_prefix(subject);
    let (expr, vals) = match after_digest {
        Some(d) => (
            "repo = :r AND digest > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(referrer_sk(subject, d))),
            ]),
        ),
        None => (
            "repo = :r AND begins_with(digest, :p)".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":p".to_owned(), AttributeValue::S(prefix.clone())),
            ]),
        ),
    };
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get("digest") else {
            continue;
        };
        if !sk.starts_with(&prefix) {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Record>(&item)?.0);
    }
    Ok((out, more))
}

pub(crate) fn put_manifest_bundle(
    state: &State,
    repo: &str,
    tag_name: Option<&str>,
    record: &Record,
    orphan_key: &str,
) -> Result<()> {
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let repos_id = state.tables.repos().map_err(map_table_err)?;
    let gc_id = state.tables.gc().map_err(map_table_err)?;
    let rec_bytes = encoded(record)?;
    let rec_rev = ChunkId::from_bytes(&rec_bytes);
    let m_sk = manifest_sk(&record.digest);
    let m_item = BTreeMap::from([
        ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
        ("digest".to_owned(), AttributeValue::S(m_sk.clone())),
        ("kind".to_owned(), AttributeValue::S("manifest".to_owned())),
        (
            "repo_digest".to_owned(),
            AttributeValue::S(format!("{repo}\0{m_sk}")),
        ),
        ("val".to_owned(), AttributeValue::B(rec_bytes.clone())),
        ("rev".to_owned(), AttributeValue::B(rec_rev.0.to_vec())),
    ]);
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: manifests_id,
            item: m_item,
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: repos_id,
            item: repo_marker_item_preserving(state, repo)?,
            condition: None,
        },
        TransactWriteAction::Delete {
            table_id: gc_id,
            key: gc_key(orphan_key),
            condition: None,
        },
    ];
    if let Some(tag_ref) = tag_name {
        let tags_id = state.tables.tags().map_err(map_table_err)?;
        let tag = Tag {
            digest: record.digest.clone(),
            incarnation: record.incarnation.clone(),
            name: tag_ref.to_owned(),
        };
        let tbytes = encoded(&tag)?;
        let trev = ChunkId::from_bytes(&tbytes);
        let t_item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("tag".to_owned(), AttributeValue::S(tag_sk(tag_ref))),
            ("digest".to_owned(), AttributeValue::S(tag.digest)),
            (
                "repo_tag".to_owned(),
                AttributeValue::S(format!("{repo}\0{tag_ref}")),
            ),
            ("val".to_owned(), AttributeValue::B(tbytes)),
            ("rev".to_owned(), AttributeValue::B(trev.0.to_vec())),
        ]);
        actions.push(TransactWriteAction::Put {
            table_id: tags_id,
            item: t_item,
            condition: None,
        });
    }
    if let Some(subject) = &record.subject {
        let f_sk = referrer_sk(subject, &record.digest);
        let f_item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("digest".to_owned(), AttributeValue::S(f_sk.clone())),
            ("kind".to_owned(), AttributeValue::S("referrer".to_owned())),
            (
                "repo_digest".to_owned(),
                AttributeValue::S(format!("{repo}\0{f_sk}")),
            ),
            ("val".to_owned(), AttributeValue::B(rec_bytes)),
            ("rev".to_owned(), AttributeValue::B(rec_rev.0.to_vec())),
        ]);
        actions.push(TransactWriteAction::Put {
            table_id: manifests_id,
            item: f_item,
            condition: None,
        });
    }
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn delete_tag_if_rev(
    state: &State,
    repo: &str,
    tag_name: &str,
    rev: ChunkId,
) -> Result<()> {
    let tags_id = state.tables.tags().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tags_id,
            key: tag_key(repo, &tag_sk(tag_name)),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn delete_manifest_tx(
    state: &State,
    repo: &str,
    digest: &str,
    rev: ChunkId,
    subject: Option<&str>,
) -> Result<()> {
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let mut actions = vec![TransactWriteAction::Delete {
        table_id: manifests_id,
        key: manifest_key(repo, &manifest_sk(digest)),
        condition: Some(rev_cond(rev)),
    }];
    if let Some(sub) = subject {
        actions.push(TransactWriteAction::Delete {
            table_id: manifests_id,
            key: manifest_key(repo, &referrer_sk(sub, digest)),
            condition: None,
        });
    }
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}
