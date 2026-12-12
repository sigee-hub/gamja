use super::*;
use crate::engine::{hash::append_hash_page, list::append_list_page, storage::preflight_item};
use bytes::Bytes;
use contracts::table::MAX_ITEM_BYTES;

const NEAR_LIMIT: usize = MAX_ITEM_BYTES - 1024;

fn string_meta(val: Option<Vec<u8>>) -> KeyMeta {
    KeyMeta {
        kind: KeyType::String,
        version: 7,
        rev: 11,
        incarnation: 42,
        exp_ms: Some(12345),
        val,
        head: 0,
        tail: 0,
        len: 0,
    }
}

#[test]
fn string_row_reuses_one_payload_allocation_across_write_and_read() {
    let mut meta = string_meta(Some(vec![0xff; NEAR_LIMIT]));
    let allocation = meta.val.as_ref().unwrap().as_ptr();
    let item = meta_item("key".into(), &mut meta);
    preflight_item(&item).unwrap();
    assert!(meta.val.is_none());
    assert_eq!((meta.version, meta.rev, meta.incarnation), (7, 11, 42));
    let AttributeValue::B(stored) = &item[ATTR_VAL] else {
        panic!("missing binary value")
    };
    assert_eq!(stored.as_ptr(), allocation);
    let parsed = parse_meta(item).unwrap();
    assert_eq!(parsed.exp_ms, meta.exp_ms);
    let reply = Bytes::from(parsed.val.unwrap());
    assert_eq!(reply.as_ptr(), allocation);
    assert_eq!(reply.len(), NEAR_LIMIT);
}

#[test]
fn missing_empty_invalid_and_oversize_values_remain_distinct() {
    for value in [None, Some(Vec::new())] {
        let mut meta = string_meta(value.clone());
        assert_eq!(
            parse_meta(meta_item("key".into(), &mut meta)).unwrap().val,
            value
        );
    }
    let mut item = meta_item(
        "key".into(),
        &mut string_meta(Some(vec![0; MAX_ITEM_BYTES])),
    );
    assert!(preflight_item(&item).is_err());
    item.insert(ATTR_VAL.into(), AttributeValue::S("wrong".into()));
    assert!(parse_meta(item).is_err());
}

#[test]
fn hash_and_list_rows_preserve_exact_binary_attributes() {
    for sk in [hash_sk(7, &[0, 255]).unwrap(), list_sk(7, i64::MIN)] {
        for val in [vec![], vec![0, 255, 128]] {
            let expected = Item::from([
                ("pk".into(), AttributeValue::S("partition".into())),
                ("sk".into(), AttributeValue::S(sk.clone())),
                ("val".into(), AttributeValue::B(val.clone())),
            ]);
            assert_eq!(binary_item("partition", sk.clone(), val), expected);
        }
    }
}

#[test]
fn binary_rows_respect_item_size_preflight() {
    for sk in [hash_sk(7, b"").unwrap(), list_sk(7, i64::MAX)] {
        assert!(preflight_item(&binary_item("p", sk.clone(), vec![0; NEAR_LIMIT])).is_ok());
        assert!(preflight_item(&binary_item("p", sk, vec![0; MAX_ITEM_BYTES])).is_err());
    }
}

#[test]
fn paged_replies_retain_every_payload_allocation_in_order() {
    let prefix = hash_prefix(7);
    let mut hash_budget = crate::engine::ReplyBudget::new(
        crate::resp::MAX_FRAME_BYTES,
        crate::resp::RespVersion::Resp2,
    );
    let mut list_budget = hash_budget;
    let mut pairs = Vec::new();
    let mut list = Vec::new();
    let mut allocations = Vec::new();
    for page in 0..3u8 {
        let hash_value = vec![page; NEAR_LIMIT];
        let list_value = vec![page; NEAR_LIMIT];
        allocations.push((hash_value.as_ptr(), list_value.as_ptr()));
        append_hash_page(
            &mut pairs,
            vec![binary_item("p", hash_sk(7, &[page]).unwrap(), hash_value)],
            &prefix,
            &mut hash_budget,
        )
        .unwrap();
        append_list_page(
            &mut list,
            vec![binary_item("p", list_sk(7, page.into()), list_value)],
            &mut list_budget,
        )
        .unwrap();
    }
    assert_eq!(pairs.len(), allocations.len());
    assert_eq!(list.len(), allocations.len());
    // Measure backing storage directly, excluding field decoding and container growth.
    let mut reused_bytes = 0;
    for (i, (hash_ptr, list_ptr)) in allocations.into_iter().enumerate() {
        let (RespValue::BulkString(field), RespValue::BulkString(value)) = &pairs[i] else {
            panic!("expected hash pair")
        };
        let RespValue::BulkString(element) = &list[i] else {
            panic!("expected list element")
        };
        assert_eq!(field.as_ref(), &[i as u8]);
        if value.as_ptr() == hash_ptr {
            reused_bytes += value.len();
        }
        if element.as_ptr() == list_ptr {
            reused_bytes += element.len();
        }
    }
    assert_eq!(reused_bytes, 6 * NEAR_LIMIT);
}

#[test]
fn malformed_rows_skip_missing_values_and_reject_invalid_hash_fields() {
    let prefix = hash_prefix(7);
    let mut hash_budget = crate::engine::ReplyBudget::new(
        crate::resp::MAX_FRAME_BYTES,
        crate::resp::RespVersion::Resp2,
    );
    let mut list_budget = hash_budget;
    let mut pairs = Vec::new();
    let mut list = Vec::new();
    append_hash_page(&mut pairs, vec![Item::new()], &prefix, &mut hash_budget).unwrap();
    append_list_page(&mut list, vec![Item::new()], &mut list_budget).unwrap();
    assert!(list.is_empty() && pairs.is_empty());
    assert!(
        append_hash_page(
            &mut pairs,
            vec![binary_item("p", format!("{prefix}!"), vec![1])],
            &prefix,
            &mut hash_budget
        )
        .is_err()
    );
}
