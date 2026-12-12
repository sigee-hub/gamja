//! Sealed BLAKE3 binary codec for durable [`super::S3ObjectEvent`] records (`Magic::S3ObjectEvent`).
#![forbid(unsafe_code)]

use super::{ObjectCreatedKind, ObjectRemovedKind, S3EventOwner, S3ObjectEvent, S3ObjectEventKind};
use model::{
    DatasetId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

const CODEC_VERSION: u16 = 3;
const PREVIOUS_CODEC_VERSION: u16 = 2;
const LABEL: &str = "S3ObjectEvent";
const MAX_BUCKET_BYTES: usize = 256;
const MAX_KEY_BYTES: usize = 4096;
const MAX_VERSION_ID_BYTES: usize = 256;
const MAX_ETAG_BYTES: usize = 256;
pub const MAX_CONTENT_TYPE_BYTES: usize = 1024;
const MAX_PRINCIPAL_BYTES: usize = 512;

pub(super) fn event_kind_to_tag(kind: S3ObjectEventKind) -> u8 {
    match kind {
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put) => 1,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Copy) => 2,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::CompleteMultipartUpload) => 3,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete) => 4,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::DeleteMarkerCreated) => 5,
    }
}

pub(super) fn tag_to_event_kind(tag: u8) -> Result<S3ObjectEventKind> {
    match tag {
        1 => Ok(S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put)),
        2 => Ok(S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Copy)),
        3 => Ok(S3ObjectEventKind::ObjectCreated(
            ObjectCreatedKind::CompleteMultipartUpload,
        )),
        4 => Ok(S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete)),
        5 => Ok(S3ObjectEventKind::ObjectRemoved(
            ObjectRemovedKind::DeleteMarkerCreated,
        )),
        _ => Err(Error::corruption("invalid S3ObjectEvent kind tag")),
    }
}

fn write_opt_str(
    w: &mut BinaryWriter,
    value: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<()> {
    match value {
        None => w.write_u8(0),
        Some(s) => {
            w.write_u8(1);
            w.write_str_u16(s, max_len, field, Endian::Big)?;
        }
    }
    Ok(())
}

fn read_opt_str(
    r: &mut BinaryReader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(
            r.read_str_u16(max_len, field, Endian::Big)?.to_owned(),
        )),
        _ => Err(Error::corruption("invalid S3ObjectEvent option tag")),
    }
}

/// Encode the event owner in durable event and approval records.
pub fn write_owner(w: &mut BinaryWriter, owner: &S3EventOwner) -> Result<()> {
    match owner {
        S3EventOwner::Unverified => w.write_u8(0),
        S3EventOwner::Verified {
            namespace,
            bucket_generation,
        } => {
            crate::authz::validate_namespace(namespace)?;
            w.write_u8(1);
            w.write_str_u16(
                namespace,
                MAX_PRINCIPAL_BYTES,
                "owner namespace",
                Endian::Big,
            )?;
            w.write_str_u16(
                bucket_generation,
                MAX_BUCKET_BYTES,
                "owner generation",
                Endian::Big,
            )?;
        }
    }
    Ok(())
}

/// Decode the event owner from a durable event or approval record.
pub fn read_owner(r: &mut BinaryReader<'_>) -> Result<S3EventOwner> {
    match r.read_u8()? {
        0 => Ok(S3EventOwner::Unverified),
        1 => {
            let namespace = r.read_str_u16(MAX_PRINCIPAL_BYTES, "owner namespace", Endian::Big)?;
            crate::authz::validate_namespace(namespace)
                .map_err(|_| Error::corruption("invalid event owner namespace"))?;
            let bucket_generation =
                r.read_str_u16(MAX_BUCKET_BYTES, "owner generation", Endian::Big)?;
            Ok(S3EventOwner::Verified {
                namespace: namespace.to_owned(),
                bucket_generation: bucket_generation.to_owned(),
            })
        }
        _ => Err(Error::corruption("invalid S3 event owner tag")),
    }
}

pub const MAX_ENCODED_OWNER_BYTES: usize = 5 + MAX_PRINCIPAL_BYTES + MAX_BUCKET_BYTES;

/// Encode [`S3ObjectEvent`] into a BLAKE3-sealed `GJS3EV01` binary frame.
pub fn encode_s3_object_event(event: &S3ObjectEvent) -> Result<Vec<u8>> {
    if event.bucket.is_empty() || event.bucket.len() > MAX_BUCKET_BYTES {
        return Err(Error::InvalidArgument(
            "invalid S3ObjectEvent bucket".into(),
        ));
    }
    if event.key.is_empty() || event.key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("invalid S3ObjectEvent key".into()));
    }
    let hint = 64 + event.bucket.len() + event.key.len() + event.principal.len();
    seal_versioned_frame(
        Magic::S3ObjectEvent.as_bytes(),
        CODEC_VERSION,
        Endian::Big,
        hint,
        |w| {
            w.write_u64(event.seq, Endian::Big);
            w.write_u64(event.dataset.0, Endian::Big);
            w.write_str_u16(&event.bucket, MAX_BUCKET_BYTES, "bucket", Endian::Big)?;
            w.write_str_u16(&event.key, MAX_KEY_BYTES, "key", Endian::Big)?;
            write_opt_str(
                w,
                event.version_id.as_deref(),
                MAX_VERSION_ID_BYTES,
                "version_id",
            )?;
            write_opt_str(w, event.etag.as_deref(), MAX_ETAG_BYTES, "etag")?;
            write_opt_str(
                w,
                event.content_type.as_deref(),
                MAX_CONTENT_TYPE_BYTES,
                "content_type",
            )?;
            w.write_u64(event.size, Endian::Big);
            w.write_u8(event_kind_to_tag(event.event));
            w.write_str_u16(
                &event.principal,
                MAX_PRINCIPAL_BYTES,
                "principal",
                Endian::Big,
            )?;
            w.write_u64(event.at_ms, Endian::Big);
            write_owner(w, &event.owner)?;
            Ok(())
        },
    )
}

/// Decode a BLAKE3-sealed `GJS3EV01` binary frame into an [`S3ObjectEvent`].
pub fn decode_s3_object_event(raw: &[u8]) -> Result<S3ObjectEvent> {
    let version = if raw
        .get(Magic::S3ObjectEvent.as_bytes().len()..)
        .is_some_and(|rest| rest.starts_with(&PREVIOUS_CODEC_VERSION.to_be_bytes()))
    {
        PREVIOUS_CODEC_VERSION
    } else {
        CODEC_VERSION
    };
    let mut r = open_sealed_frame(
        raw,
        Magic::S3ObjectEvent.as_bytes(),
        version,
        Endian::Big,
        LABEL,
    )?;
    let seq = r.read_u64(Endian::Big)?;
    let dataset = DatasetId(r.read_u64(Endian::Big)?);
    let bucket = r.read_str_u16(MAX_BUCKET_BYTES, "bucket", Endian::Big)?;
    if bucket.is_empty() {
        return Err(Error::corruption("empty S3ObjectEvent bucket"));
    }
    let key = r.read_str_u16(MAX_KEY_BYTES, "key", Endian::Big)?;
    if key.is_empty() {
        return Err(Error::corruption("empty S3ObjectEvent key"));
    }
    let version_id = read_opt_str(&mut r, MAX_VERSION_ID_BYTES, "version_id")?;
    let etag = read_opt_str(&mut r, MAX_ETAG_BYTES, "etag")?;
    let content_type = read_opt_str(&mut r, MAX_CONTENT_TYPE_BYTES, "content_type")?;
    let size = r.read_u64(Endian::Big)?;
    let event = tag_to_event_kind(r.read_u8()?)?;
    let principal = r.read_str_u16(MAX_PRINCIPAL_BYTES, "principal", Endian::Big)?;
    let at_ms = r.read_u64(Endian::Big)?;
    let owner = if version == CODEC_VERSION {
        read_owner(&mut r)?
    } else {
        S3EventOwner::Unverified
    };
    r.finish()?;
    Ok(S3ObjectEvent {
        seq,
        dataset,
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        version_id,
        etag,
        content_type,
        size,
        event,
        principal: principal.to_owned(),
        owner,
        at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn s3_object_event_satisfies_sealed_binary_codec_contract() {
        let samples = [
            S3ObjectEvent {
                seq: 1,
                dataset: DatasetId(7),
                bucket: "photos".into(),
                key: "in/cat.jpg".into(),
                version_id: None,
                etag: Some("d41d8cd98f00b204e9800998ecf8427e".into()),
                content_type: None,
                size: 12_345,
                event: S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put),
                owner: S3EventOwner::Verified {
                    namespace: "example-tenant".to_owned(),
                    bucket_generation: "12:1:7".to_owned(),
                },
                principal: "static:AKIA0000000000000001".into(),
                at_ms: 1_700_000_000_123,
            },
            S3ObjectEvent {
                seq: 2,
                dataset: DatasetId(7),
                bucket: "archive".into(),
                key: "reports/2026/q4.pdf".into(),
                version_id: Some("v-42".into()),
                etag: None,
                content_type: None,
                size: 0,
                event: S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete),
                owner: S3EventOwner::Unverified,
                principal: "gamja:s3".into(),
                at_ms: 1_700_000_001_000,
            },
            S3ObjectEvent {
                seq: u64::MAX,
                dataset: DatasetId(7),
                bucket: "ml-bucket".into(),
                key: "nested/multi/part.bin".into(),
                version_id: Some("v-99".into()),
                etag: Some("abc123-4".into()),
                content_type: None,
                size: 5_000_000,
                event: S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::CompleteMultipartUpload),
                owner: S3EventOwner::Unverified,
                principal: "arn:gamja:iam::team-a:role/uploader".into(),
                at_ms: 1_700_000_002_000,
            },
            S3ObjectEvent {
                seq: 4,
                dataset: DatasetId(7),
                bucket: "copy-bucket".into(),
                key: "dst/item.txt".into(),
                version_id: None,
                etag: Some("deadbeef".into()),
                content_type: None,
                size: 77,
                event: S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Copy),
                owner: S3EventOwner::Unverified,
                principal: "gamja:s3".into(),
                at_ms: 1_700_000_003_000,
            },
            S3ObjectEvent {
                seq: 5,
                dataset: DatasetId(7),
                bucket: "versioned".into(),
                key: "gone.txt".into(),
                version_id: Some("dm-1".into()),
                etag: None,
                content_type: None,
                size: 0,
                event: S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::DeleteMarkerCreated),
                owner: S3EventOwner::Unverified,
                principal: "gamja:s3".into(),
                at_ms: 1_700_000_004_000,
            },
        ];

        for sample in &samples {
            assert_sealed_codec_contract(
                sample,
                Magic::S3ObjectEvent,
                encode_s3_object_event,
                decode_s3_object_event,
            );
        }
        assert_rejects_legacy_json(decode_s3_object_event);
    }
}
