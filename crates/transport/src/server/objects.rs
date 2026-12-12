use super::{
    ResponseBody, ServerState, dispatch::RpcRequest, limits, limits::InboundBody, reply_error,
    response, work,
};
use crate::wire::{self, Decoder, Encoder};
use contracts::{ObjectService, shard::ReadRequest};
use hyper::{HeaderMap, Response};
use model::{Error, ObjectVersion, Result, io::Class};
use std::{num::NonZeroU64, sync::Arc};

pub(super) fn check_epoch(headers: &HeaderMap, expected: NonZeroU64) -> Result<()> {
    let mut epochs = headers.get_all(contracts::headers::OWNER_EPOCH).iter();
    let value = epochs
        .next()
        .ok_or(Error::InvalidArgument("missing object owner epoch".into()))?;
    if epochs.next().is_some() || !value.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidArgument("invalid object owner epoch".into()));
    }
    let epoch = value
        .to_str()
        .ok()
        .and_then(|text| text.parse::<NonZeroU64>().ok())
        .ok_or(Error::InvalidArgument("invalid object owner epoch".into()))?;
    if epoch != expected {
        return Err(Error::Conflict("object owner epoch differs".into()));
    }
    Ok(())
}

pub(super) fn activation(body: &InboundBody, digest: Option<[u8; 32]>) -> Response<ResponseBody> {
    if !body.is_end_stream() {
        return reply_error(Error::InvalidArgument(
            "object activation probe requires an empty body".into(),
        ));
    }
    let mut reply = Encoder::response();
    reply.u8(u8::from(digest.is_some()));
    if let Some(digest) = digest {
        reply.fixed(&digest);
    }
    match reply.finish() {
        Ok(bytes) => response(200, bytes),
        Err(error) => reply_error(error),
    }
}

fn publication_kind(
    headers: &hyper::HeaderMap,
) -> Result<Option<contracts::s3_events::ObjectCreatedKind>> {
    let mut values = headers
        .get_all(contracts::headers::S3_PUBLICATION_KIND)
        .iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument(
            "duplicate S3 publication kind".into(),
        ));
    }
    let raw = value
        .to_str()
        .map_err(|_| Error::InvalidArgument("invalid S3 publication kind".into()))?;
    contracts::s3_events::ObjectCreatedKind::from_wire_name(raw).map(Some)
}

pub(super) fn publication_owner(
    request: &RpcRequest,
) -> Result<contracts::s3_events::S3EventOwner> {
    use contracts::s3_events::S3EventOwner;
    let mut values = request
        .headers()
        .get_all(contracts::headers::S3_PUBLICATION_OWNER)
        .iter();
    let Some(value) = values.next() else {
        return Ok(S3EventOwner::Unverified);
    };
    if !request
        .peer()
        .is_some_and(|peer| peer.principal.role == pki::PeerRole::GatewayS3)
    {
        return Err(Error::Unauthorized);
    }
    let invalid = || Error::InvalidArgument("invalid S3 publication owner".into());
    if values.next().is_some() {
        return Err(invalid());
    }
    let (namespace, generation) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(':'))
        .ok_or_else(invalid)?;
    contracts::authz::validate_namespace(namespace)?;
    let mut fields = generation.split(':');
    if !(0..3).all(|_| {
        fields
            .next()
            .is_some_and(|field| field.parse::<u64>().is_ok())
    }) || fields.next().is_some()
    {
        return Err(invalid());
    }
    Ok(S3EventOwner::Verified {
        namespace: namespace.to_owned(),
        bucket_generation: generation.to_owned(),
    })
}

pub(super) async fn call(
    request: RpcRequest,
    service: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: contracts::s3_events::S3EventOwner,
) -> Response<ResponseBody> {
    let principal = match super::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let kind = match publication_kind(request.headers()) {
        Ok(kind) => kind,
        Err(error) => return reply_error(error),
    };
    work::message_class(request.into_body(), state, Class::S3, move |bytes| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            contracts::s3_events::with_publication_owner(owner, || {
                contracts::s3_events::with_publication_kind(kind, || {
                    dispatch(service.as_ref(), bytes)
                })
            })
        })
    })
    .await
}

pub(super) async fn clone_op(
    request: RpcRequest,
    service: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: contracts::s3_events::S3EventOwner,
) -> Response<ResponseBody> {
    let principal = match super::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    work::message_class(request.into_body(), state, Class::S3, move |bytes| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            contracts::s3_events::with_publication_owner(owner, || {
                dispatch_clone(service.as_ref(), bytes)
            })
        })
    })
    .await
}

fn dispatch_clone(service: &dyn ObjectService, bytes: &[u8]) -> Result<Vec<u8>> {
    let (command, mut d) = Decoder::request(bytes)?;
    if command != wire::CLONE_OBJECT {
        return Err(Error::InvalidArgument(
            "invalid object clone command".into(),
        ));
    }
    let mut result = Encoder::response();
    match d.u8()? {
        0 => {
            d.finish()?;
            if let Some(cloning) = service.cloning() {
                result.u8(1);
                result.fixed(&cloning.domain_id());
                result.u64(cloning.max_bytes());
            } else {
                result.u8(0);
            }
        }
        1 => {
            let domain: [u8; 16] = model::binary::read_bytes(d.take(16)?)?;
            let source = d.publication_result()?;
            let target = d.string()?;
            let condition = d.condition()?;
            let metadata = d.metadata()?;
            d.finish()?;
            let cloned = service
                .cloning()
                .ok_or(Error::InvalidArgument(
                    "owner has no object cloning capability".into(),
                ))?
                .clone_object(domain, &source, &target, condition, &metadata)?;
            result.publication_result(&cloned)?;
        }
        2 => {
            let domain: [u8; 16] = model::binary::read_bytes(d.take(16)?)?;
            let count = usize::from(d.u16()?);
            if count == 0 || count > 10_000 {
                return Err(Error::InvalidArgument(
                    "invalid compose source count".into(),
                ));
            }
            let mut sources = Vec::with_capacity(count);
            for _ in 0..count {
                sources.push(d.publication_result()?);
            }
            let target = d.string()?;
            let condition = d.condition()?;
            let metadata = d.metadata()?;
            d.finish()?;
            let composed = service
                .cloning()
                .ok_or(Error::InvalidArgument(
                    "owner has no object cloning capability".into(),
                ))?
                .compose_objects(domain, &sources, &target, condition, &metadata)?;
            result.publication_result(&composed)?;
        }
        3 => {
            let req = d.publication_request()?;
            let domain: [u8; 16] = model::binary::read_bytes(d.take(16)?)?;
            let count = usize::from(d.u16()?);
            if count == 0 || count > 10_000 {
                return Err(Error::InvalidArgument(
                    "invalid compose source count".into(),
                ));
            }
            let mut sources = Vec::with_capacity(count);
            for _ in 0..count {
                sources.push(d.publication_result()?);
            }
            d.finish()?;
            let published = service
                .publication()
                .ok_or(Error::InvalidArgument(
                    "owner has no durable publication capability".into(),
                ))?
                .put_composed_once(&req, domain, &sources)?;
            result.publication_result(&published)?;
        }
        _ => {
            return Err(Error::InvalidArgument(
                "unknown object clone sub-operation".into(),
            ));
        }
    }
    result.finish()
}

fn dispatch(service: &dyn ObjectService, bytes: &[u8]) -> Result<Vec<u8>> {
    let (command, mut d) = Decoder::request(bytes)?;
    let mut result = Encoder::response();
    match command {
        wire::HEAD => {
            let (dataset, key) = (d.dataset()?, d.string()?);
            d.finish()?;
            result.publication_result(&service.head_object(dataset, &key)?)?;
        }
        wire::DELETE => {
            let (dataset, key, condition) = (d.dataset()?, d.string()?, d.condition()?);
            d.finish()?;
            service.delete_object(dataset, &key, condition)?;
        }
        wire::RENAME => {
            let (dataset, source, target) = (d.dataset()?, d.string()?, d.string()?);
            d.finish()?;
            service.rename_object(dataset, &source, &target)?;
        }
        wire::LIST => {
            let (dataset, prefix, after, limit) = (
                d.dataset()?,
                d.string()?,
                d.optional_string()?,
                usize::from(d.u16()?),
            );
            d.finish()?;
            if !(1..=contracts::MAX_OBJECT_BATCH).contains(&limit) {
                return Err(Error::InvalidArgument("invalid object list limit".into()));
            }
            let maximum = limit.min(wire::MAX_WIRE_OBJECT_BATCH);
            let page = service.list_objects(dataset, &prefix, after.as_deref(), maximum)?;
            if page.objects.len() > maximum {
                return Err(Error::Corruption(
                    "backend object batch exceeds contract".into(),
                ));
            }
            result.u16(model::binary::checked_u16_len(
                page.objects.len(),
                "object list page count",
            )?);
            for object in page.objects {
                result.publication_result(&object)?;
            }
            result.optional_string(page.next_cursor.as_deref())?;
        }
        wire::LOOKUP_PUBLICATION => {
            let request = d.publication_request()?;
            d.finish()?;
            let object = service
                .publication()
                .ok_or(Error::InvalidArgument(
                    "owner has no durable publication capability".into(),
                ))?
                .lookup_publication(&request)?;
            result.u8(u8::from(object.is_some()));
            if let Some(object) = object {
                result.publication_result(&object)?;
            }
        }
        _ => return Err(Error::InvalidArgument("unknown object command".into())),
    }
    result.finish()
}

pub(super) async fn write(
    request: RpcRequest,
    service: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: contracts::s3_events::S3EventOwner,
) -> Response<ResponseBody> {
    let principal = match super::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let kind = match publication_kind(request.headers()) {
        Ok(kind) => kind,
        Err(error) => return reply_error(error),
    };
    let max_stream_bytes = state.config.max_stream_bytes;
    work::upload_class(
        request.into_body(),
        state,
        Class::S3,
        4 + wire::MAX_OBJECT_WRITE_HEADER,
        move |input| {
            contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
                contracts::s3_events::with_publication_owner(owner, || {
                    contracts::s3_events::with_publication_kind(kind, || {
                        let mut header = [0; 4];
                        input.read_exact(&mut header)?;
                        let length = u32::from_le_bytes(header) as usize;
                        if length > wire::MAX_OBJECT_WRITE_HEADER {
                            return Err(Error::InvalidArgument(
                                "oversized object RPC header".into(),
                            ));
                        }
                        let mut header = vec![0; length];
                        input.read_exact(&mut header)?;
                        let (command, mut d) = Decoder::request(&header)?;
                        let mut input = wire::input::BoundedInput::new(input, max_stream_bytes);
                        let object = match command {
                            wire::WRITE_OBJECT => {
                                let (dataset, key, condition, metadata) =
                                    (d.dataset()?, d.string()?, d.condition()?, d.metadata()?);
                                d.finish()?;
                                service
                                    .put_object(dataset, &key, &mut input, condition, &metadata)?
                            }
                            wire::WRITE_OBJECT_ONCE => {
                                let request = d.publication_request()?;
                                d.finish()?;
                                service
                                    .publication()
                                    .ok_or(Error::InvalidArgument(
                                        "owner has no durable publication capability".into(),
                                    ))?
                                    .put_object_once(&request, &mut input)?
                            }
                            _ => {
                                return Err(Error::InvalidArgument(
                                    "unknown object write command".into(),
                                ));
                            }
                        };
                        let mut result = Encoder::response();
                        result.publication_result(object.info())?;
                        result.finish()
                    })
                })
            })
        },
    )
    .await
}

pub(super) async fn read(
    request: RpcRequest,
    service: Arc<dyn ObjectService>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = match super::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let permit = match work::admit_class(state, Class::S3, wire::MAX_MESSAGE).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(e) => return reply_error(e),
    };
    let parsed = (|| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if command != wire::RANGE {
            return Err(Error::InvalidArgument(
                "invalid object range command".into(),
            ));
        }
        let (dataset, key) = (d.dataset()?, d.string()?);
        let version = ObjectVersion(model::binary::read_bytes(d.take(32)?)?);
        let (offset, length) = (d.u64()?, d.u64()?);
        if length > state.config.max_stream_bytes || offset.checked_add(length).is_none() {
            return Err(Error::InvalidArgument("invalid object range".into()));
        }
        d.finish()?;
        Ok((dataset, key, version, offset, length))
    })();
    let (dataset, key, version, offset, length) = match parsed {
        Ok(range) => range,
        Err(e) => return reply_error(e),
    };
    work::stream(permit, length, move |output| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            let reply = contracts::shard::read(
                &service,
                ReadRequest {
                    dataset,
                    key: &key,
                    expected_version: Some(version),
                },
            )?;
            if offset + length > reply.object.size {
                return Err(Error::InvalidArgument(
                    "object range exceeds its version".into(),
                ));
            }
            reply.body.copy(offset, length, output)
        })
    })
}

#[cfg(test)]
mod publication_owner_tests {
    use super::publication_owner;
    use crate::server::{PeerConnection, dispatch::RpcRequest, limits::InboundBody};
    use contracts::s3_events::S3EventOwner;
    use hyper::HeaderMap;
    use pki::{PeerPrincipal, PeerRole};
    use std::sync::Arc;

    fn peer(role: PeerRole) -> Arc<PeerConnection> {
        Arc::new(PeerConnection {
            fingerprint: [0x11; 16],
            principal: PeerPrincipal {
                role,
                node_id: "node-1".into(),
                fingerprint: [0x11; 16],
            },
        })
    }

    fn req_with_owner(role: Option<PeerRole>, owner_header: Option<&str>) -> RpcRequest {
        let mut headers = HeaderMap::new();
        if let Some(val) = owner_header {
            headers.insert(
                contracts::headers::S3_PUBLICATION_OWNER,
                val.parse().unwrap(),
            );
        }
        RpcRequest {
            path: "/v1/objects/write".into(),
            headers,
            peer: role.map(peer),
            remote_addr: None,
            body: InboundBody::Inline(None),
        }
    }

    #[test]
    fn non_gw_s3_roles_carrying_owner_header_are_rejected_with_unauthorized() {
        let owner = "tenant-a:7:4:3";
        for role in [
            None,
            Some(PeerRole::Console),
            Some(PeerRole::Agent),
            Some(PeerRole::Controller),
            Some(PeerRole::GatewayNfs),
        ] {
            let err = publication_owner(&req_with_owner(role, Some(owner))).unwrap_err();
            assert!(
                matches!(err, model::Error::Unauthorized),
                "role {role:?} carrying owner header must fail with Unauthorized, got {err:?}"
            );
        }
        assert_eq!(
            publication_owner(&req_with_owner(Some(PeerRole::GatewayS3), Some(owner))).unwrap(),
            S3EventOwner::Verified {
                namespace: "tenant-a".to_owned(),
                bucket_generation: "7:4:3".to_owned(),
            }
        );
        assert_eq!(
            publication_owner(&req_with_owner(Some(PeerRole::Console), None)).unwrap(),
            S3EventOwner::Unverified
        );
    }
}
