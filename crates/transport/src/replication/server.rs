//! Multiplexed Hyper server handlers for `/v1/repl/quorum/*`.

use super::wire as repl_wire;
use crate::{
    server::{
        ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error,
        routes::ReplicationRoute, work,
    },
    wire::{self, Decoder},
};
use contracts::replication::QuorumReplica;
use hyper::Response;
use model::{Error, Result, io::Class};
use std::sync::Arc;

fn require_quorum(state: &ServerState) -> Result<Arc<dyn QuorumReplica>> {
    state.services.replication.quorum.clone().ok_or_else(|| {
        Error::InvalidArgument("replication listener does not serve Tier 1 quorum".into())
    })
}

pub(crate) async fn handle(
    route: ReplicationRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    match route {
        ReplicationRoute::Replicate => match require_quorum(state) {
            Ok(quorum) => replicate_batch(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::Fence => match require_quorum(state) {
            Ok(quorum) => read_fence(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::Fetch => match require_quorum(state) {
            Ok(quorum) => fetch_log(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::Vote => match require_quorum(state) {
            Ok(quorum) => request_vote(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::Supersede => match require_quorum(state) {
            Ok(quorum) => supersede_descriptors(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::Stamp => match require_quorum(state) {
            Ok(quorum) => stamp_descriptor_format(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
    }
}

async fn replicate_batch(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let max_stream_bytes = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        state,
        Class::Control,
        repl_wire::REPLICATE_ENVELOPE_OVERHEAD,
        move |input| {
            let mut header = [0u8; repl_wire::REQUEST_HEADER_BYTES];
            input.read_exact(&mut header)?;
            repl_wire::verify_request_header(&header, repl_wire::CMD_REPLICATE_BATCH)?;
            let mut leases = Vec::new();
            let batch = repl_wire::read_batch_body(
                input,
                max_stream_bytes,
                memory_reserve.as_ref(),
                &mut leases,
            )?;
            let mut trailing = [0u8; 1];
            if input.read(&mut trailing)? != 0 {
                return Err(Error::InvalidArgument(
                    "trailing bytes in ReplicateBatch".into(),
                ));
            }
            let reply = quorum.replicate_batch(&batch)?;
            drop(batch);
            drop(leases);
            repl_wire::encode_replicate_reply(reply)
        },
    )
    .await
}

async fn read_fence(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_READ_FENCE {
            return Err(Error::InvalidArgument("invalid ReadFence command".into()));
        }
        let req = repl_wire::decode_read_fence_request(&mut d)?;
        d.finish()?;
        let reply = quorum.read_fence(req)?;
        repl_wire::encode_read_fence_reply(reply)
    })
    .await
}

async fn request_vote(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_REQUEST_VOTE {
            return Err(Error::InvalidArgument("invalid RequestVote command".into()));
        }
        let req = repl_wire::decode_vote_request(&mut d)?;
        d.finish()?;
        let reply = quorum.request_vote(req)?;
        repl_wire::encode_vote_reply(reply)
    })
    .await
}

async fn supersede_descriptors(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_SUPERSEDE_DESCRIPTORS {
            return Err(Error::InvalidArgument(
                "invalid SupersedeDescriptors command".into(),
            ));
        }
        let req = repl_wire::decode_supersede_request(&mut d)?;
        d.finish()?;
        let reply = quorum.supersede_descriptors(&req)?;
        repl_wire::encode_supersede_reply(&reply)
    })
    .await
}

async fn stamp_descriptor_format(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_STAMP_DESCRIPTOR_FORMAT {
            return Err(Error::InvalidArgument(
                "invalid StampDescriptorFormat command".into(),
            ));
        }
        let req = repl_wire::decode_stamp_request(&mut d)?;
        d.finish()?;
        let reply = quorum.stamp_descriptor_format(req)?;
        repl_wire::encode_stamp_reply(reply)
    })
    .await
}

async fn fetch_log(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let mut permit = match work::admit_class(state, Class::Control, 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(error) => return reply_error(error),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => return reply_error(error),
    };
    let req = match (|| {
        let (cmd, mut d) = Decoder::request(&bytes)?;
        if cmd != repl_wire::CMD_FETCH_LOG {
            return Err(Error::InvalidArgument("invalid FetchLog command".into()));
        }
        let req = repl_wire::decode_fetch_log_request(&mut d)?;
        d.finish()?;
        Ok(req)
    })() {
        Ok(req) => req,
        Err(error) => return reply_error(error),
    };
    let max_stream_bytes = state.config.max_stream_bytes;
    let reply = match tokio::task::spawn_blocking(move || quorum.fetch_log(req)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => return reply_error(error),
        Err(_) => {
            return reply_error(Error::backend_message("FetchLog RPC worker failed"));
        }
    };
    let (wire_len, payload_bytes) = match repl_wire::fetch_log_reply_wire_len(&reply) {
        Ok(sizes) => sizes,
        Err(error) => return reply_error(error),
    };
    if payload_bytes > max_stream_bytes {
        return reply_error(Error::ResourceExhausted(
            "FetchLog reply exceeds RPC server stream limit".into(),
        ));
    }
    let charge = (wire_len as usize).min(repl_wire::MAX_FETCH_LOG_WIRE_BYTES as usize);
    if let Err(error) = permit.extend(state, charge) {
        return reply_error(error);
    }
    work::stream(permit, wire_len, move |output| {
        repl_wire::write_fetch_log_reply(&reply, output)
    })
}
