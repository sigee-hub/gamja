//! Single-authority `TablePort` DDB command engine and session state.

pub mod hash;
pub mod key_scan;
pub mod list;
pub mod schema;
pub mod set;
pub(crate) mod storage;
pub mod string;
pub mod zset;

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use contracts::table::{TableId, TablePort};
use model::cache::ShardedCache;
use model::time::Clock;

use crate::auth::AuthVerifier;
use crate::resp::{
    MAX_FRAME_BYTES, RespValue, RespVersion, encoded_len,
    encoder::{aggregate_header_len, map_header_len},
};

/// Bytes still available after the elements, excluding the variable-width
/// outer header. Recheck that header at each append, including digit changes.
#[derive(Clone, Copy)]
struct ReplyBudget {
    remaining: usize,
    version: RespVersion,
}

impl ReplyBudget {
    fn new(limit: usize, version: RespVersion) -> Self {
        Self {
            remaining: limit,
            version,
        }
    }

    fn exceeded() -> RespValue {
        RespValue::error("ERR collection exceeds response frame limit")
    }

    fn page_limit(&self, max: usize) -> usize {
        // TablePort limits rows, not bytes. One row is the smallest probe.
        (self.remaining / contracts::table::MAX_ITEM_BYTES).clamp(1, max)
    }

    fn next_batch<'a, T>(&self, rest: &mut &'a [T]) -> Option<&'a [T]> {
        if rest.is_empty() {
            return None;
        }
        let count = rest
            .len()
            .min(self.page_limit(contracts::table::MAX_BATCH_GET_ITEMS));
        rest.split_off(..count)
    }

    fn charge(&mut self, header: usize, values: &[RespValue]) -> Result<(), RespValue> {
        self.remaining = values
            .iter()
            .try_fold(self.remaining, |left, value| {
                left.checked_sub(encoded_len(value, self.version))
            })
            .filter(|left| *left >= header)
            .ok_or_else(Self::exceeded)?;
        Ok(())
    }

    /// Remember the first output slot even for misses. Only the current
    /// bounded batch needs scratch values, and duplicates share Bytes.
    fn multi_get(
        mut self,
        engine: &KvEngine,
        mut rest: &[Bytes],
        key: impl Fn(&Bytes) -> Result<(String, contracts::table::TableKey), RespValue>,
        decode: impl Fn(contracts::table::Item) -> Option<(String, Bytes)>,
    ) -> RespValue {
        use std::collections::{HashMap, hash_map::Entry};
        let mut first = HashMap::new();
        let mut out: Vec<RespValue> = Vec::new();
        if let Err(e) = self.charge(aggregate_header_len(rest.len()), &[]) {
            return e;
        }
        while let Some(chunk) = self.next_batch(&mut rest) {
            let mut keys = Vec::new();
            let mut ids = Vec::new();
            for (offset, raw) in chunk.iter().enumerate() {
                if let Entry::Vacant(slot) = first.entry(raw) {
                    let (id, lookup) = match key(raw) {
                        Ok(pair) => pair,
                        Err(e) => return e,
                    };
                    slot.insert(out.len() + offset);
                    ids.push(id);
                    keys.push(lookup);
                }
            }
            let mut values = HashMap::new();
            if !keys.is_empty() {
                let rows = match engine.batch_get_chunked(&keys) {
                    Ok(rows) => rows,
                    Err(e) => return e,
                };
                values.extend(rows.into_iter().filter_map(&decode));
            }
            let mut ids = ids.into_iter();
            for raw in chunk {
                let value = match out.get(first[raw]) {
                    Some(previous) => previous.clone(),
                    None => ids
                        .next()
                        .and_then(|id| values.remove(&id))
                        .map_or(RespValue::Null, RespValue::BulkString),
                };
                if let Err(e) = self.push(&mut out, value) {
                    return e;
                }
            }
        }
        RespValue::Array(out)
    }

    fn reserve_scan_frame(&mut self, cursor: &RespValue) -> Result<(), RespValue> {
        let outer = aggregate_header_len(2);
        self.charge(
            outer + aggregate_header_len(0),
            std::slice::from_ref(cursor),
        )?;
        self.remaining -= outer;
        Ok(())
    }

    fn replace_scan_cursor(
        &mut self,
        reserved: &RespValue,
        cursor: &RespValue,
        count: usize,
    ) -> Result<(), RespValue> {
        self.remaining += encoded_len(reserved, self.version);
        self.charge(aggregate_header_len(count), std::slice::from_ref(cursor))
    }

    fn push_scored(
        &mut self,
        out: &mut Vec<RespValue>,
        pair: [RespValue; 2],
    ) -> Result<(), RespValue> {
        match self.version {
            RespVersion::Resp2 => {
                self.charge(aggregate_header_len(out.len() + pair.len()), &pair)?;
                out.extend(pair);
            }
            RespVersion::Resp3 => {
                self.remaining = self
                    .remaining
                    .checked_sub(aggregate_header_len(pair.len()))
                    .ok_or_else(Self::exceeded)?;
                self.charge(aggregate_header_len(out.len() + 1), &pair)?;
                out.push(RespValue::Array(Vec::from(pair)));
            }
        }
        Ok(())
    }

    fn push(&mut self, out: &mut Vec<RespValue>, value: RespValue) -> Result<(), RespValue> {
        self.charge(
            aggregate_header_len(out.len() + 1),
            std::slice::from_ref(&value),
        )?;
        out.push(value);
        Ok(())
    }

    fn empty(self, value: RespValue) -> RespValue {
        if encoded_len(&value, self.version) <= self.remaining {
            value
        } else {
            Self::exceeded()
        }
    }
}

pub use schema::{
    ERR_NOAUTH, ERR_WRONGTYPE, KEYSPACE_STRIPES, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
    MAX_DB_INDEX, MAX_FIELD_BYTES, MAX_KEY_BYTES,
};

/// Per-connection mutable session state.
#[derive(Debug, Clone)]
pub struct SessionState {
    /// Monotonic connection identifier returned by `CLIENT ID` / `HELLO`.
    pub client_id: u64,
    /// Tenant namespace for key isolation.
    pub namespace: String,
    /// Cluster identifier for key isolation.
    pub cluster: String,
    /// Currently selected logical database (`0..=15`).
    pub db: u8,
    /// Negotiated wire protocol version (`Resp2` default, `Resp3` via `HELLO 3`).
    pub resp_version: RespVersion,
    /// Whether the session has passed authentication.
    pub authenticated: bool,
    /// Optional client name set via `CLIENT SETNAME` or `HELLO ... SETNAME`.
    pub client_name: Option<String>,
    /// Set to `true` after `QUIT` is processed.
    pub quit_requested: bool,
}

impl SessionState {
    /// Construct a new session state.
    ///
    /// When `auth_required` is `true`, `authenticated` starts `false` and all non-handshake
    /// commands return `-NOAUTH Authentication required.` until `AUTH` or `HELLO ... AUTH` passes.
    pub fn new(
        client_id: u64,
        namespace: impl Into<String>,
        cluster: impl Into<String>,
        auth_required: bool,
    ) -> Self {
        Self {
            client_id,
            namespace: namespace.into(),
            cluster: cluster.into(),
            db: 0,
            resp_version: RespVersion::Resp2,
            authenticated: !auth_required,
            client_name: None,
            quit_requested: false,
        }
    }

    /// Return the active `(namespace, cluster, db)` keyspace.
    pub fn keyspace(&self) -> Keyspace {
        Keyspace {
            namespace: self.namespace.clone(),
            cluster: self.cluster.clone(),
            db: self.db,
        }
    }
}

/// Bounded capacity for active numeric `SCAN` continuation cursors.
const MAX_SCAN_CURSORS: usize = 4_096;

/// Continuation state associated with a numeric `SCAN` cursor token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanCursorState {
    pub stripe: u8,
    pub resume_after_sk: Option<String>,
}

/// Process-global monotonic sequence paired with a per-engine random nonce to form
/// non-reused 128-bit key lifetime identifiers (`KeyMeta::incarnation`).
static NEXT_INCARNATION_SEQ: AtomicU64 = AtomicU64::new(1);

fn random_engine_nonce() -> u64 {
    let nonce = RandomState::new().hash_one(std::process::id());
    if nonce == 0 { 1 } else { nonce }
}

/// Single-authority `TablePort` KVStore command engine.
pub struct KvEngine {
    table_id: TableId,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    auth: Option<Arc<dyn AuthVerifier>>,
    scan_cursors: ShardedCache<(Keyspace, u64), ScanCursorState>,
    next_scan_cursor: AtomicU64,
    engine_nonce: u64,
}

impl KvEngine {
    /// Create a new command engine parameterized by `table_id`, `TablePort`, `Clock`,
    /// and optional `AuthVerifier`.
    pub fn new(
        table_id: TableId,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
        auth: Option<Arc<dyn AuthVerifier>>,
    ) -> Self {
        Self {
            table_id,
            table,
            clock,
            auth,
            scan_cursors: ShardedCache::new(MAX_SCAN_CURSORS),
            next_scan_cursor: AtomicU64::new(1),
            engine_nonce: random_engine_nonce(),
        }
    }

    /// Allocate a non-reused 128-bit lifetime identifier for a newly created key incarnation.
    pub(crate) fn next_incarnation(&self) -> u128 {
        let seq = NEXT_INCARNATION_SEQ.fetch_add(1, Ordering::Relaxed);
        (u128::from(self.engine_nonce) << 64) | u128::from(seq)
    }

    fn next_scan_token(&self) -> u64 {
        loop {
            let token = self.next_scan_cursor.fetch_add(1, Ordering::Relaxed);
            if token != 0 {
                return token;
            }
        }
    }

    pub(crate) fn lookup_scan_cursor(&self, ks: &Keyspace, token: u64) -> Option<ScanCursorState> {
        self.scan_cursors.get(&(ks.clone(), token))
    }

    /// Return the configured `TableId`.
    pub const fn table_id(&self) -> TableId {
        self.table_id
    }

    /// Current deterministic wall-clock milliseconds from the injected `Clock`.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Decode a `RespValue` command frame and execute it against `session`.
    pub fn execute_frame(&self, session: &mut SessionState, frame: &RespValue) -> RespValue {
        let Some(args) = frame.into_command_args() else {
            return RespValue::error("ERR invalid command frame");
        };
        self.execute(session, &args)
    }

    /// Execute a parsed command slice `[cmd, arg1, arg2, ...]` against `session`.
    pub fn execute(&self, session: &mut SessionState, cmd: &[Bytes]) -> RespValue {
        self.dispatch(
            session,
            cmd,
            ReplyBudget::new(MAX_FRAME_BYTES, session.resp_version),
        )
    }

    /// Limit collection replies to the remaining connection allowance.
    pub fn execute_with_budget(
        &self,
        session: &mut SessionState,
        cmd: &[Bytes],
        remaining: &mut usize,
    ) -> RespValue {
        let budget = ReplyBudget::new(*remaining, session.resp_version);
        let reply = self.dispatch(session, cmd, budget);
        *remaining = remaining.saturating_sub(encoded_len(&reply, session.resp_version));
        reply
    }

    fn dispatch(
        &self,
        session: &mut SessionState,
        cmd: &[Bytes],
        budget: ReplyBudget,
    ) -> RespValue {
        let Some(raw_name) = cmd.first() else {
            return RespValue::error("ERR empty command");
        };
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            return RespValue::error("ERR invalid command name");
        };
        let name = name_str.to_ascii_uppercase();
        let args = &cmd[1..];

        // Handshake & disconnect commands allowed prior to authentication.
        match name.as_str() {
            "AUTH" => return self.cmd_auth(session, args),
            "HELLO" => return self.cmd_hello(session, args),
            "QUIT" => return self.cmd_quit(session, args),
            _ => {}
        }

        if !session.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }

        let ks = session.keyspace();
        match name.as_str() {
            // Connection commands
            "PING" => Self::cmd_ping(args),
            "SELECT" => Self::cmd_select(session, args),
            "CLIENT" => Self::cmd_client(session, args),
            // Key & SCAN commands
            "DEL" => key_scan::cmd_del(self, &ks, args),
            "EXISTS" => key_scan::cmd_exists(self, &ks, args),
            "EXPIRE" => key_scan::cmd_expire(self, &ks, args, false),
            "PEXPIRE" => key_scan::cmd_expire(self, &ks, args, true),
            "TTL" => key_scan::cmd_ttl(self, &ks, args, false),
            "PTTL" => key_scan::cmd_ttl(self, &ks, args, true),
            "TYPE" => key_scan::cmd_type(self, &ks, args),
            "SCAN" => key_scan::cmd_scan(self, &ks, args, budget),
            // String commands
            "GET" => string::cmd_get(self, &ks, args),
            "SET" => string::cmd_set(self, &ks, args),
            "MGET" => string::cmd_mget(self, &ks, args, budget),
            "MSET" => string::cmd_mset(self, &ks, args),
            "INCR" => string::cmd_incr_by(self, &ks, args, Some(1)),
            "DECR" => string::cmd_incr_by(self, &ks, args, Some(-1)),
            "INCRBY" => string::cmd_incr_by(self, &ks, args, None),
            // Hash commands
            "HGET" => hash::cmd_hget(self, &ks, args),
            "HSET" => hash::cmd_hset(self, &ks, args),
            "HMGET" => hash::cmd_hmget(self, &ks, args, budget),
            "HGETALL" => hash::cmd_hgetall(self, &ks, args, budget),
            "HDEL" => hash::cmd_hdel(self, &ks, args),
            "HINCRBY" => hash::cmd_hincrby(self, &ks, args),
            // List commands
            "LPUSH" => list::cmd_push(self, &ks, args, true),
            "RPUSH" => list::cmd_push(self, &ks, args, false),
            "LPOP" => list::cmd_pop(self, &ks, args, true, budget),
            "RPOP" => list::cmd_pop(self, &ks, args, false, budget),
            "LRANGE" => list::cmd_lrange(self, &ks, args, budget),
            "LLEN" => list::cmd_llen(self, &ks, args),
            // Set commands
            "SADD" => set::cmd_sadd(self, &ks, args),
            "SREM" => set::cmd_srem(self, &ks, args),
            "SMEMBERS" => set::cmd_smembers(self, &ks, args, budget),
            "SISMEMBER" => set::cmd_sismember(self, &ks, args),
            "SCARD" => set::cmd_scard(self, &ks, args),
            // ZSet commands
            "ZADD" => zset::cmd_zadd(self, &ks, args),
            "ZREM" => zset::cmd_zrem(self, &ks, args),
            "ZRANGE" => zset::cmd_zrange(self, &ks, args, budget),
            "ZSCORE" => zset::cmd_zscore(self, &ks, args),
            "ZCARD" => zset::cmd_zcard(self, &ks, args),
            // Explicit unsupported boundary
            _ => RespValue::error(format!("ERR unsupported command '{name}'")),
        }
    }

    fn cmd_auth(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let (username, password) = match args.len() {
            1 => ("default", args[0].as_ref()),
            2 => {
                let Ok(u) = std::str::from_utf8(&args[0]) else {
                    return RespValue::error("ERR invalid username");
                };
                (u, args[1].as_ref())
            }
            _ => return arity_err("AUTH"),
        };
        let Ok(password_str) = std::str::from_utf8(password) else {
            return RespValue::error("ERR invalid password");
        };
        let Some(verifier) = &self.auth else {
            return RespValue::error("ERR Client sent AUTH, but no password is set");
        };
        match verifier.verify(username, password_str) {
            Ok(()) => {
                session.authenticated = true;
                RespValue::ok()
            }
            Err(msg) => RespValue::error(msg),
        }
    }

    fn cmd_hello(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let mut target_version = session.resp_version;
        let mut idx = 0;
        if let Some(ver_raw) = args.first() {
            let Ok(ver_str) = std::str::from_utf8(ver_raw) else {
                return RespValue::error("NOPROTO unsupported protocol version");
            };
            target_version = match ver_str {
                "2" => RespVersion::Resp2,
                "3" => RespVersion::Resp3,
                _ => return RespValue::error("NOPROTO unsupported protocol version"),
            };
            idx = 1;
        }

        let mut auth_creds: Option<(String, String)> = None;
        let mut setname: Option<String> = None;

        while idx < args.len() {
            let Ok(opt) = std::str::from_utf8(&args[idx]) else {
                return RespValue::error("ERR syntax error");
            };
            match opt.to_ascii_uppercase().as_str() {
                "AUTH" => {
                    if idx + 2 >= args.len() {
                        return RespValue::error("ERR syntax error in HELLO AUTH");
                    }
                    let (Ok(u), Ok(p)) = (
                        std::str::from_utf8(&args[idx + 1]),
                        std::str::from_utf8(&args[idx + 2]),
                    ) else {
                        return RespValue::error("ERR invalid AUTH credentials");
                    };
                    auth_creds = Some((u.to_owned(), p.to_owned()));
                    idx += 3;
                }
                "SETNAME" => {
                    if idx + 1 >= args.len() {
                        return RespValue::error("ERR syntax error in HELLO SETNAME");
                    }
                    let Ok(name) = std::str::from_utf8(&args[idx + 1]) else {
                        return RespValue::error("ERR invalid client name");
                    };
                    setname = Some(name.to_owned());
                    idx += 2;
                }
                _ => return RespValue::error("ERR syntax error"),
            }
        }

        if let Some((u, p)) = auth_creds {
            let Some(verifier) = &self.auth else {
                return RespValue::error("ERR Client sent AUTH, but no password is set");
            };
            if let Err(msg) = verifier.verify(&u, &p) {
                return RespValue::error(msg);
            }
            session.authenticated = true;
        } else if !session.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }

        if let Some(name) = setname {
            if let Err(err) = validate_client_name(&name) {
                return err;
            }
            session.client_name = if name.is_empty() { None } else { Some(name) };
        }
        session.resp_version = target_version;

        let proto_num = match target_version {
            RespVersion::Resp2 => 2,
            RespVersion::Resp3 => 3,
        };
        RespValue::Map(vec![
            (RespValue::bulk("server"), RespValue::bulk("gamja-kvstore")),
            (RespValue::bulk("version"), RespValue::bulk("0.1.0")),
            (RespValue::bulk("proto"), RespValue::integer(proto_num)),
            (
                RespValue::bulk("id"),
                RespValue::integer(session.client_id as i64),
            ),
            (RespValue::bulk("mode"), RespValue::bulk("standalone")),
            (RespValue::bulk("role"), RespValue::bulk("master")),
            (RespValue::bulk("modules"), RespValue::Array(Vec::new())),
        ])
    }

    fn cmd_quit(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if !args.is_empty() {
            return arity_err("QUIT");
        }
        session.quit_requested = true;
        RespValue::ok()
    }

    fn cmd_ping(args: &[Bytes]) -> RespValue {
        match args.len() {
            0 => RespValue::pong(),
            1 => RespValue::BulkString(args[0].clone()),
            _ => arity_err("PING"),
        }
    }

    fn cmd_select(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if args.len() != 1 {
            return arity_err("SELECT");
        }
        let Ok(idx) = schema::parse_i64_arg(&args[0]) else {
            return RespValue::error("ERR value is not an integer or out of range");
        };
        if !(0..=i64::from(MAX_DB_INDEX)).contains(&idx) {
            return RespValue::error("ERR DB index is out of range");
        }
        session.db = idx as u8;
        RespValue::ok()
    }

    fn cmd_client(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let Some(sub_raw) = args.first() else {
            return arity_err("CLIENT");
        };
        let Ok(sub) = std::str::from_utf8(sub_raw) else {
            return RespValue::error("ERR invalid CLIENT subcommand");
        };
        let rest = &args[1..];
        match sub.to_ascii_uppercase().as_str() {
            "ID" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT ID");
                }
                RespValue::integer(session.client_id as i64)
            }
            "GETNAME" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT GETNAME");
                }
                match &session.client_name {
                    Some(name) => RespValue::bulk(name.clone()),
                    None => RespValue::Null,
                }
            }
            "SETNAME" => {
                if rest.len() != 1 {
                    return arity_err("CLIENT SETNAME");
                }
                let Ok(name) = std::str::from_utf8(&rest[0]) else {
                    return RespValue::error("ERR invalid client name");
                };
                if let Err(err) = validate_client_name(name) {
                    return err;
                }
                session.client_name = if name.is_empty() {
                    None
                } else {
                    Some(name.to_owned())
                };
                RespValue::ok()
            }
            "INFO" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT INFO");
                }
                let name = session.client_name.as_deref().unwrap_or("");
                let resp = match session.resp_version {
                    RespVersion::Resp2 => 2,
                    RespVersion::Resp3 => 3,
                };
                RespValue::bulk(format!(
                    "id={} name={} db={} resp={}\n",
                    session.client_id, name, session.db, resp
                ))
            }
            other => RespValue::error(format!("ERR unsupported command 'CLIENT {other}'")),
        }
    }
}

/// Sort-key filter variants for bounded `QueryReq`.
pub(crate) enum QuerySkFilter<'a> {
    All,
    BeginsWith(&'a str),
    Between(&'a str, &'a str),
}

/// Format standard wrong-arity error.
pub(crate) fn arity_err(cmd: &str) -> RespValue {
    RespValue::error(format!("ERR wrong number of arguments for '{cmd}' command"))
}

fn validate_client_name(name: &str) -> Result<(), RespValue> {
    if name.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(RespValue::error(
            "ERR Client names cannot contain spaces, newlines or special characters.",
        ));
    }
    Ok(())
}
