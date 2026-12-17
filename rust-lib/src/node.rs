//! The module without the SDK: server lists, proxy, route table, live health and
//! events. The glue gates callers and forwards here; replies are flat JSON strings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::health::{self, Row, ServerHealth};
use crate::net::client::{is_lan_url, is_onion_url};
use crate::network::{networks, ZNetwork};
use crate::proxy::{self, BUILT_IN, DIRECT};
use crate::reply;
use crate::servers::{self, CallClass, Preset, Route, Server};
use crate::store::{ChainSource, LocalSends, NetConfig, Store, Suspicion, TorUse, OWN_ID};

pub const NO_PROXY: &str = "no proxy is set";
/// An onion service while the wallet uses Tor for nothing.
pub const TOR_OFF: &str = "Tor is off";
pub const LOCKED: &str = "close the wallet to change this";

/// What a network's servers are reached through: `tor` (the built-in Tor, over IPC), the
/// user's own Tor as a socks5h URL, `direct`, or nothing.
type Dial = Option<String>;

/// What a server goes through. Public servers follow Use Tor for. The servers that send for
/// your own node take Tor whatever it says; the user's own server, its own switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reach {
    mode: TorUse,
    /// A server's own "skip Tor" counts, with `mode` all.
    per_server: bool,
}

impl Reach {
    fn skips_tor(self, s: &Server) -> bool {
        self.mode == TorUse::All && self.per_server && s.direct && !is_onion_url(&s.url)
    }

    /// The server is dialled through the proxy, as configured.
    fn through_tor(self, s: &Server) -> bool {
        !is_lan_url(&s.url) && self.mode != TorUse::None && !self.skips_tor(s)
    }
}

/// Why `s` cannot be dialled as configured, if it cannot. A server on the user's network is
/// reached directly, and an onion service only through Tor. With Tor for nothing, every https
/// server is direct; for everything, so is one the user set to skip Tor; otherwise it needs a Tor.
fn blocked(reach: Reach, dial: &Dial, s: &Server) -> Option<&'static str> {
    let tor = dial.as_deref().is_some_and(proxy::is_tor);
    match reach.mode {
        _ if is_lan_url(&s.url) => None,
        TorUse::None if is_onion_url(&s.url) => Some(TOR_OFF),
        TorUse::None => None,
        _ if reach.skips_tor(s) => None,
        _ if tor => None,
        _ => Some(NO_PROXY),
    }
}

/// The built-in Tor as tor_module last reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorView {
    /// connecting, ready, blocked or failed.
    pub state: String,
    pub progress: u8,
    /// Why it is blocked or failed; empty otherwise, so progress alone does not churn events.
    pub detail: String,
}

impl TorView {
    /// tor_module's status() reply, or why there was none.
    pub fn from_reply(reply: Result<String, String>) -> Self {
        let failed = |detail: String| Self { state: "failed".into(), progress: 0, detail };
        let v: Value = match reply.and_then(|t| serde_json::from_str(&t).map_err(|e| format!("tor_module: {e}"))) {
            Ok(v) => v,
            Err(e) => return failed(e),
        };
        match v["error"].as_str() {
            _ if v["ok"] == true => {}
            Some("starting") => return Self { state: "connecting".into(), progress: 0, detail: String::new() },
            e => return failed(e.unwrap_or("tor_module answered without ok").into()),
        }
        // Asking starts an idle Tor, so idle is only ever a moment's answer.
        let state = match v["state"].as_str() {
            None | Some("idle") => "connecting".to_string(),
            Some(s) => s.to_string(),
        };
        let detail = match state.as_str() {
            "blocked" | "failed" => v["detail"].as_str().unwrap_or("").to_string(),
            _ => String::new(),
        };
        let progress = v["progress"].as_u64().unwrap_or(0).min(100) as u8;
        Self { state, progress, detail }
    }
}

/// Reached through Tor as `cfg`'s chain source says for `s`.
fn reach(cfg: &NetConfig, s: &Server) -> Reach {
    match cfg.chain_source() {
        ChainSource::Public => Reach { mode: cfg.tor_use, per_server: true },
        ChainSource::Own if s.id == OWN_ID => Reach { mode: TorUse::All, per_server: true },
        _ => Reach { mode: TorUse::All, per_server: false },
    }
}

/// Use Tor for applies to public servers only.
fn tor_mode(cfg: &NetConfig) -> TorUse {
    match cfg.chain_source() {
        ChainSource::Public => cfg.tor_use,
        _ => TorUse::All,
    }
}

/// The enabled servers the wallet core reaches without Tor: every https one with Tor for
/// nothing, the ones the user set to skip it with Tor for everything, else none.
fn direct_urls<'a>(cfg: &NetConfig, servers: impl IntoIterator<Item = &'a Server>) -> Vec<String> {
    let direct = |s: &Server| {
        let r = reach(cfg, s);
        match r.mode {
            TorUse::None => s.url.starts_with("https://"),
            _ => r.skips_tor(s),
        }
    };
    servers.into_iter().filter(|s| s.enabled && direct(s)).map(|s| s.url.clone()).collect()
}

/// The classes the wallet core dials directly, every other one through Tor.
fn direct_for(mode: TorUse) -> Vec<CallClass> {
    match mode {
        TorUse::Identifying => vec![CallClass::Sync, CallClass::Tip],
        _ => vec![],
    }
}

pub enum Event {
    HealthChanged { network: ZNetwork, payload: String },
    RoutesChanged { network: ZNetwork },
}

pub type Sink = Arc<dyn Fn(Event) + Send + Sync>;

/// One enabled server the poller should ask, through `proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub network: ZNetwork,
    pub id: String,
    pub url: String,
    pub proxy: String,
}

pub struct Node {
    inner: Mutex<Inner>,
    path: Option<PathBuf>,
    sink: Sink,
    wake: Notify,
    local: Mutex<BTreeMap<String, Arc<dyn LocalStatus>>>,
    /// Node modules found not loaded, and when: asked again only after ABSENT_RETRY.
    absent: Mutex<HashMap<String, (Instant, String)>>,
}

/// How long a node module that is not loaded goes unasked: each ask of one costs a timeout.
pub const ABSENT_RETRY: Duration = Duration::from_secs(30);

fn is_absent_error(e: &str) -> bool {
    e.ends_with(" is not loaded") || e.ends_with(" is not installed")
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalPruning {
    pub pruned: bool,
    pub lowest_retained_height: Option<u64>,
    pub storage_mode: Option<String>,
    pub disk_usage_bytes: Option<i64>,
}

struct Inner {
    store: Store,
    /// Live health by (network, id), with the url it was measured at.
    health: HashMap<(ZNetwork, String), (String, ServerHealth)>,
    sent_health: HashMap<ZNetwork, String>,
    sent_routes: HashMap<ZNetwork, String>,
    /// None until tor_module first answered.
    tor: Option<TorView>,
    /// Whose servers the poller checks.
    watch: Watch,
    /// Networks the backend says a wallet is open on: torUse is locked meanwhile.
    wallet_open: BTreeSet<ZNetwork>,
    /// Cached pruning telemetry by `(network, module)` updated when probing local nodes.
    local_pruning: HashMap<(ZNetwork, String), LocalPruning>,
    /// Which local modules are known available on each network.
    available_local: BTreeSet<(ZNetwork, String)>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn bad_network() -> String {
    reply::err("network must be mainnet or testnet")
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RouteTable<'a> {
    ok: bool,
    network: &'a str,
    proxy: &'a str,
    proxy_required: bool,
    cross_check: bool,
    sync: Vec<Route>,
    details: Vec<Route>,
    taddr: Vec<Route>,
    broadcast: Vec<Route>,
    mempool: Vec<Route>,
    tip: Vec<Route>,
    direct: Vec<String>,
    tor_use: TorUse,
    direct_for: Vec<CallClass>,
    #[serde(skip_serializing_if = "is_false")]
    local_pruned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lowest_retained_height: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fallback_sync: Vec<Route>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fallback_details: Vec<Route>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fallback_taddr: Vec<Route>,
}

/// Every network until a backend says which one a wallet is open on, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watch {
    All,
    Only(ZNetwork),
    Nothing,
}

impl Inner {
    fn cfg(&self, net: ZNetwork) -> &NetConfig {
        &self.store.networks[&net]
    }

    fn watching(&self, net: ZNetwork) -> bool {
        match self.watch {
            Watch::All => true,
            Watch::Only(n) => n == net,
            Watch::Nothing => false,
        }
    }

    /// The health measured for `s` at its current url, if it is enabled.
    fn health_of(&self, net: ZNetwork, s: &Server) -> Option<&ServerHealth> {
        match self.health.get(&(net, s.id.clone())) {
            Some((url, h)) if s.enabled && *url == s.url => Some(h),
            _ => None,
        }
    }

    fn dial(&self, cfg: &NetConfig) -> Dial {
        cfg.proxy.clone()
    }

    fn usable_routes(&self, net: ZNetwork, list: &[Server]) -> servers::Routes {
        let cfg = self.cfg(net);
        let dial = self.dial(cfg);
        let usable = |s: &Server| {
            blocked(reach(cfg, s), &dial, s).is_none()
                && !cfg.suspects.contains_key(&s.id)
                && !self.health_of(net, s).is_some_and(|h| h.incompatible)
        };
        servers::routes(list, usable)
    }

    fn tor_use_value(&self, net: ZNetwork) -> Value {
        let cfg = self.cfg(net);
        json!({"torUse": cfg.tor_use, "torUseChosen": cfg.tor_use_chosen, "torUseMigrated": cfg.tor_use_migrated})
    }

    fn forget_stale_health(&mut self, net: ZNetwork) {
        let cfg = self.cfg(net);
        let live: Vec<(String, String)> =
            cfg.servers.iter().chain(&cfg.own).filter(|s| s.enabled).map(|s| (s.id.clone(), s.url.clone())).collect();
        self.health.retain(|(n, id), (url, _)| *n != net || live.iter().any(|(i, u)| i == id && u == url));
    }

    /// Fail closed: only servers that can be dialled as configured are routed. Without a
    /// proxy, that leaves the servers on the user's network, which need none.
    fn route_table(&self, net: ZNetwork) -> String {
        let cfg = self.cfg(net);
        let (dial, mode) = (self.dial(cfg), tor_mode(cfg));
        let list = match (cfg.chain_source(), &cfg.own) {
            (ChainSource::Local, _) => return self.local_route_table(net, cfg, &dial),
            (ChainSource::Own, Some(own)) if !cfg.senders().is_empty() => return self.own_server_route_table(net, cfg, own, &dial),
            (ChainSource::Own, Some(own)) => std::slice::from_ref(own),
            _ => &cfg.servers,
        };
        let r = self.usable_routes(net, list);
        let proxy = match &dial {
            _ if mode == TorUse::None && !r.sync.is_empty() => DIRECT,
            _ if mode == TorUse::None => return reply::err(TOR_OFF),
            Some(p) => p.as_str(),
            None if !r.sync.is_empty() => DIRECT,
            None => return reply::err(NO_PROXY),
        };
        let table = RouteTable {
            ok: true,
            network: net.name(),
            proxy,
            proxy_required: cfg.proxy_required && proxy != DIRECT,
            cross_check: r.cross_check,
            sync: r.sync,
            details: r.details,
            taddr: r.taddr,
            broadcast: r.broadcast,
            mempool: r.mempool,
            tip: r.tip,
            direct: direct_urls(cfg, list),
            tor_use: cfg.tor_use,
            direct_for: direct_for(mode),
            local_pruned: false,
            lowest_retained_height: None,
            fallback_sync: vec![],
            fallback_details: vec![],
            fallback_taddr: vec![],
        };
        serde_json::to_string(&table).unwrap_or_else(reply::err)
    }

    fn active_local_module(&self, net: ZNetwork, cfg: &NetConfig) -> &'static str {
        match cfg.local_node_module.as_deref() {
            Some(m) if m == ZAKURAD_MODULE => ZAKURAD_MODULE,
            Some(_) => ZEBRAD_MODULE,
            None => {
                if self.available_local.contains(&(net, ZEBRAD_MODULE.into())) {
                    ZEBRAD_MODULE
                } else if self.available_local.contains(&(net, ZAKURAD_MODULE.into())) {
                    ZAKURAD_MODULE
                } else {
                    ZEBRAD_MODULE
                }
            }
        }
    }

    /// Every read from the active local node, which checks the chain itself, so nothing is cross-checked.
    /// When the local node is pruned and the user allowed it (`prunedFallback`), public usable fallback routes are included for historical lookups
    /// below `lowestRetainedHeight` (unless `localSends == node`, where no public server is contacted).
    fn local_route_table(&self, net: ZNetwork, cfg: &NetConfig, dial: &Dial) -> String {
        let active = self.active_local_module(net, cfg);
        let url = local_node_url(active);
        let local = vec![Route { id: "local".into(), url: url.into(), operator: "local".into() }];
        let senders = cfg.senders();
        let pruning = self.local_pruning.get(&(net, active.into())).filter(|p| p.pruned);
        let allow_remote = cfg.local_sends != LocalSends::Node;
        let usable_remote = allow_remote.then(|| self.usable_routes(net, &cfg.servers));
        let (fallback_sync, fallback_details, fallback_taddr) = match (pruning.is_some() && cfg.pruned_fallback, &usable_remote) {
            (true, Some(r)) => (r.sync.clone(), r.details.clone(), r.taddr.clone()),
            _ => (vec![], vec![], vec![]),
        };
        let need_remote =
            !senders.is_empty() || !fallback_sync.is_empty() || !fallback_details.is_empty() || !fallback_taddr.is_empty();
        let has_lan_remote = senders.iter().any(|s| is_lan_url(&s.url))
            || fallback_sync.iter().chain(&fallback_details).chain(&fallback_taddr).any(|r| is_lan_url(&r.url));
        let remote_broadcast = usable_remote.map(|r| r.broadcast).unwrap_or_default();
        let (broadcast, proxy) = match dial {
            _ if !need_remote => (local.clone(), ""),
            Some(p) => (if senders.is_empty() { local.clone() } else { remote_broadcast }, p.as_str()),
            None if has_lan_remote => (if senders.is_empty() { local.clone() } else { remote_broadcast }, DIRECT),
            None => return reply::err(NO_PROXY),
        };
        let table = RouteTable {
            ok: true,
            network: net.name(),
            proxy,
            proxy_required: cfg.proxy_required && !matches!(proxy, "" | DIRECT),
            cross_check: false,
            sync: local.clone(),
            details: local.clone(),
            taddr: local.clone(),
            broadcast,
            mempool: local.clone(),
            tip: local,
            direct: vec![],
            tor_use: cfg.tor_use,
            direct_for: vec![],
            local_pruned: pruning.is_some(),
            lowest_retained_height: pruning.and_then(|p| p.lowest_retained_height),
            fallback_sync,
            fallback_details,
            fallback_taddr,
        };
        serde_json::to_string(&table).unwrap_or_else(reply::err)
    }

    /// Every read from the user's own server, as its own switch says, with nothing cross-checked.
    /// Sends go through the servers over Tor whatever Use Tor for says, even when none is usable
    /// right now. With no Tor, only servers on the user's network send, as with the local node.
    fn own_server_route_table(&self, net: ZNetwork, cfg: &NetConfig, own: &Server, dial: &Dial) -> String {
        let reads = self.usable_routes(net, std::slice::from_ref(own));
        let proxy = match dial {
            Some(p) => p.as_str(),
            None if !reads.sync.is_empty() && cfg.senders().iter().any(|s| is_lan_url(&s.url)) => DIRECT,
            None => return reply::err(NO_PROXY),
        };
        let table = RouteTable {
            ok: true,
            network: net.name(),
            proxy,
            proxy_required: cfg.proxy_required && proxy != DIRECT,
            cross_check: false,
            sync: reads.sync,
            details: reads.details,
            taddr: reads.taddr,
            broadcast: self.usable_routes(net, &cfg.servers).broadcast,
            mempool: reads.mempool,
            tip: reads.tip,
            direct: direct_urls(cfg, [own]),
            tor_use: cfg.tor_use,
            direct_for: vec![],
            local_pruned: false,
            lowest_retained_height: None,
            fallback_sync: vec![],
            fallback_details: vec![],
            fallback_taddr: vec![],
        };
        serde_json::to_string(&table).unwrap_or_else(reply::err)
    }

    /// server_health()'s fields, without `ok`.
    fn health_value(&self, net: ZNetwork) -> Value {
        let cfg = self.cfg(net);
        let seen: Vec<(&Server, Option<&ServerHealth>, Option<&Suspicion>)> =
            cfg.in_use().into_iter().map(|s| (s, self.health_of(net, s), cfg.suspects.get(&s.id))).collect();
        let rows: Vec<Row> = seen
            .iter()
            .map(|(s, h, sus)| Row { operator: &s.operator, enabled: s.enabled, suspect: sus.is_some(), health: *h })
            .collect();
        let servers: Vec<Value> = seen
            .iter()
            .map(|(s, h, sus)| {
                let mut v = serde_json::to_value(h.cloned().unwrap_or_default()).unwrap_or_else(|_| json!({}));
                if let Value::Object(m) = &mut v {
                    m.insert("id".into(), json!(s.id));
                    m.insert("url".into(), json!(s.url));
                    m.insert("operator".into(), json!(s.operator));
                    m.insert("label".into(), json!(s.label));
                    m.insert("enabled".into(), json!(s.enabled));
                    m.insert("suspect".into(), json!(sus.is_some()));
                    m.insert("suspectKind".into(), json!(sus.map(|x| &x.kind)));
                    m.insert("suspectHeight".into(), json!(sus.map(|x| x.height)));
                }
                v
            })
            .collect();
        // The built-in Tor's progress, when this network uses it.
        let tor = (self.uses_built_in_tor(cfg)).then(|| match &self.tor {
            Some(t) => json!({"state": t.state, "progress": t.progress, "detail": t.detail}),
            None => json!({"state": "connecting", "progress": 0, "detail": ""}),
        });
        let mut v = json!({
            "network": net.name(),
            "overall": health::overall(net, &rows),
            "pending": rows.iter().any(|r| r.enabled && r.health.is_none()),
            "servers": servers,
            "tor": tor,
        });
        if let (Value::Object(m), Value::Object(t)) = (&mut v, self.tor_use_value(net)) {
            m.extend(t);
        }
        v
    }

    /// Some server in use goes through the built-in Tor.
    fn uses_built_in_tor(&self, cfg: &NetConfig) -> bool {
        cfg.proxy.as_deref() == Some(BUILT_IN) && cfg.in_use().into_iter().any(|s| s.enabled && reach(cfg, s).through_tor(s))
    }

    /// Events for whatever changed since they were last sent. Round-trip times and
    /// timestamps alone do not count as a change.
    fn changes(&mut self, net: ZNetwork) -> Vec<Event> {
        let mut events = Vec::new();
        let routes = self.route_table(net);
        if self.sent_routes.get(&net) != Some(&routes) {
            self.sent_routes.insert(net, routes);
            events.push(Event::RoutesChanged { network: net });
        }
        let value = self.health_value(net);
        let signature = signature(&value);
        if self.sent_health.get(&net) != Some(&signature) {
            self.sent_health.insert(net, signature);
            events.push(Event::HealthChanged { network: net, payload: reply::ok(value) });
        }
        events
    }
}

fn signature(health: &Value) -> String {
    let mut v = health.clone();
    if let Some(list) = v.get_mut("servers").and_then(Value::as_array_mut) {
        for s in list.iter_mut().filter_map(Value::as_object_mut) {
            s.remove("rttMs");
            s.remove("checkedAt");
        }
    }
    v.to_string()
}

fn servers_reply(net: ZNetwork, cfg: &NetConfig) -> String {
    reply::ok(json!({"network": net.name(), "preset": cfg.preset, "servers": cfg.servers,
                     "proxy": cfg.proxy, "proxyRequired": cfg.proxy_required, "localNode": cfg.local_node,
                     "localNodeModule": cfg.local_node_module, "prunedFallback": cfg.pruned_fallback,
                     "chainSource": cfg.chain_source(), "own": cfg.own, "localSends": cfg.local_sends,
                     "localSendsFor": [ChainSource::Local, ChainSource::Own]}))
}

/// Known local node module names.
pub const ZEBRAD_MODULE: &str = "zebrad_module";
pub const ZAKURAD_MODULE: &str = "zakurad_module";
pub const LOCAL_MODULES: [&str; 2] = [ZEBRAD_MODULE, ZAKURAD_MODULE];

/// The route the wallet core reaches a local node by, over Logos IPC.
pub const LOCAL_NODE_URL: &str = "logos://zebrad_module";
pub const ZAKURA_NODE_URL: &str = "logos://zakurad_module";

pub fn is_known_local_module(module: &str) -> bool {
    LOCAL_MODULES.contains(&module)
}

pub fn local_node_url(module: &str) -> &'static str {
    match module {
        ZAKURAD_MODULE => ZAKURA_NODE_URL,
        _ => LOCAL_NODE_URL,
    }
}

fn pruning_from_status(st: &Value) -> LocalPruning {
    let pruned = st["pruned"].as_bool().unwrap_or(false) || st["storageMode"].as_str() == Some("pruned");
    let lowest_retained_height = st["lowestRetainedHeight"].as_i64().filter(|&h| h >= 0).map(|h| h as u64);
    let storage_mode = st["storageMode"].as_str().filter(|s| !s.is_empty()).map(str::to_string);
    let disk_usage_bytes = st["diskUsageBytes"].as_i64().filter(|&b| b >= 0);
    LocalPruning { pruned, lowest_retained_height, storage_mode, disk_usage_bytes }
}

/// zebrad_module's status, when it is loaded. A trait so the pure tests can stand one in.
pub trait LocalStatus: Send + Sync {
    fn status(&self) -> Result<Value, String>;
}

impl Node {
    /// Loads `path` (or seeds the presets); `None` keeps everything in memory.
    pub fn open(path: Option<PathBuf>, sink: Sink) -> Arc<Self> {
        let store = match &path {
            Some(p) => Store::load_or_seed(p),
            None => Store::seeded(),
        };
        let mut inner = Inner {
            store,
            health: HashMap::new(),
            sent_health: HashMap::new(),
            sent_routes: HashMap::new(),
            tor: None,
            watch: Watch::All,
            wallet_open: BTreeSet::new(),
            local_pruning: HashMap::new(),
            available_local: BTreeSet::new(),
        };
        for net in networks() {
            let _ = inner.changes(net);
        }
        Arc::new(Self { inner: Mutex::new(inner), path, sink, wake: Notify::new(), local: Mutex::new(BTreeMap::new()), absent: Mutex::new(HashMap::new()) })
    }

    /// Notified when the servers or the proxy change, so the poller looks at once.
    pub fn wake(&self) -> &Notify {
        &self.wake
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emit(&self, events: Vec<Event>) {
        for e in events {
            (self.sink)(e);
        }
    }

    /// Applies `change` to a copy of the network's config, validates and saves it,
    /// then swaps it in. `change` returns the reply and any events to send first.
    fn mutate(
        &self,
        net: ZNetwork,
        poke: bool,
        change: impl FnOnce(&mut NetConfig) -> Result<(String, Vec<Event>), String>,
    ) -> String {
        let (out, events) = {
            let mut inner = self.lock();
            let mut cfg = inner.cfg(net).clone();
            let (out, mut events) = match change(&mut cfg).and_then(|r| cfg.validate(net).map(|_| r)) {
                Ok(r) => r,
                Err(e) => return reply::err(e),
            };
            let mut store = inner.store.clone();
            store.networks.insert(net, cfg);
            if let Some(p) = &self.path {
                if let Err(e) = store.save(p) {
                    return reply::err(format!("saving {}: {e}", p.display()));
                }
            }
            inner.store = store;
            inner.forget_stale_health(net);
            events.extend(inner.changes(net));
            (out, events)
        };
        if poke {
            self.wake.notify_one();
        }
        self.emit(events);
        out
    }

    pub fn servers(&self, network: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        servers_reply(net, self.lock().cfg(net))
    }

    /// The network a wallet is open on, or "" for none: only its servers are checked, and only
    /// it keeps tor_module asked. Until a backend says, every network is.
    pub fn watch(&self, network: &str) -> String {
        let watch = match network {
            "" => Watch::Nothing,
            n => match ZNetwork::parse(n) {
                Some(net) => Watch::Only(net),
                None => return reply::err("network must be mainnet, testnet, regtest or empty"),
            },
        };
        self.lock().watch = watch;
        self.wake.notify_one();
        reply::ok(json!({"watching": (!network.is_empty()).then_some(network)}))
    }

    /// Whether a watched network goes through the built-in Tor: only then is tor_module asked,
    /// and asking is what starts it.
    pub fn uses_built_in_tor(&self) -> bool {
        let inner = self.lock();
        networks().into_iter().any(|n| inner.watching(n) && inner.uses_built_in_tor(inner.cfg(n)))
    }

    /// `{ ok, network, torUse, torUseChosen, torUseMigrated }`.
    pub fn tor_use(&self, network: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let inner = self.lock();
        if !inner.store.networks.contains_key(&net) {
            return bad_network();
        }
        let mut v = inner.tor_use_value(net);
        v["network"] = json!(net.name());
        reply::ok(v)
    }

    /// What goes through Tor on `network`, refused while a wallet is open. A mode that uses Tor
    /// gives the network the built-in Tor when it has none.
    pub fn set_tor_use(&self, network: &str, mode: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let Some(mode) = TorUse::parse(mode) else { return reply::err("mode must be all, identifying or none") };
        let (out, events) = {
            let mut inner = self.lock();
            if !inner.wallet_open.is_empty() {
                return reply::err(LOCKED);
            }
            let mut store = inner.store.clone();
            let Some(cfg) = store.networks.get_mut(&net) else { return bad_network() };
            (cfg.tor_use, cfg.tor_use_chosen) = (mode, true);
            if mode != TorUse::None && net != ZNetwork::Regtest && !cfg.proxy.as_deref().is_some_and(proxy::is_tor) {
                (cfg.proxy, cfg.proxy_required) = (Some(BUILT_IN.into()), true);
            }
            if let Some(p) = &self.path {
                if let Err(e) = store.save(p) {
                    return reply::err(format!("saving {}: {e}", p.display()));
                }
            }
            inner.store = store;
            let events = inner.changes(net);
            let mut v = inner.tor_use_value(net);
            v["network"] = json!(net.name());
            (reply::ok(v), events)
        };
        self.wake.notify_one();
        self.emit(events);
        out
    }

    /// The backend says whether a wallet is open on `network`. Kept in memory only.
    pub fn set_wallet_open(&self, network: &str, open: bool) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let mut inner = self.lock();
        if open {
            inner.wallet_open.insert(net);
        } else {
            inner.wallet_open.remove(&net);
        }
        reply::ok(json!({"network": net.name(), "walletOpen": open}))
    }

    /// tor_module's latest status. Routes and health follow it. The poller looks again when
    /// Tor's port changes and when Tor becomes ready: a check made while it was joining
    /// timed out.
    pub fn set_tor(&self, view: TorView) {
        let (events, look_again) = {
            let mut inner = self.lock();
            if inner.tor.as_ref() == Some(&view) {
                return;
            }
            let was_ready = inner.tor.as_ref().is_some_and(|t| t.state == "ready");
            let look_again = !was_ready && view.state == "ready";
            inner.tor = Some(view);
            let events: Vec<Event> = networks().into_iter().flat_map(|net| inner.changes(net)).collect();
            (events, look_again)
        };
        if look_again {
            self.wake.notify_one();
        }
        self.emit(events);
    }

    pub fn set_servers(&self, network: &str, list_json: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let list = match servers::parse_list(net, list_json) {
            Ok(l) => l,
            Err(e) => return reply::err(e),
        };
        self.mutate(net, true, |cfg| {
            cfg.replace_servers(list);
            cfg.preset = Preset::Custom;
            Ok((servers_reply(net, cfg), vec![]))
        })
    }

    /// A preset replaces the list; servers the user added stay, disabled. `custom`
    /// keeps the list as it is. Regtest has no presets.
    pub fn apply_preset(&self, network: &str, name: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        if net == ZNetwork::Regtest {
            return reply::err("regtest has no presets; use set_servers");
        }
        let Some(preset) = Preset::parse(name) else {
            return reply::err("preset must be two-operators, single or custom");
        };
        self.mutate(net, true, |cfg| {
            cfg.apply_preset(net, preset);
            Ok((servers_reply(net, cfg), vec![]))
        })
    }

    pub fn set_proxy(&self, network: &str, config_json: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let (proxy, required) = match proxy::parse_config(config_json) {
            Ok(c) => c,
            Err(e) => return reply::err(e),
        };
        self.mutate(net, true, |cfg| {
            cfg.proxy = proxy;
            cfg.proxy_required = required;
            let out = json!({"network": net.name(), "proxy": cfg.proxy, "proxyRequired": cfg.proxy_required});
            Ok((reply::ok(out), vec![]))
        })
    }

    pub fn route_table(&self, network: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        self.lock().route_table(net)
    }

    pub fn server_health(&self, network: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        reply::ok(self.lock().health_value(net))
    }

    /// Nothing marks a server suspect any more (`report_mismatch` had no caller); this stays while
    /// the backend and CLI call it. Tests mark suspects with `mark_suspect`.
    pub fn clear_suspect(&self, network: &str, server_id: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        self.mutate(net, false, |cfg| {
            if cfg.server(server_id).is_none() {
                return Err(format!("unknown server {server_id}"));
            }
            let cleared = cfg.suspects.remove(server_id).is_some();
            Ok((reply::ok(json!({"network": net.name(), "serverId": server_id, "cleared": cleared})), vec![]))
        })
    }

    #[cfg(test)]
    fn mark_suspect(&self, network: &str, server_id: &str, kind: &str, height: u64) {
        let net = ZNetwork::parse(network).unwrap();
        self.mutate(net, false, |cfg| {
            cfg.suspects.insert(server_id.into(), Suspicion { kind: kind.into(), height, at: now() });
            Ok((reply::ok(json!({})), vec![]))
        });
    }

    /// Installed by the glue when zebrad_module is a dependency.
    pub fn set_local_status(&self, s: Arc<dyn LocalStatus>) {
        self.set_local_provider(ZEBRAD_MODULE, s);
    }

    /// Registers a named local-node status provider (`zebrad_module` or `zakurad_module`).
    pub fn set_local_provider(&self, module: &str, s: Arc<dyn LocalStatus>) {
        self.local.lock().unwrap().insert(module.into(), s);
        self.forget_absent();
    }

    /// The next local_node() asks every node module again, as after the user picks one.
    fn forget_absent(&self) {
        self.absent.lock().unwrap().clear();
    }

    pub fn set_local_node_module(&self, network: &str, module: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let module = module.trim();
        let chosen = if module.is_empty() {
            None
        } else if is_known_local_module(module) {
            Some(module.to_string())
        } else {
            return reply::err("module must be zebrad_module, zakurad_module or empty");
        };
        self.forget_absent();
        self.mutate(net, true, |cfg| {
            cfg.local_node_module = chosen.clone();
            Ok((reply::ok(json!({"network": net.name(), "localNodeModule": cfg.local_node_module})), vec![]))
        })
    }

    pub fn set_local_node(&self, network: &str, enabled: bool) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        self.mutate(net, true, |cfg| {
            cfg.local_node = enabled;
            cfg.own_on &= !enabled;
            Ok((reply::ok(json!({"network": net.name(), "localNode": enabled})), vec![]))
        })
    }

    /// `public`, `local` or `own`: the server list, the local node, or the user's own server,
    /// which must be set first. `{ ok, network, chainSource }`.
    pub fn set_chain_source(&self, network: &str, source: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let Some(source) = ChainSource::parse(source) else { return reply::err("source must be public, local or own") };
        self.forget_absent();
        self.mutate(net, true, |cfg| {
            if source == ChainSource::Own && cfg.own.is_none() {
                return Err("set the address of your own server first".into());
            }
            (cfg.local_node, cfg.own_on) = (source == ChainSource::Local, source == ChainSource::Own);
            Ok((reply::ok(json!({"network": net.name(), "chainSource": source})), vec![]))
        })
    }

    /// `{ url, tor, label? }`: the user's own server, which then takes every read, and the sends
    /// as set_local_sends says; an empty url forgets it and goes back to the list. `{ ok, network, own, chainSource }`.
    pub fn set_own_server(&self, network: &str, config_json: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let own = match servers::parse_own(net, config_json) {
            Ok(o) => o,
            Err(e) => return reply::err(e),
        };
        self.mutate(net, true, |cfg| {
            if cfg.own.as_ref().is_some_and(|o| own.as_ref().is_none_or(|n| n.url != o.url)) {
                cfg.suspects.remove(crate::store::OWN_ID);
            }
            cfg.own_on = own.is_some();
            cfg.local_node &= own.is_none();
            cfg.own = own;
            let out = json!({"network": net.name(), "own": cfg.own, "chainSource": cfg.chain_source()});
            Ok((reply::ok(out), vec![]))
        })
    }

    /// `servers` or `node`, for the local node and the user's own server alike: sends go through
    /// the servers over Tor, or through the node or that server alone. `{ ok, network, localSends }`.
    /// Lets reads of history a pruned local node dropped go to the public servers (over Tor), or
    /// stops them. `{ ok, network, prunedFallback }`.
    pub fn set_pruned_fallback(&self, network: &str, on: bool) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        self.mutate(net, true, |cfg| {
            cfg.pruned_fallback = on;
            Ok((reply::ok(json!({"network": net.name(), "prunedFallback": on})), vec![]))
        })
    }

    pub fn set_local_sends(&self, network: &str, via: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let Some(via) = LocalSends::parse(via) else { return reply::err("sends go through servers or node") };
        self.mutate(net, true, |cfg| {
            cfg.local_sends = via;
            Ok((reply::ok(json!({"network": net.name(), "localSends": via})), vec![]))
        })
    }

    /// `{ ok, enabled, available, module, url, status?, error?, nodes }`: whether reads go to the
    /// local node, and status for all known local node providers (`zebrad_module`, `zakurad_module`).
    pub fn local_node(&self, network: &str) -> String {
        let Some(net) = ZNetwork::parse(network) else { return bad_network() };
        let (enabled, configured_module) = {
            let inner = self.lock();
            let cfg = inner.cfg(net);
            (cfg.local_node, cfg.local_node_module.clone())
        };
        let providers: Vec<(String, Arc<dyn LocalStatus>)> = {
            let guard = self.local.lock().unwrap();
            LOCAL_MODULES.iter().filter_map(|m| guard.get(*m).map(|p| ((*m).to_string(), p.clone()))).collect()
        };
        let skipped: HashMap<String, String> = {
            let absent = self.absent.lock().unwrap();
            absent.iter().filter(|(_, (at, _))| at.elapsed() < ABSENT_RETRY).map(|(m, (_, e))| (m.clone(), e.clone())).collect()
        };
        let mut probed: HashMap<String, Result<Value, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = providers
                .into_iter()
                .filter(|(name, _)| !skipped.contains_key(name))
                .map(|(name, prov)| (name, scope.spawn(move || prov.status())))
                .collect();
            handles
                .into_iter()
                .map(|(name, h)| {
                    let res = h.join().unwrap_or_else(|_| Err("local status panicked".into()));
                    (name, res)
                })
                .collect()
        });
        {
            let mut absent = self.absent.lock().unwrap();
            for (name, res) in &probed {
                match res {
                    Err(e) if is_absent_error(e) => {
                        absent.insert(name.clone(), (Instant::now(), e.clone()));
                    }
                    _ => {
                        absent.remove(name);
                    }
                }
            }
        }
        probed.extend(skipped.into_iter().map(|(m, e)| (m, Err(e))));

        let mut nodes = Vec::with_capacity(LOCAL_MODULES.len());
        let mut parsed: HashMap<&'static str, (bool, Result<Value, String>, LocalPruning)> = HashMap::new();
        for &module in &LOCAL_MODULES {
            let url = local_node_url(module);
            let res = probed
                .get(module)
                .cloned()
                .unwrap_or_else(|| Err(format!("{module} is not installed")));
            let (available, pruning, entry) = match &res {
                Ok(st) => {
                    let on_net = st["network"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(net.name()));
                    let available = st["state"] == "running" && on_net;
                    let p = if available { pruning_from_status(st) } else { LocalPruning::default() };
                    let v = json!({
                        "module": module,
                        "url": url,
                        "available": available,
                        "pruned": p.pruned,
                        "lowestRetainedHeight": p.lowest_retained_height,
                        "storageMode": p.storage_mode,
                        "diskUsageBytes": p.disk_usage_bytes,
                        "status": st,
                    });
                    (available, p, v)
                }
                Err(e) => (
                    false,
                    LocalPruning::default(),
                    json!({
                        "module": module,
                        "url": url,
                        "available": false,
                        "pruned": false,
                        "error": e,
                    }),
                ),
            };
            nodes.push(entry);
            parsed.insert(module, (available, res, pruning));
        }

        let events = {
            let mut inner = self.lock();
            for (&module, (available, _, pruning)) in &parsed {
                let key = (net, module.to_string());
                if *available {
                    inner.available_local.insert(key.clone());
                    inner.local_pruning.insert(key, pruning.clone());
                } else {
                    inner.available_local.remove(&key);
                    inner.local_pruning.remove(&key);
                }
            }
            inner.changes(net)
        };
        self.emit(events);

        let selected = match configured_module.as_deref() {
            Some(m) if is_known_local_module(m) => LOCAL_MODULES.iter().copied().find(|c| *c == m).unwrap_or(ZEBRAD_MODULE),
            // Auto: a node running this network, else one that is loaded, else Zebra.
            _ => LOCAL_MODULES
                .iter()
                .copied()
                .find(|m| parsed.get(m).is_some_and(|(avail, _, _)| *avail))
                .or_else(|| LOCAL_MODULES.iter().copied().find(|m| parsed.get(m).is_some_and(|(_, r, _)| r.is_ok())))
                .unwrap_or(ZEBRAD_MODULE),
        };
        let none_loaded = parsed.values().all(|(_, r, _)| matches!(r, Err(e) if is_absent_error(e)));
        let auto = !configured_module.as_deref().is_some_and(is_known_local_module);
        let selected_url = local_node_url(selected);
        let (available, res, _) = parsed.remove(selected).unwrap();
        match res {
            Ok(st) => reply::ok(json!({
                "enabled": enabled,
                "available": available,
                "module": selected,
                "url": selected_url,
                "status": st,
                "nodes": nodes,
            })),
            Err(e) => reply::ok(json!({
                "enabled": enabled,
                "available": false,
                "module": selected,
                "url": selected_url,
                "error": if auto && none_loaded { "neither zebrad_module nor zakurad_module is loaded".to_string() } else { e },
                "nodes": nodes,
            })),
        }
    }

    /// The watched networks' enabled servers to poll, and those that cannot be dialled as
    /// configured, with why. Nothing is dialled for those: they read unreachable.
    pub fn poll_plan(&self) -> (Vec<Target>, Vec<(Target, &'static str)>) {
        let inner = self.lock();
        let (mut targets, mut skipped) = (Vec::new(), Vec::new());
        for (net, cfg) in inner.store.networks.iter().filter(|(n, _)| inner.watching(**n)) {
            let dial = inner.dial(cfg);
            // Checks name nothing, but a direct one would show the lookup operator this IP.
            for s in cfg.in_use().into_iter().filter(|s| s.enabled) {
                let reach = reach(cfg, s);
                let proxy = match &dial {
                    Some(p) if reach.through_tor(s) => p.clone(),
                    _ => DIRECT.into(),
                };
                let t = Target { network: *net, id: s.id.clone(), url: s.url.clone(), proxy };
                match blocked(reach, &dial, s) {
                    Some(why) => skipped.push((t, why)),
                    None => targets.push(t),
                }
            }
        }
        (targets, skipped)
    }

    /// Stores a poll result, unless the server changed or went away meanwhile.
    pub fn record(&self, t: &Target, health: ServerHealth) {
        let mut inner = self.lock();
        let current = inner.cfg(t.network).in_use().iter().any(|s| s.id == t.id && s.url == t.url && s.enabled);
        if current {
            inner.health.insert((t.network, t.id.clone()), (t.url.clone(), health));
        }
    }

    /// Sends the events for everything that changed since the last flush.
    pub fn flush(&self) {
        let events: Vec<Event> = {
            let mut inner = self.lock();
            networks().into_iter().flat_map(|n| inner.changes(n)).collect()
        };
        self.emit(events);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::Observed;

    struct Harness {
        node: Arc<Node>,
        events: Arc<Mutex<Vec<String>>>,
        _dir: tempfile::TempDir,
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let events: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = events.clone();
        let sink: Sink = Arc::new(move |e| {
            let line = match e {
                Event::HealthChanged { network, payload } => {
                    let v: Value = serde_json::from_str(&payload).unwrap();
                    format!("health {} {}", network.name(), v["overall"].as_str().unwrap())
                }
                Event::RoutesChanged { network } => format!("routes {}", network.name()),
            };
            log.lock().unwrap().push(line);
        });
        let node = Node::open(Some(dir.path().join(crate::store::FILE_NAME)), sink);
        node.set_tor(tor_view("ready"));
        let h = Harness { node, events, _dir: dir };
        h.take();
        h
    }

    fn tor_view(state: &str) -> TorView {
        TorView { state: state.into(), progress: 100, detail: String::new() }
    }

    impl Harness {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }
    }


    /// Sets `mode` on both public networks, as the one setting did before; the last reply.
    fn tor_everywhere(node: &Node, mode: &str) -> String {
        node.set_tor_use("mainnet", mode);
        node.set_tor_use("testnet", mode)
    }
    fn v(s: String) -> Value {
        serde_json::from_str(&s).unwrap()
    }

    fn ids(v: &Value, class: &str) -> Vec<String> {
        v[class].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
    }

    struct FakeLocal(Value);

    impl LocalStatus for FakeLocal {
        fn status(&self) -> Result<Value, String> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn local_node_takes_every_read_and_broadcasts_stay_on_tor() {
        let h = harness();
        assert_eq!(v(h.node.local_node("testnet"))["error"], "neither zebrad_module nor zakurad_module is loaded");
        h.take();
        assert_eq!(v(h.node.set_local_node("testnet", true))["localNode"], true);
        assert_eq!(h.take(), vec!["routes testnet"]);
        let rt = v(h.node.route_table("testnet"));
        for class in ["sync", "details", "taddr", "mempool", "tip"] {
            assert_eq!(rt[class][0]["url"], LOCAL_NODE_URL, "{class}");
        }
        let broadcast = ids(&rt, "broadcast");
        assert_eq!(broadcast, ["testnet.zec.rocks", "tl.ombie.cash"]);
        assert_eq!((&rt["crossCheck"], &rt["proxy"]), (&json!(false), &json!(BUILT_IN)));
        assert_eq!(v(h.node.servers("testnet"))["localNode"], true);
        // Suspect servers leave no broadcast route; the local node does not quietly take over.
        for id in &broadcast {
            h.node.mark_suspect("testnet", id, "tip", 1);
        }
        assert_eq!(v(h.node.route_table("testnet"))["broadcast"], json!([]));
        // Status comes from zebrad_module; it must run this network to be available.
        h.node.set_local_status(Arc::new(FakeLocal(json!({"state": "running", "network": "Testnet", "height": 10}))));
        let st = v(h.node.local_node("testnet"));
        assert_eq!((&st["enabled"], &st["available"], &st["status"]["height"]), (&json!(true), &json!(true), &json!(10)));
        assert_eq!(v(h.node.local_node("mainnet"))["available"], false);
        // Off again: the servers take every class back.
        h.node.set_local_node("testnet", false);
        for id in &broadcast {
            h.node.clear_suspect("testnet", id);
        }
        assert_eq!(ids(&v(h.node.route_table("testnet")), "sync"), broadcast);
    }

    /// Counts its asks; answers as a node module that is not loaded, or as a stopped one.
    struct CountedLocal(&'static str, std::sync::atomic::AtomicUsize, bool);

    impl LocalStatus for CountedLocal {
        fn status(&self) -> Result<Value, String> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.2 { Ok(json!({"state": "stopped", "network": "Testnet"})) } else { Err(format!("{} is not loaded", self.0)) }
        }
    }

    #[test]
    fn auto_names_the_loaded_node_and_skips_an_absent_one() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let h = harness();
        let zebra = Arc::new(CountedLocal(ZEBRAD_MODULE, AtomicUsize::new(0), false));
        let zakura = Arc::new(CountedLocal(ZAKURAD_MODULE, AtomicUsize::new(0), true));
        h.node.set_local_provider(ZEBRAD_MODULE, zebra.clone());
        h.node.set_local_provider(ZAKURAD_MODULE, zakura.clone());
        // Zakura is loaded but stopped, Zebra is not loaded: Auto names Zakura, without an error.
        let ln = v(h.node.local_node("testnet"));
        assert_eq!((&ln["module"], &ln["available"], &ln["status"]["state"]), (&json!(ZAKURAD_MODULE), &json!(false), &json!("stopped")));
        assert!(ln.get("error").is_none());
        // The absent one is not asked again for a while, and still reported.
        let ln = v(h.node.local_node("testnet"));
        assert_eq!((zebra.1.load(SeqCst), zakura.1.load(SeqCst)), (1, 2));
        assert_eq!(ln["nodes"][0]["error"], "zebrad_module is not loaded");
        // Picking a node asks every one again.
        h.node.set_local_node_module("testnet", ZEBRAD_MODULE);
        let ln = v(h.node.local_node("testnet"));
        assert_eq!((zebra.1.load(SeqCst), &ln["module"], &ln["error"]), (2, &json!(ZEBRAD_MODULE), &json!("zebrad_module is not loaded")));
        // Auto with neither loaded says so.
        h.node.set_local_node_module("testnet", "");
        let none = Node::open(None, Arc::new(|_| {}));
        none.set_local_provider(ZEBRAD_MODULE, Arc::new(CountedLocal(ZEBRAD_MODULE, AtomicUsize::new(0), false)));
        none.set_local_provider(ZAKURAD_MODULE, Arc::new(CountedLocal(ZAKURAD_MODULE, AtomicUsize::new(0), false)));
        assert_eq!(v(none.local_node("testnet"))["error"], "neither zebrad_module nor zakurad_module is loaded");
    }

    fn answer(net: ZNetwork, chain: &str, branch: &str, tip: u64) -> ServerHealth {
        let o = Observed {
            chain_name: chain.into(),
            consensus_branch_id: branch.into(),
            info_height: tip,
            tip,
            version: "v0.4.18".into(),
            vendor: "ECC LightWalletD".into(),
            protocol_version: "v0.5.0".into(),
            rtt_ms: 700,
        };
        ServerHealth::observed(net, o, now())
    }

    fn poll_all(node: &Node, f: impl Fn(&Target) -> ServerHealth) {
        let (targets, skipped) = node.poll_plan();
        for (t, why) in &skipped {
            node.record(t, ServerHealth::unreachable(*why, now()));
        }
        for t in &targets {
            node.record(t, f(t));
        }
        node.flush();
    }

    #[test]
    fn route_table_shape_and_fail_closed() {
        let h = harness();
        let rt = h.node.route_table("testnet");
        assert!(rt.starts_with(r#"{"ok":true,"network":"testnet","proxy":"tor","proxyRequired":true,"crossCheck":true,"sync":[{"id":"testnet.zec.rocks","url":"https://testnet.zec.rocks:443","operator":"zec.rocks"},{"id":"tl.ombie.cash","url":"https://tl.ombie.cash:443","operator":"ZombieCash"}],"#), "{rt}");
        let keys: Vec<String> = v(rt).as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys.len(), 14);

        let main = v(h.node.route_table("mainnet"));
        assert_eq!(ids(&main, "sync"), ["zec.rocks", "us.zec.stardust.rest"]);
        assert_eq!(main["crossCheck"], true);

        assert_eq!(v(h.node.set_proxy("testnet", r#"{"proxy":null,"proxyRequired":true}"#))["proxy"], Value::Null);
        assert_eq!(h.node.route_table("testnet"), r#"{"ok":false,"error":"no proxy is set"}"#);
        // Health changes too: it no longer carries the built-in Tor's progress.
        assert_eq!(h.take(), ["routes testnet", "health testnet offline"]);
        h.node.set_proxy("testnet", r#"{"proxy":null,"proxyRequired":false}"#);
        assert_eq!(h.node.route_table("testnet"), r#"{"ok":false,"error":"no proxy is set"}"#);
        // The poller dials nothing on a network without a proxy.
        let (targets, skipped) = h.node.poll_plan();
        assert!(targets.iter().all(|t| t.network == ZNetwork::Mainnet) && skipped.len() == 2);
        assert!(skipped.iter().all(|(t, why)| t.network == ZNetwork::Testnet && *why == NO_PROXY));
        for (t, why) in &skipped {
            h.node.record(t, ServerHealth::unreachable(*why, now()));
        }
        let health = v(h.node.server_health("testnet"));
        assert_eq!((health["overall"].as_str(), health["servers"][0]["lastError"].as_str()), (Some("offline"), Some(NO_PROXY)));

        for refused in [r#"{"proxy":"socks5://127.0.0.1:9050"}"#, r#"{"proxy":"http://127.0.0.1:8118"}"#, r#"{"proxy":"https://p:443"}"#] {
            assert_eq!(v(h.node.set_proxy("mainnet", refused))["ok"], false);
        }
        assert_eq!(v(h.node.route_table("mainnet"))["proxy"], BUILT_IN);
        assert_eq!(v(h.node.route_table("regtest"))["error"], "network must be mainnet or testnet");
    }

    #[test]
    fn regtest_needs_configuring() {
        let h = harness();
        let lwd = r#"[{"id":"lwd","url":"http://127.0.0.1:29061","operator":"local"}]"#;
        let direct = r#"{"proxy":"direct","proxyRequired":false}"#;
        // No unit test configures regtest (tests/regtest.rs does, in its own process).
        for reply in [h.node.servers("regtest"), h.node.set_servers("regtest", lwd), h.node.set_proxy("regtest", direct)] {
            assert_eq!(v(reply)["error"], "network must be mainnet or testnet");
        }
        assert!(h.take().is_empty());
        let (targets, skipped) = h.node.poll_plan();
        assert!(skipped.is_empty() && targets.iter().all(|t| t.network != ZNetwork::Regtest && t.proxy != DIRECT));
    }

    #[test]
    fn lan_servers_and_tor_per_server() {
        let h = harness();
        // Per-server Tor switches apply when everything goes through Tor.
        assert_eq!(v(tor_everywhere(&h.node, "all"))["torUse"], "all");
        // A node on the user's network, typed as an address: dialled directly, so no proxy is needed.
        let s = v(h.node.set_servers("testnet", r#"[{"id":"home","url":"192.168.1.20","operator":"me"}]"#));
        assert_eq!(s["servers"][0]["url"], "http://192.168.1.20:9067");
        h.node.set_proxy("testnet", r#"{"proxy":null,"proxyRequired":false}"#);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "sync"), rt["proxy"].as_str()), (vec!["home".to_string()], Some(DIRECT)));
        let (targets, skipped) = h.node.poll_plan();
        assert!(skipped.is_empty() && targets.iter().any(|t| t.id == "home" && t.proxy == DIRECT));
        // Next to a public server and without a proxy, only the LAN one is routed.
        let mixed = r#"[{"id":"home","url":"http://192.168.1.20:9067","operator":"me"},
                        {"id":"testnet.zec.rocks","url":"https://testnet.zec.rocks:443","operator":"zec.rocks"}]"#;
        h.node.set_servers("testnet", mixed);
        assert_eq!(ids(&v(h.node.route_table("testnet")), "sync"), ["home"]);
        let (_, skipped) = h.node.poll_plan();
        assert_eq!(skipped.iter().map(|(t, why)| (t.id.as_str(), *why)).collect::<Vec<_>>(), [("testnet.zec.rocks", NO_PROXY)]);
        // The local node broadcasts through the LAN server then, with no proxy either.
        h.node.set_local_node("testnet", true);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "broadcast"), rt["proxy"].as_str()), (vec!["home".to_string()], Some(DIRECT)));
        h.node.set_local_node("testnet", false);

        // Tor per server: zec.rocks skips it, an onion service keeps it.
        h.node.apply_preset("testnet", "two-operators");
        let tor = r#"{"proxy":"socks5h://127.0.0.1:9050","proxyRequired":true}"#;
        h.node.set_proxy("testnet", tor);
        let mut list = v(h.node.servers("testnet"))["servers"].clone();
        let onion = json!("onion");
        let url = format!("http://{}.onion:9067", "a2".repeat(28));
        list.as_array_mut().unwrap().push(json!({ "id": onion, "url": url, "operator": "them" }));
        for s in list.as_array_mut().unwrap().iter_mut().filter(|s| s["id"] == "testnet.zec.rocks") {
            s["direct"] = json!(true);
        }
        assert_eq!(v(h.node.set_servers("testnet", &list.to_string()))["ok"], true);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "sync").len(), &rt["direct"]), (3, &json!(["https://testnet.zec.rocks:443"])));
        assert_eq!(rt["proxy"], "socks5h://127.0.0.1:9050");
        let (targets, _) = h.node.poll_plan();
        let proxy_of = |id: &Value| targets.iter().find(|t| t.network == ZNetwork::Testnet && t.id == *id).unwrap().proxy.clone();
        assert_eq!((proxy_of(&json!("testnet.zec.rocks")).as_str(), proxy_of(&onion).as_str()), (DIRECT, "socks5h://127.0.0.1:9050"));
        // The choice outlives re-applying the preset.
        h.node.apply_preset("testnet", "two-operators");
        assert_eq!(v(h.node.route_table("testnet"))["direct"], json!(["https://testnet.zec.rocks:443"]));
        // Without a proxy, the server that skips Tor is still routed, and the ones on Tor are not.
        assert_eq!(v(h.node.set_servers("testnet", &list.to_string()))["ok"], true);
        h.node.set_proxy("testnet", r#"{"proxy":null,"proxyRequired":false}"#);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "sync"), rt["proxy"].as_str()), (vec!["testnet.zec.rocks".to_string()], Some(DIRECT)));
        let (_, skipped) = h.node.poll_plan();
        let skipped: Vec<_> = skipped.iter().map(|(t, why)| (json!(t.id), *why)).collect();
        assert_eq!(skipped, [(json!("tl.ombie.cash"), NO_PROXY), (onion.clone(), NO_PROXY)]);
        // An onion service is reached through Tor only.
        for s in list.as_array_mut().unwrap().iter_mut().filter(|s| s["id"] == onion) {
            s["direct"] = json!(true);
        }
        assert!(v(h.node.set_servers("testnet", &list.to_string()))["error"].as_str().unwrap().contains("through Tor only"));
        // Plain http to a public host stays refused.
        let public = r#"[{"id":"x","url":"http://zec.rocks:9067","operator":"o"}]"#;
        assert!(v(h.node.set_servers("testnet", public))["error"].as_str().unwrap().contains("plain http"));
    }

    #[test]
    fn presets_and_custom_lists() {
        let h = harness();
        let s = v(h.node.apply_preset("mainnet", "single"));
        assert_eq!(s["preset"], "single");
        let rt = v(h.node.route_table("mainnet"));
        assert_eq!((ids(&rt, "sync"), &rt["crossCheck"]), (vec!["zec.rocks".to_string()], &json!(false)));
        assert_eq!(h.take(), ["routes mainnet", "health mainnet offline"]);

        let custom = r#"[{"id":"mine","url":"https://node.example:9067","operator":"me"},
                         {"id":"zec.rocks","url":"https://zec.rocks:443","operator":"zec.rocks","enabled":false}]"#;
        let s = v(h.node.set_servers("mainnet", custom));
        assert_eq!((s["preset"].as_str(), s["servers"][0]["source"].as_str(), s["servers"][1]["source"].as_str()), (Some("custom"), Some("user"), Some("preset")));
        assert_eq!(ids(&v(h.node.route_table("mainnet")), "sync"), ["mine"]);

        // A preset brings its hosts back and keeps the user's server, disabled.
        let s = v(h.node.apply_preset("mainnet", "two-operators"));
        let list = s["servers"].as_array().unwrap();
        assert_eq!(list.len(), 9);
        assert_eq!((list[8]["id"].as_str(), &list[8]["enabled"]), (Some("mine"), &json!(false)));
        assert_eq!(ids(&v(h.node.route_table("mainnet")), "sync"), ["zec.rocks", "us.zec.stardust.rest"]);
        // `custom` keeps the list as it is.
        let s = v(h.node.apply_preset("mainnet", "custom"));
        assert_eq!((s["preset"].as_str(), s["servers"].as_array().unwrap().len()), (Some("custom"), 9));

        assert_eq!(v(h.node.route_table("mainnet"))["crossCheck"], true);
        // Testnet's two operators check each other; `single` has nothing to cross-check.
        let t = v(h.node.apply_preset("testnet", "two-operators"));
        assert_eq!(t["servers"].as_array().unwrap().len(), 3);
        assert_eq!(v(h.node.route_table("testnet"))["crossCheck"], true);
        h.node.apply_preset("testnet", "single");
        assert_eq!(v(h.node.route_table("testnet"))["crossCheck"], false);
        assert_eq!(v(h.node.apply_preset("testnet", "three"))["ok"], false);
        assert_eq!(v(h.node.set_servers("mainnet", r#"[{"id":"x","url":"http://x:1","operator":"o"}]"#))["ok"], false);
        assert_eq!(v(h.node.servers("mainnet"))["servers"].as_array().unwrap().len(), 9);
    }

    #[test]
    fn health_events_and_suspects() {
        let h = harness();
        let ok = |t: &Target| match t.network {
            ZNetwork::Mainnet => answer(ZNetwork::Mainnet, "main", "37a5165b", 3_500_000),
            ZNetwork::Testnet => answer(ZNetwork::Testnet, "test", "77190ad9", 4_480_000),
            ZNetwork::Regtest => unreachable!("no unit test configures regtest"),
        };
        assert_eq!(v(h.node.server_health("mainnet"))["pending"], true);
        poll_all(&h.node, ok);
        assert_eq!(h.take(), ["health mainnet ok", "health testnet ok"]);
        let sh = v(h.node.server_health("mainnet"));
        assert_eq!((&sh["overall"], &sh["pending"]), (&json!("ok"), &json!(false)));
        let first = &sh["servers"][0];
        for key in ["reachable", "rttMs", "chain", "branchId", "height", "protocolVersion", "lightwalletdVersion", "vendor", "suspect", "lastError", "checkedAt"] {
            assert!(first.get(key).is_some(), "{key}");
        }
        assert_eq!((first["chain"].as_str(), first["height"].as_u64()), (Some("main"), Some(3_500_000)));

        // Same answers again: nothing to report, even though rtt and time moved.
        poll_all(&h.node, |t| ServerHealth { rtt_ms: Some(1), checked_at: Some(1), ..ok(t) });
        assert!(h.take().is_empty());

        // A suspect leaves the routes and degrades health.
        h.node.mark_suspect("mainnet", "zec.rocks", "tree_state", 3_499_990);
        assert_eq!(h.take(), ["routes mainnet", "health mainnet degraded"]);
        let rt = v(h.node.route_table("mainnet"));
        assert_eq!((ids(&rt, "sync"), &rt["crossCheck"]), (vec!["us.zec.stardust.rest".to_string()], &json!(false)));
        assert_eq!(v(h.node.server_health("mainnet"))["servers"][0]["suspectKind"], "tree_state");

        assert_eq!(v(h.node.clear_suspect("mainnet", "zec.rocks"))["cleared"], true);
        assert_eq!(h.take(), ["routes mainnet", "health mainnet ok"]);
        assert_eq!(v(h.node.clear_suspect("mainnet", "zec.rocks"))["cleared"], false);

        // A wrong-chain server is unreachable, and it leaves the routes.
        poll_all(&h.node, |t| match t.id.as_str() {
            "us.zec.stardust.rest" => answer(ZNetwork::Mainnet, "test", "77190ad9", 4_480_000),
            _ => ok(t),
        });
        assert_eq!(h.take(), ["routes mainnet", "health mainnet degraded"]);
        let row = &v(h.node.server_health("mainnet"))["servers"][5];
        assert_eq!((&row["reachable"], row["lastError"].as_str()), (&json!(false), Some("wrong chain")));
        assert_eq!(ids(&v(h.node.route_table("mainnet")), "sync"), ["zec.rocks"]);

        // Tips more than two blocks apart across operators disagree.
        poll_all(&h.node, |t| match t.id.as_str() {
            "us.zec.stardust.rest" => answer(ZNetwork::Mainnet, "main", "37a5165b", 3_500_003),
            _ => ok(t),
        });
        assert_eq!(h.take(), ["routes mainnet", "health mainnet disagreement"]);
        // An unknown branch means this build is behind.
        poll_all(&h.node, |t| match t.id.as_str() {
            "us.zec.stardust.rest" => answer(ZNetwork::Mainnet, "main", "77190ad9", 3_500_000),
            _ => ok(t),
        });
        assert_eq!(h.take(), ["health mainnet update_required"]);
        let down = |_: &Target| ServerHealth::unreachable("connect: timed out", now());
        poll_all(&h.node, down);
        assert_eq!(h.take(), ["health mainnet offline", "health testnet offline"]);
    }

    #[test]
    fn results_for_changed_servers_are_dropped_and_state_persists() {
        let h = harness();
        let (targets, _) = h.node.poll_plan();
        h.node.apply_preset("mainnet", "single");
        for t in targets.iter().filter(|t| t.network == ZNetwork::Mainnet) {
            h.node.record(t, answer(t.network, "main", "37a5165b", 3_500_000));
        }
        let sh = v(h.node.server_health("mainnet"));
        let stardust = sh["servers"].as_array().unwrap().iter().find(|s| s["id"] == "us.zec.stardust.rest").unwrap();
        assert_eq!((&stardust["enabled"], &stardust["checkedAt"]), (&json!(false), &Value::Null));

        h.node.set_proxy("testnet", r#"{"proxy":"socks5h://127.0.0.1:19050","proxyRequired":true}"#);
        h.node.mark_suspect("mainnet", "zec.rocks", "block_hash", 10);
        let path = h._dir.path().join(crate::store::FILE_NAME);
        let again = Node::open(Some(path), Arc::new(|_| {}));
        again.set_tor(tor_view("ready"));
        for net in ["mainnet", "testnet"] {
            assert_eq!(again.servers(net), h.node.servers(net));
            assert_eq!(again.route_table(net), h.node.route_table(net));
        }
        assert_eq!(v(again.server_health("mainnet"))["servers"][0]["suspect"], true);
        assert_eq!(v(again.route_table("testnet"))["proxy"], "socks5h://127.0.0.1:19050");
        assert_eq!(v(again.local_node("testnet"))["available"], false);
    }

    #[test]
    fn the_built_in_tor_is_the_default_and_routes_follow_it() {
        let events: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = events.clone();
        let sink: Sink = Arc::new(move |e| {
            if let Event::HealthChanged { network, payload } = e {
                let tor = v(payload)["tor"]["state"].as_str().unwrap_or("-").to_string();
                log.lock().unwrap().push(format!("health {} tor {tor}", network.name()));
            } else if let Event::RoutesChanged { network } = e {
                log.lock().unwrap().push(format!("routes {}", network.name()));
            }
        });
        let node = Node::open(None, sink);
        assert_eq!(v(node.servers("testnet"))["proxy"], BUILT_IN);
        // Routes name the built-in Tor before it answers: a request over IPC starts it.
        assert_eq!(v(node.route_table("testnet"))["proxy"], BUILT_IN);
        let (targets, skipped) = node.poll_plan();
        assert!(skipped.is_empty() && !targets.is_empty() && targets.iter().all(|t| t.proxy == BUILT_IN));
        assert_eq!(v(node.server_health("testnet"))["tor"]["state"], "connecting");

        node.set_tor(TorView { state: "connecting".into(), progress: 40, detail: String::new() });
        assert_eq!(*events.lock().unwrap(), ["health mainnet tor connecting", "health testnet tor connecting"], "routes do not follow Tor's state");
        events.lock().unwrap().clear();

        // The poller looks again once Tor is ready, as its checks while joining timed out.
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let woke = || rt.block_on(async { tokio::time::timeout(std::time::Duration::from_millis(20), node.wake().notified()).await.is_ok() });
        node.set_tor(TorView { state: "connecting".into(), progress: 60, detail: String::new() });
        assert!(!woke());
        node.set_tor(TorView { state: "ready".into(), progress: 100, detail: String::new() });
        assert!(woke(), "Tor became ready");
        node.set_tor(TorView { state: "connecting".into(), progress: 40, detail: String::new() });
        events.lock().unwrap().clear();

        // The same status again changes nothing; Tor blocked shows in health, not in routes.
        node.set_tor(TorView { state: "connecting".into(), progress: 40, detail: String::new() });
        node.set_tor(TorView { state: "blocked".into(), progress: 40, detail: "no network".into() });
        assert_eq!(*events.lock().unwrap(), ["health mainnet tor blocked", "health testnet tor blocked"]);
        assert_eq!(v(node.server_health("mainnet"))["tor"], json!({"state": "blocked", "progress": 40, "detail": "no network"}));

        // Tor down: its servers keep their routes, and a server on the user's network is still
        // reached directly.
        node.set_tor(TorView { state: "failed".into(), progress: 0, detail: "no network".into() });
        node.set_servers("testnet", r#"[{"id":"home","url":"192.168.1.20","operator":"me"},
                                         {"id":"testnet.zec.rocks","url":"https://testnet.zec.rocks:443","operator":"zec.rocks"}]"#);
        let rt = v(node.route_table("testnet"));
        assert_eq!((ids(&rt, "sync"), rt["proxy"].as_str()), (vec!["home".to_string(), "testnet.zec.rocks".to_string()], Some(BUILT_IN)));

        // The user's own Tor ignores the built-in one.
        node.set_proxy("mainnet", r#"{"proxy":"socks5h://127.0.0.1:9150","proxyRequired":true}"#);
        assert_eq!(v(node.route_table("mainnet"))["proxy"], "socks5h://127.0.0.1:9150");
        assert_eq!(v(node.server_health("mainnet"))["tor"], Value::Null);
    }

    #[test]
    fn tor_is_asked_for_only_while_a_network_uses_it() {
        let h = harness();
        let node = &h.node;
        assert!(node.uses_built_in_tor(), "the default");
        let own = r#"{"proxy": "socks5h://127.0.0.1:9150"}"#;
        assert_eq!(v(node.set_proxy("mainnet", own))["ok"], true);
        assert!(node.uses_built_in_tor(), "testnet still does");
        assert_eq!(v(node.set_proxy("testnet", r#"{"proxy": "direct"}"#))["ok"], true);
        assert!(!node.uses_built_in_tor());
        assert_eq!(v(node.set_proxy("testnet", r#"{"proxy": "tor"}"#))["ok"], true);
        assert!(node.uses_built_in_tor());
    }

    #[test]
    fn tor_module_replies() {
        let ok = |s: &str| TorView::from_reply(Ok(s.into()));
        let ready = ok(r#"{"ok":true,"state":"ready","progress":100,"detail":"fresh until 15:00","socks":null}"#);
        assert_eq!(ready, TorView { state: "ready".into(), progress: 100, detail: String::new() });
        let blocked = ok(r#"{"ok":true,"state":"blocked","progress":30,"detail":"can't reach relays","socks":"socks5h://127.0.0.1:5"}"#);
        assert_eq!((blocked.state.as_str(), blocked.detail.as_str()), ("blocked", "can't reach relays"));
        assert_eq!(ok(r#"{"ok":false,"error":"starting"}"#).state, "connecting");
        assert_eq!(ok(r#"{"ok":true,"state":"idle","progress":0,"detail":"","socks":"socks5h://127.0.0.1:5"}"#).state, "connecting");
        let failed = ok(r#"{"ok":false,"error":"tor config: bad dir"}"#);
        assert_eq!((failed.state.as_str(), failed.detail.as_str()), ("failed", "tor config: bad dir"));
        let unloaded = TorView::from_reply(Err("object_unavailable".into()));
        assert_eq!((unloaded.state.as_str(), unloaded.detail.as_str()), ("failed", "object_unavailable"));
    }

    #[test]
    fn identifying_syncs_directly_and_looks_up_over_tor() {
        let h = harness();
        assert_eq!(v(h.node.tor_use("mainnet")), json!({"ok": true, "network": "mainnet", "torUse": "identifying", "torUseChosen": false, "torUseMigrated": false}));
        let rt = v(h.node.route_table("mainnet"));
        assert_eq!((&rt["torUse"], &rt["directFor"], &rt["proxy"]), (&json!("identifying"), &json!(["sync", "tip"]), &json!(BUILT_IN)));
        assert_eq!(ids(&rt, "sync"), ["zec.rocks", "us.zec.stardust.rest"]);
        assert_eq!(ids(&rt, "details"), ids(&rt, "broadcast"));
        // A server set to skip Tor still takes its lookups over Tor; the switch is for `all`.
        let mut list = v(h.node.servers("mainnet"))["servers"].clone();
        list[0]["direct"] = json!(true);
        h.node.set_servers("mainnet", &list.to_string());
        assert_eq!(v(h.node.route_table("mainnet"))["direct"], json!([]));
        let (targets, _) = h.node.poll_plan();
        assert!(targets.iter().all(|t| t.proxy == BUILT_IN), "checks go through Tor");
        tor_everywhere(&h.node, "all");
        let rt = v(h.node.route_table("mainnet"));
        assert_eq!((&rt["directFor"], &rt["direct"]), (&json!([]), &json!(["https://zec.rocks:443"])));
        // Health says what the wallet uses Tor for, and that the user chose it.
        let health = v(h.node.server_health("mainnet"));
        assert_eq!((&health["torUse"], &health["torUseChosen"], &health["torUseMigrated"]), (&json!("all"), &json!(true), &json!(false)));
        assert_eq!(v(tor_everywhere(&h.node, "some"))["error"], "mode must be all, identifying or none");
    }

    #[test]
    fn nothing_goes_through_tor_with_none() {
        let h = harness();
        let onion = format!("http://{}.onion:9067", "a2".repeat(28));
        let list = json!([{"id": "testnet.zec.rocks", "url": "https://testnet.zec.rocks:443", "operator": "zec.rocks"},
                          {"id": "home", "url": "http://192.168.1.20:9067", "operator": "me"},
                          {"id": "onion", "url": onion, "operator": "them"}]);
        h.node.set_servers("testnet", &list.to_string());
        assert_eq!(v(tor_everywhere(&h.node, "none"))["torUse"], "none");
        assert!(h.take().contains(&"routes testnet".to_string()));
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((&rt["proxy"], &rt["direct"], &rt["directFor"]), (&json!(DIRECT), &json!(["https://testnet.zec.rocks:443"]), &json!([])));
        assert_eq!(ids(&rt, "sync"), ["testnet.zec.rocks", "home"]);
        // The stored Tor stays for later, but nothing asks it: the built-in Tor never starts.
        assert_eq!(v(h.node.servers("testnet"))["proxy"], BUILT_IN);
        assert!(!h.node.uses_built_in_tor());
        assert_eq!(v(h.node.server_health("testnet"))["tor"], Value::Null);
        let (targets, skipped) = h.node.poll_plan();
        assert!(targets.iter().all(|t| t.proxy == DIRECT));
        assert_eq!(skipped.iter().map(|(t, why)| (t.id.as_str(), *why)).collect::<Vec<_>>(), [("onion", TOR_OFF)]);
        // An onion service alone has no route.
        h.node.set_servers("testnet", &json!([{"id": "onion", "url": onion, "operator": "them"}]).to_string());
        assert_eq!(v(h.node.route_table("testnet"))["error"], TOR_OFF);
        // Use Tor for is for public servers: the local node's sends still go through Tor.
        h.node.apply_preset("testnet", "two-operators");
        h.node.set_local_node("testnet", true);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((rt["sync"][0]["url"].as_str(), &rt["proxy"], &rt["direct"]), (Some(LOCAL_NODE_URL), &json!(BUILT_IN), &json!([])));
        assert_eq!(ids(&rt, "broadcast"), ["testnet.zec.rocks", "tl.ombie.cash"]);
    }

    #[test]
    fn tor_use_is_locked_while_a_wallet_is_open() {
        let h = harness();
        assert_eq!(v(h.node.set_wallet_open("testnet", true))["walletOpen"], true);
        assert_eq!(v(h.node.set_tor_use("mainnet", "none"))["error"], LOCKED);
        assert_eq!(v(h.node.tor_use("mainnet"))["torUseChosen"], false);
        h.node.set_wallet_open("testnet", false);
        assert_eq!(v(h.node.set_tor_use("testnet", "none"))["ok"], true);
        // A mode that uses Tor gives that network the built-in Tor when it has none, and it
        // persists; the other network keeps its own, and is still to be asked.
        h.node.set_proxy("mainnet", r#"{"proxy":"direct","proxyRequired":false}"#);
        h.node.set_proxy("testnet", r#"{"proxy":"direct","proxyRequired":false}"#);
        assert_eq!(v(h.node.set_tor_use("mainnet", "identifying"))["torUseChosen"], true);
        assert_eq!((v(h.node.servers("mainnet"))["proxy"].as_str(), v(h.node.servers("testnet"))["proxy"].as_str()), (Some(BUILT_IN), Some(DIRECT)));
        let again = Node::open(Some(h._dir.path().join(crate::store::FILE_NAME)), Arc::new(|_| {}));
        assert_eq!(v(again.tor_use("mainnet")), json!({"ok": true, "network": "mainnet", "torUse": "identifying", "torUseChosen": true, "torUseMigrated": false}));
        assert_eq!(v(again.tor_use("testnet")), json!({"ok": true, "network": "testnet", "torUse": "none", "torUseChosen": true, "torUseMigrated": false}));
        assert_eq!(v(again.tor_use("moonnet"))["ok"], false);
        // The lock lives in memory: a node that starts again starts with no wallet open.
        assert_eq!(v(again.set_tor_use("testnet", "all"))["ok"], true);
        assert_eq!(v(h.node.set_wallet_open("moonnet", true))["ok"], false);
    }

    #[test]
    fn the_local_node_keeps_every_read_with_tor_for_what_identifies_you() {
        let h = harness();
        h.node.set_local_node("mainnet", true);
        let rt = v(h.node.route_table("mainnet"));
        for class in ["sync", "details", "taddr", "mempool", "tip"] {
            assert_eq!(rt[class][0]["url"], LOCAL_NODE_URL, "{class}");
        }
        // No class goes direct: the cross-check asks for tips, and it goes through Tor.
        assert_eq!((&rt["proxy"], &rt["directFor"], &rt["torUse"]), (&json!(BUILT_IN), &json!([]), &json!("identifying")));
        assert_eq!(ids(&rt, "broadcast"), ["zec.rocks", "us.zec.stardust.rest"]);
    }

    type Plan = (Vec<(String, String)>, Vec<(String, &'static str)>);

    /// Testnet's poll plan as (id, proxy) and (id, why).
    fn testnet_plan(node: &Node) -> Plan {
        let (targets, skipped) = node.poll_plan();
        let mine = |t: &Target| t.network == ZNetwork::Testnet;
        (
            targets.iter().filter(|t| mine(t)).map(|t| (t.id.clone(), t.proxy.clone())).collect(),
            skipped.iter().filter(|(t, _)| mine(t)).map(|(t, why)| (t.id.clone(), *why)).collect(),
        )
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn the_local_node_sends_and_checks_through_tor_whatever_use_tor_for_says() {
        let h = harness();
        // A public server set to skip Tor, one on the user's network, and an onion service.
        let onion = format!("http://{}.onion:9067", "a2".repeat(28));
        let list = json!([{"id": "testnet.zec.rocks", "url": "https://testnet.zec.rocks:443", "operator": "zec.rocks", "direct": true},
                          {"id": "home", "url": "http://192.168.1.20:9067", "operator": "me"},
                          {"id": "onion", "url": onion, "operator": "them"}]);
        tor_everywhere(&h.node, "all");
        assert_eq!(v(h.node.set_servers("testnet", &list.to_string()))["ok"], true);
        h.node.set_local_node("testnet", true);
        h.node.watch("testnet");
        assert_eq!(v(h.node.servers("testnet"))["localSends"], "servers");
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            // Broadcasts, the check that follows one, and the cross-check every 120 s: all through
            // the proxy, with no server and no class reached directly.
            assert_eq!((&rt["proxy"], &rt["direct"], &rt["directFor"]), (&json!(BUILT_IN), &json!([]), &json!([])), "{mode}");
            assert_eq!(ids(&rt, "broadcast"), ["testnet.zec.rocks", "home", "onion"], "{mode}");
            assert_eq!(rt["torUse"], mode);
            // The health checks too. Only the server on the user's network is direct: Tor can't reach it.
            let want = pairs(&[("testnet.zec.rocks", BUILT_IN), ("home", DIRECT), ("onion", BUILT_IN)]);
            assert_eq!(testnet_plan(&h.node), (want, vec![]), "{mode}");
            // So the built-in Tor is asked for, and health shows it, even with Use Tor for set to Nothing.
            assert!(h.node.uses_built_in_tor(), "{mode}");
            assert!(v(h.node.server_health("testnet"))["tor"].is_object(), "{mode}");
        }
        // The user's own Tor, when that is the one chosen.
        h.node.set_proxy("testnet", r#"{"proxy":"socks5h://127.0.0.1:9150"}"#);
        assert_eq!(v(h.node.route_table("testnet"))["proxy"], "socks5h://127.0.0.1:9150");
        assert!(!h.node.uses_built_in_tor());
        // With no Tor at all, only the server on the user's network is reached, never a public one.
        h.node.set_proxy("testnet", r#"{"proxy":"direct","proxyRequired":false}"#);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "broadcast"), &rt["proxy"], &rt["direct"]), (vec!["home".to_string()], &json!(DIRECT), &json!([])));
        let (targets, skipped) = testnet_plan(&h.node);
        assert_eq!((targets, skipped), (pairs(&[("home", DIRECT)]), vec![("testnet.zec.rocks".into(), NO_PROXY), ("onion".into(), NO_PROXY)]));
        // Public servers follow Use Tor for again once the local node is off.
        h.node.set_proxy("testnet", r#"{"proxy":"tor"}"#);
        h.node.set_local_node("testnet", false);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((&rt["proxy"], &rt["direct"]), (&json!(DIRECT), &json!(["https://testnet.zec.rocks:443"])));
    }

    #[test]
    fn through_your_node_no_server_is_contacted() {
        let h = harness();
        h.node.watch("testnet");
        h.node.set_local_node("testnet", true);
        assert_eq!(v(h.node.set_local_sends("testnet", "node"))["localSends"], "node");
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            for class in ["sync", "details", "taddr", "broadcast", "mempool", "tip"] {
                assert_eq!(ids(&rt, class), ["local"], "{mode} {class}");
            }
            assert_eq!((&rt["proxy"], &rt["crossCheck"], &rt["direct"]), (&json!(""), &json!(false), &json!([])), "{mode}");
            // No health check either, and the built-in Tor is not started for this network.
            assert_eq!(testnet_plan(&h.node), (vec![], vec![]), "{mode}");
            assert!(!h.node.uses_built_in_tor(), "{mode}");
            let health = v(h.node.server_health("testnet"));
            assert_eq!((&health["tor"], &health["servers"]), (&Value::Null, &json!([])), "{mode}");
        }
        // The list is kept: back on the servers, they send again.
        assert_eq!(v(h.node.servers("testnet"))["servers"].as_array().unwrap().len(), 3);
        h.node.set_local_sends("testnet", "servers");
        assert_eq!(ids(&v(h.node.route_table("testnet")), "broadcast"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        assert_eq!(v(h.node.set_local_sends("testnet", "peers"))["ok"], false);
        // It means nothing without the local node, and survives a restart.
        h.node.set_local_sends("testnet", "node");
        h.node.set_local_node("testnet", false);
        assert_eq!(ids(&v(h.node.route_table("testnet")), "broadcast"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        let again = Node::open(Some(h._dir.path().join(crate::store::FILE_NAME)), Arc::new(|_| {}));
        assert_eq!(v(again.servers("testnet"))["localSends"], "node");
    }

    #[test]
    fn your_own_server_takes_every_call_with_its_own_tor_switch() {
        let h = harness();
        h.node.watch("testnet");
        // Sending through it: no public server is contacted.
        assert_eq!(v(h.node.set_local_sends("testnet", "node"))["localSends"], "node");
        let list = v(h.node.servers("testnet"))["servers"].clone();
        assert!(v(h.node.set_chain_source("testnet", "own"))["error"].as_str().unwrap().contains("first"));
        let every = |rt: &Value| ["sync", "details", "taddr", "broadcast", "mempool", "tip"].iter().all(|c| ids(rt, c) == ["own"]);
        // On the user's network: direct, whatever Use Tor for says, and no Tor is started.
        let s = v(h.node.set_own_server("testnet", r#"{"url":"192.168.1.20"}"#));
        assert_eq!((&s["own"]["url"], &s["chainSource"]), (&json!("http://192.168.1.20:9067"), &json!("own")));
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            assert!(every(&rt), "{mode}: {rt}");
            assert_eq!((&rt["crossCheck"], &rt["directFor"]), (&json!(false), &json!([])), "{mode}");
            assert_eq!(testnet_plan(&h.node), (pairs(&[("own", DIRECT)]), vec![]), "{mode}");
            assert!(!h.node.uses_built_in_tor(), "{mode}");
        }
        // Elsewhere on the internet: through Tor by default, whatever Use Tor for says.
        let s = v(h.node.set_own_server("testnet", r#"{"url":"node.example.com:9067","label":"Mine"}"#));
        assert_eq!((&s["own"]["url"], &s["own"]["direct"], &s["own"]["label"]), (&json!("https://node.example.com:9067"), &json!(false), &json!("Mine")));
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            assert!(every(&rt), "{mode}");
            assert_eq!((&rt["proxy"], &rt["direct"], &rt["directFor"]), (&json!(BUILT_IN), &json!([]), &json!([])), "{mode}");
            assert_eq!(testnet_plan(&h.node), (pairs(&[("own", BUILT_IN)]), vec![]), "{mode}");
            assert!(h.node.uses_built_in_tor(), "{mode}");
        }
        // Its switch off: directly, whatever Use Tor for says.
        h.node.set_own_server("testnet", r#"{"url":"https://node.example.com:9067","tor":false}"#);
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            assert_eq!((&rt["direct"], &rt["directFor"]), (&json!(["https://node.example.com:9067"]), &json!([])), "{mode}");
            assert_eq!(testnet_plan(&h.node), (pairs(&[("own", DIRECT)]), vec![]), "{mode}");
            assert!(!h.node.uses_built_in_tor(), "{mode}");
        }
        // An onion service always takes Tor, and has no route without one.
        let onion = format!("http://{}.onion:9067", "a2".repeat(28));
        let s = v(h.node.set_own_server("testnet", &json!({"url": onion, "tor": false}).to_string()));
        assert_eq!(s["own"]["direct"], false);
        assert_eq!(v(h.node.route_table("testnet"))["proxy"], BUILT_IN);
        h.node.set_proxy("testnet", r#"{"proxy":"direct","proxyRequired":false}"#);
        assert_eq!(v(h.node.route_table("testnet"))["sync"], json!([]));
        assert_eq!(testnet_plan(&h.node), (vec![], vec![("own".into(), NO_PROXY)]));
        h.node.set_proxy("testnet", r#"{"proxy":"tor"}"#);
        // Plain http to a public host stays refused, and the list may not use its id.
        assert_eq!(v(h.node.set_own_server("testnet", r#"{"url":"http://node.example.com"}"#))["ok"], false);
        assert_eq!(v(h.node.set_servers("testnet", r#"[{"id":"own","url":"https://a.example","operator":"a"}]"#))["ok"], false);
        // Public sources bring the list back untouched; the address is kept for later.
        tor_everywhere(&h.node, "identifying");
        assert_eq!(v(h.node.set_chain_source("testnet", "public"))["chainSource"], "public");
        let back = v(h.node.servers("testnet"));
        assert_eq!((&back["servers"], back["own"]["url"].as_str()), (&list, Some(onion.as_str())));
        assert_eq!(ids(&v(h.node.route_table("testnet")), "sync"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        // The local node and the own server exclude each other.
        h.node.set_chain_source("testnet", "own");
        h.node.set_local_node("testnet", true);
        assert_eq!(v(h.node.servers("testnet"))["chainSource"], "local");
        h.node.set_chain_source("testnet", "own");
        let s = v(h.node.servers("testnet"));
        assert_eq!((&s["chainSource"], &s["localNode"]), (&json!("own"), &json!(false)));
        // It survives a restart, and an empty address forgets it.
        let again = Node::open(Some(h._dir.path().join(crate::store::FILE_NAME)), Arc::new(|_| {}));
        assert_eq!((again.servers("testnet"), again.route_table("testnet")), (h.node.servers("testnet"), h.node.route_table("testnet")));
        let s = v(h.node.set_own_server("testnet", r#"{"url":""}"#));
        assert_eq!((&s["own"], &s["chainSource"]), (&Value::Null, &json!("public")));
        assert_eq!(v(h.node.set_chain_source("testnet", "elsewhere"))["ok"], false);
    }

    #[test]
    fn your_own_server_reads_and_the_servers_send_over_tor() {
        let h = harness();
        h.node.watch("testnet");
        // A public server set to skip Tor, one on the user's network, and an onion service.
        let onion = format!("http://{}.onion:9067", "a2".repeat(28));
        let list = json!([{"id": "testnet.zec.rocks", "url": "https://testnet.zec.rocks:443", "operator": "zec.rocks", "direct": true},
                          {"id": "home", "url": "http://192.168.1.20:9067", "operator": "me"},
                          {"id": "onion", "url": onion, "operator": "them"}]);
        tor_everywhere(&h.node, "all");
        assert_eq!(v(h.node.set_servers("testnet", &list.to_string()))["ok"], true);
        let s = v(h.node.set_own_server("testnet", r#"{"url":"192.168.2.30"}"#));
        assert_eq!(s["chainSource"], "own");
        let s = v(h.node.servers("testnet"));
        assert_eq!((&s["localSends"], &s["localSendsFor"]), (&json!("servers"), &json!(["local", "own"])));
        let reads = |rt: &Value| ["sync", "details", "taddr", "mempool", "tip"].iter().all(|c| ids(rt, c) == ["own"]);
        // Reads from your server on your network, directly; sends, their checks and the health
        // checks through Tor whatever Use Tor for and a server's own switch say.
        for mode in ["all", "identifying", "none"] {
            tor_everywhere(&h.node, mode);
            let rt = v(h.node.route_table("testnet"));
            assert!(reads(&rt), "{mode}: {rt}");
            assert_eq!(ids(&rt, "broadcast"), ["testnet.zec.rocks", "home", "onion"], "{mode}");
            assert_eq!((&rt["proxy"], &rt["direct"], &rt["directFor"], &rt["crossCheck"]),
                       (&json!(BUILT_IN), &json!([]), &json!([]), &json!(false)), "{mode}");
            let want = pairs(&[("own", DIRECT), ("testnet.zec.rocks", BUILT_IN), ("home", DIRECT), ("onion", BUILT_IN)]);
            assert_eq!(testnet_plan(&h.node), (want, vec![]), "{mode}");
            assert!(h.node.uses_built_in_tor(), "{mode}");
            let health = v(h.node.server_health("testnet"));
            assert_eq!(health["servers"].as_array().unwrap().len(), 4, "{mode}");
        }
        // Your server on the internet with its switch off: in `direct`, while sends keep Tor.
        h.node.set_own_server("testnet", r#"{"url":"https://node.example.com:9067","tor":false}"#);
        let rt = v(h.node.route_table("testnet"));
        assert!(reads(&rt));
        assert_eq!((&rt["proxy"], &rt["direct"]), (&json!(BUILT_IN), &json!(["https://node.example.com:9067"])));
        assert_eq!(testnet_plan(&h.node).0[..2], pairs(&[("own", DIRECT), ("testnet.zec.rocks", BUILT_IN)]));
        // With no Tor, only the server on the user's network sends, and your server needs its switch off.
        h.node.set_proxy("testnet", r#"{"proxy":"direct","proxyRequired":false}"#);
        let rt = v(h.node.route_table("testnet"));
        assert!(reads(&rt));
        assert_eq!((ids(&rt, "broadcast"), &rt["proxy"]), (vec!["home".to_string()], &json!(DIRECT)));
        h.node.set_own_server("testnet", r#"{"url":"https://node.example.com:9067","tor":true}"#);
        assert_eq!(v(h.node.route_table("testnet"))["sync"], json!([]));
        h.node.set_proxy("testnet", r#"{"proxy":"tor"}"#);
        // No server that sends is on: your server sends, as it did before the choice.
        h.node.set_servers("testnet", r#"[{"id":"a","url":"https://a.example","operator":"x","classes":["sync","tip"]}]"#);
        let rt = v(h.node.route_table("testnet"));
        assert_eq!((ids(&rt, "broadcast"), &rt["proxy"]), (vec!["own".to_string()], &json!(BUILT_IN)));
        assert_eq!(testnet_plan(&h.node).0, pairs(&[("own", BUILT_IN), ("a", BUILT_IN)]));
        // Through your server: no public server is contacted.
        h.node.set_servers("testnet", &list.to_string());
        h.node.set_local_sends("testnet", "node");
        let rt = v(h.node.route_table("testnet"));
        assert!(reads(&rt) && ids(&rt, "broadcast") == ["own"]);
        assert_eq!(testnet_plan(&h.node), (pairs(&[("own", BUILT_IN)]), vec![]));
        assert_eq!(v(h.node.server_health("testnet"))["servers"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn only_the_watched_network_is_polled() {
        let h = harness();
        let polled = |n: &Node| n.poll_plan().0.iter().map(|t| t.network.name()).collect::<std::collections::BTreeSet<_>>();
        // Until a backend says, every network.
        assert_eq!(polled(&h.node), ["mainnet", "testnet"].into());
        assert!(h.node.uses_built_in_tor());
        assert_eq!(v(h.node.watch("testnet"))["watching"], "testnet");
        assert_eq!(polled(&h.node), ["testnet"].into());
        // No wallet open: no server is asked, and tor_module is left to idle.
        assert_eq!(v(h.node.watch(""))["watching"], Value::Null);
        assert!(polled(&h.node).is_empty() && h.node.poll_plan().1.is_empty());
        assert!(!h.node.uses_built_in_tor());
        assert_eq!(v(h.node.watch("moonnet"))["ok"], false);
    }

    #[test]
    fn coexistence_switching_and_hybrid_pruned_routing() {
        let h = harness();
        h.node.set_local_provider(ZEBRAD_MODULE, Arc::new(FakeLocal(json!({"state": "stopped", "network": ""}))));
        h.node.set_local_provider(
            ZAKURAD_MODULE,
            Arc::new(FakeLocal(json!({
                "state": "running",
                "network": "Testnet",
                "height": 450_500,
                "pruned": true,
                "storageMode": "pruned",
                "lowestRetainedHeight": 440_500,
                "diskUsageBytes": 12_000_000_000_i64,
            }))),
        );
        h.node.set_local_node("testnet", true);
        h.take();

        // Auto mode picks zakurad_module when only it is running on testnet, and advertises hybrid fallback.
        let ln = v(h.node.local_node("testnet"));
        assert_eq!((&ln["available"], &ln["module"], &ln["url"]), (&json!(true), &json!(ZAKURAD_MODULE), &json!(ZAKURA_NODE_URL)));
        assert_eq!(ln["nodes"].as_array().unwrap().len(), 2);
        assert!(h.take().contains(&"routes testnet".to_string()));

        // Pruned history stays unread until the user allows the public servers for it.
        let rt = v(h.node.route_table("testnet"));
        assert_eq!(rt["sync"][0]["url"], ZAKURA_NODE_URL);
        assert_eq!(rt["localPruned"], true);
        assert!(rt.get("fallbackSync").is_none() && rt.get("fallbackTaddr").is_none());
        assert_eq!(v(h.node.set_pruned_fallback("testnet", true))["prunedFallback"], true);
        assert_eq!(v(h.node.servers("testnet"))["prunedFallback"], true);

        let rt = v(h.node.route_table("testnet"));
        assert_eq!(rt["sync"][0]["url"], ZAKURA_NODE_URL);
        assert_eq!(rt["localPruned"], true);
        assert_eq!(rt["lowestRetainedHeight"], 440_500);
        assert_eq!(ids(&rt, "fallbackSync"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        assert_eq!(ids(&rt, "fallbackDetails"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        assert_eq!(ids(&rt, "fallbackTaddr"), ["testnet.zec.rocks", "tl.ombie.cash"]);
        assert_eq!(rt["proxy"], BUILT_IN);

        // Switching explicitly to zebrad_module when both coexist uses logos://zebrad_module and clears pruned flag.
        h.node.set_local_provider(ZEBRAD_MODULE, Arc::new(FakeLocal(json!({"state": "running", "network": "Testnet", "height": 450_500}))));
        let ln = v(h.node.local_node("testnet"));
        assert_eq!(ln["module"], ZEBRAD_MODULE);
        assert_eq!(v(h.node.set_local_node_module("testnet", ZAKURAD_MODULE))["localNodeModule"], ZAKURAD_MODULE);
        assert_eq!(v(h.node.route_table("testnet"))["sync"][0]["url"], ZAKURA_NODE_URL);
        assert_eq!(v(h.node.set_local_node_module("testnet", ZEBRAD_MODULE))["localNodeModule"], ZEBRAD_MODULE);
        let rt_zebra = v(h.node.route_table("testnet"));
        assert_eq!(rt_zebra["sync"][0]["url"], LOCAL_NODE_URL);
        assert!(rt_zebra.get("localPruned").is_none());
        assert!(rt_zebra.get("fallbackSync").is_none());

        // Invalid module name refused; localSends == "node" suppresses remote fallbacks.
        assert_eq!(v(h.node.set_local_node_module("testnet", "other_node"))["ok"], false);
        h.node.set_local_node_module("testnet", ZAKURAD_MODULE);
        h.node.set_local_sends("testnet", "node");
        let rt_private = v(h.node.route_table("testnet"));
        assert_eq!(rt_private["localPruned"], true);
        assert!(rt_private.get("fallbackSync").is_none());
        assert_eq!(rt_private["proxy"], "");
    }
}
