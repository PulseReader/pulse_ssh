use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use pulse_core::{Answer, Ask, Problem, ProblemKind, Question, Server, SignIn};
use russh::{
    Channel, MethodKind, MethodSet,
    client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse, Msg},
    keys::{
        self, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
        PublicKeyOrCertificate, agent::client::AgentClient, known_hosts,
    },
};
use russh_sftp::client::RawSftpSession;
use tokio::{net::TcpStream, time::timeout};

use crate::{
    client::Setup,
    config::{Entry, SshConfig, expand},
};

const DEFAULT_KEYS: [&str; 3] = ["~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"];
const DEEPEST: usize = 8;
const KEEPALIVE: Duration = Duration::from_secs(5);
const AGENT: Duration = Duration::from_secs(10);
const SIGNING: Duration = Duration::from_secs(60);
const REPLY_SECONDS: u64 = 20;

struct Hop {
    name: String,
    host: String,
    port: u16,
    user: String,
    sign_in: SignIn,
    entry: Entry,
    as_written: bool,
    jump: bool,
}

#[derive(Default)]
enum Seen {
    #[default]
    Nothing,
    Unknown(PublicKey),
    Changed(usize),
    Certificate,
}

struct Checker {
    recorded: Vec<(usize, PublicKey)>,
    trusted: Option<PublicKey>,
    seen: Arc<Mutex<Seen>>,
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        offered: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let PublicKeyOrCertificate::PublicKey { key, .. } = offered else {
            *seen = Seen::Certificate;
            return Ok(false);
        };
        let same = |other: &PublicKey| other.key_data() == key.key_data();
        if self.recorded.iter().any(|(_, known)| same(known)) {
            return Ok(true);
        }
        if let Some((line, _)) = self.recorded.first() {
            *seen = Seen::Changed(*line);
            return Ok(false);
        }
        if self.trusted.as_ref().is_some_and(same) {
            return Ok(true);
        }
        *seen = Seen::Unknown(key.clone());
        Ok(false)
    }
}

pub(crate) struct Link {
    handle: Handle<Checker>,
    _jumps: Vec<Handle<Checker>>,
    pub sftp: RawSftpSession,
    pub home: String,
}

impl Link {
    pub fn closed(&self) -> bool {
        self.handle.is_closed()
    }

    pub async fn session(&self) -> Option<Channel<Msg>> {
        self.handle.channel_open_session().await.ok()
    }

    pub async fn open(
        setup: &Setup,
        config: &SshConfig,
        server: &Server,
        entry: Entry,
        as_written: bool,
        ask: &dyn Ask,
    ) -> Result<Self, Problem> {
        let mut hops = Vec::new();
        if let Some(jumps) = &entry.proxy_jump {
            route(setup, config, jumps, 0, &mut hops)?;
        }
        hops.push(Hop {
            name: server.name.clone(),
            host: server.host.clone(),
            port: server.port,
            user: server.user.clone(),
            sign_in: server.sign_in.clone(),
            entry,
            as_written,
            jump: false,
        });
        let mut handles: Vec<Handle<Checker>> = Vec::new();
        for hop in &hops {
            let mut handle = session(setup, hop, handles.last(), ask).await?;
            authenticate(setup, hop, &mut handle, ask).await?;
            handles.push(handle);
        }
        let Some(handle) = handles.pop() else {
            return Err(unreachable(&server.host));
        };
        let (sftp, home) = timeout(setup.patience, files(&handle))
            .await
            .ok()
            .flatten()
            .ok_or_else(|| {
                Problem::new(
                    ProblemKind::NotAllowed,
                    format!("{} doesn’t allow reading files over SFTP.", server.name),
                    "Ask whoever runs the server to turn SFTP on.",
                )
            })?;
        Ok(Self {
            handle,
            _jumps: handles,
            sftp,
            home,
        })
    }
}

async fn files(handle: &Handle<Checker>) -> Option<(RawSftpSession, String)> {
    let channel = handle.channel_open_session().await.ok()?;
    channel.request_subsystem(true, "sftp").await.ok()?;
    let sftp = RawSftpSession::new(channel.into_stream());
    sftp.set_timeout(REPLY_SECONDS);
    sftp.init().await.ok()?;
    let home = sftp.realpath(".").await.ok()?;
    let home = home.files.first()?;
    let home = String::from_utf8_lossy(home.filename.as_bytes()).into_owned();
    Some((sftp, home))
}

fn route(
    setup: &Setup,
    config: &SshConfig,
    jumps: &str,
    depth: usize,
    hops: &mut Vec<Hop>,
) -> Result<(), Problem> {
    if jumps.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    for spec in jumps.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let spec = spec.strip_prefix("ssh://").unwrap_or(spec);
        let (user, rest) = match spec.rsplit_once('@') {
            Some((user, rest)) => (Some(user.to_string()), rest),
            None => (None, spec),
        };
        let (alias, port) = match rest.rsplit_once(':') {
            Some((alias, port)) if port.parse::<u16>().is_ok() && !alias.ends_with(':') => {
                (alias, port.parse().ok())
            }
            _ => (rest, None),
        };
        let alias = alias.trim_start_matches('[').trim_end_matches(']');
        let entry = config.lookup(alias);
        if depth >= DEEPEST || hops.len() >= DEEPEST {
            return Err(Problem::new(
                ProblemKind::Unreachable,
                "The ProxyJump settings lead round in a circle.",
                "Check ProxyJump in ~/.ssh/config.",
            ));
        }
        if hops.is_empty()
            && let Some(before) = &entry.proxy_jump
        {
            route(setup, config, before, depth + 1, hops)?;
        }
        let host = entry.host.clone().unwrap_or_else(|| alias.to_string());
        let user = user
            .or_else(|| entry.user.clone())
            .unwrap_or_else(|| setup.user.clone());
        let sign_in = match entry.identity_files.first() {
            Some(file) => SignIn::KeyFile(expand(file, &setup.home, &host, &user)),
            None => SignIn::Agent,
        };
        hops.push(Hop {
            name: alias.to_string(),
            port: port.or(entry.port).unwrap_or(22),
            host,
            user,
            sign_in,
            entry,
            as_written: true,
            jump: true,
        });
    }
    Ok(())
}

pub(crate) fn trusted(setup: &Setup, host: &str, port: u16) -> bool {
    let host = host.to_lowercase();
    [Some(setup.known_hosts()), setup.system_hosts.clone()]
        .into_iter()
        .flatten()
        .any(|path| {
            known_hosts::known_host_keys_path(&host, port, path).is_ok_and(|keys| !keys.is_empty())
        })
}

fn recorded(setup: &Setup, hop: &Hop) -> Result<Vec<(usize, PublicKey)>, Problem> {
    let host = hop.host.to_lowercase();
    let read = |path: &Path| known_hosts::known_host_keys_path(&host, hop.port, path);
    let path = setup.known_hosts();
    let mut found = read(&path).map_err(|_| {
        Problem::new(
            ProblemKind::Unreadable,
            format!("{} has a line that can’t be read.", path.display()),
            format!("Fix or remove the line for {}.", hop.host),
        )
    })?;
    if let Some(system) = &setup.system_hosts {
        found.extend(read(system).unwrap_or_default());
    }
    Ok(found)
}

fn same_kind(a: &Algorithm, b: &Algorithm) -> bool {
    matches!((a, b), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })) || a == b
}

fn settings(recorded: &[(usize, PublicKey)]) -> client::Config {
    let mut config = client::Config {
        keepalive_interval: Some(KEEPALIVE),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    };
    let mut wanted = config.preferred.key.to_vec();
    wanted.sort_by_key(|algorithm| {
        !recorded
            .iter()
            .any(|(_, key)| same_kind(&key.algorithm(), algorithm))
    });
    config.preferred.key = Cow::Owned(wanted);
    config
}

async fn session(
    setup: &Setup,
    hop: &Hop,
    via: Option<&Handle<Checker>>,
    ask: &dyn Ask,
) -> Result<Handle<Checker>, Problem> {
    let mut trusted: Option<PublicKey> = None;
    loop {
        let recorded = recorded(setup, hop)?;
        let config = Arc::new(settings(&recorded));
        let seen = Arc::new(Mutex::new(Seen::Nothing));
        let checker = Checker {
            recorded,
            trusted: trusted.clone(),
            seen: seen.clone(),
        };
        let connected = match via {
            None => {
                let address = (hop.host.as_str(), hop.port);
                let socket = timeout(setup.patience, TcpStream::connect(address))
                    .await
                    .map_err(|_| unreachable(&hop.host))?
                    .map_err(|error| refused(&hop.host, &error))?;
                let _ = socket.set_nodelay(true);
                timeout(
                    setup.patience,
                    client::connect_stream(config, socket, checker),
                )
                .await
            }
            Some(jump) => {
                let channel = timeout(
                    setup.patience,
                    jump.channel_open_direct_tcpip(
                        hop.host.clone(),
                        hop.port.into(),
                        "127.0.0.1",
                        0,
                    ),
                )
                .await
                .map_err(|_| unreachable(&hop.host))?
                .map_err(|_| unreachable(&hop.host))?;
                timeout(
                    setup.patience,
                    client::connect_stream(config, channel.into_stream(), checker),
                )
                .await
            }
        };
        if let Ok(Ok(handle)) = connected {
            return Ok(handle);
        }
        let seen = std::mem::take(&mut *seen.lock().unwrap_or_else(PoisonError::into_inner));
        match seen {
            Seen::Unknown(key) if trusted.is_none() => {
                let question = Question::TrustServer {
                    server: hop.name.clone(),
                    key_type: key.algorithm().as_str().to_string(),
                    fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                };
                if !matches!(ask.ask(question), Some(Answer::Trust)) {
                    return Err(Problem::new(
                        ProblemKind::NotAllowed,
                        format!("{} wasn’t trusted, so nothing was sent to it.", hop.name),
                        "Connect again to see its fingerprint.",
                    ));
                }
                let host = hop.host.to_lowercase();
                let path = setup.known_hosts();
                if known_hosts::learn_known_hosts_path(&host, hop.port, &key, &path).is_err() {
                    ask.tell(Problem::new(
                        ProblemKind::NotAllowed,
                        format!("{} couldn’t be written.", path.display()),
                        "You’ll be asked about this server again next time.",
                    ));
                }
                trusted = Some(key);
            }
            Seen::Unknown(_) => return Err(changed(&hop.name, None)),
            Seen::Changed(line) => return Err(changed(&hop.name, Some(line))),
            Seen::Certificate => {
                return Err(Problem::new(
                    ProblemKind::NotAllowed,
                    format!(
                        "{} identifies itself with a certificate, which PulseReader can’t check yet.",
                        hop.name
                    ),
                    "Connect to a server with an ordinary host key.",
                ));
            }
            Seen::Nothing => return Err(unreachable(&hop.host)),
        }
    }
}

struct Signing<'a> {
    hop: &'a Hop,
    methods: MethodSet,
}

async fn authenticate(
    setup: &Setup,
    hop: &Hop,
    handle: &mut Handle<Checker>,
    ask: &dyn Ask,
) -> Result<(), Problem> {
    let lost = |_| lost(&hop.name);
    let methods = match handle
        .authenticate_none(hop.user.clone())
        .await
        .map_err(lost)?
    {
        AuthResult::Success => return Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    let mut signing = Signing { hop, methods };
    let done = match &hop.sign_in {
        SignIn::Password if !signing.takes_passwords() => return Err(no_passwords(&hop.name)),
        SignIn::Password => password(&mut signing, handle, ask).await?,
        SignIn::Agent => {
            with_agent(setup, &mut signing, handle, &identities(setup, hop), false).await?
                || with_files(&mut signing, handle, ask, &identities(setup, hop), false).await?
                || password(&mut signing, handle, ask).await?
        }
        SignIn::KeyFile(chosen) => {
            let mut files = vec![chosen.clone()];
            if hop.as_written {
                files.extend(identities(setup, hop).into_iter().filter(|f| f != chosen));
            }
            with_agent(setup, &mut signing, handle, &files, !hop.as_written).await?
                || with_files(&mut signing, handle, ask, &files, true).await?
                || (hop.as_written && password(&mut signing, handle, ask).await?)
        }
    };
    if done { Ok(()) } else { Err(rejected(hop)) }
}

fn identities(setup: &Setup, hop: &Hop) -> Vec<PathBuf> {
    let named = &hop.entry.identity_files;
    let fill = |file: &str| expand(file, &setup.home, &hop.host, &hop.user);
    if named.is_empty() {
        DEFAULT_KEYS.iter().map(|file| fill(file)).collect()
    } else {
        named.iter().map(|file| fill(file)).collect()
    }
}

fn public_half(file: &Path) -> Option<PublicKey> {
    let mut beside = file.as_os_str().to_os_string();
    beside.push(".pub");
    keys::load_public_key(PathBuf::from(beside))
        .ok()
        .or_else(|| {
            keys::load_secret_key(file, None)
                .ok()
                .map(|key| key.public_key().clone())
        })
}

async fn rsa_hash(handle: &Handle<Checker>, algorithm: &Algorithm) -> Option<HashAlg> {
    if !matches!(algorithm, Algorithm::Rsa { .. }) {
        return None;
    }
    handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .unwrap_or(Some(HashAlg::Sha256))
}

impl Signing<'_> {
    fn allows(&self, method: MethodKind) -> bool {
        self.methods.contains(&method)
    }

    fn takes_passwords(&self) -> bool {
        self.allows(MethodKind::Password) || self.allows(MethodKind::KeyboardInteractive)
    }

    fn take(&mut self, result: AuthResult) -> bool {
        match result {
            AuthResult::Success => true,
            AuthResult::Failure {
                remaining_methods, ..
            } => {
                if !remaining_methods.is_empty() {
                    self.methods = remaining_methods;
                }
                false
            }
        }
    }
}

async fn with_agent(
    setup: &Setup,
    signing: &mut Signing<'_>,
    handle: &mut Handle<Checker>,
    files: &[PathBuf],
    only_files: bool,
) -> Result<bool, Problem> {
    if !signing.allows(MethodKind::PublicKey) {
        return Ok(false);
    }
    let hop = signing.hop;
    let socket = match hop.entry.identity_agent.as_deref() {
        Some(none) if none.eq_ignore_ascii_case("none") => None,
        Some("SSH_AUTH_SOCK") | None => setup.agent.clone(),
        Some(path) => Some(expand(path, &setup.home, &hop.host, &hop.user)),
    };
    let Some(socket) = socket else {
        return Ok(false);
    };
    let Ok(Ok(mut agent)) = timeout(AGENT, AgentClient::connect_uds(socket)).await else {
        return Ok(false);
    };
    let Ok(Ok(held)) = timeout(AGENT, agent.request_identities()).await else {
        return Ok(false);
    };
    let wanted: Vec<PublicKey> = files.iter().filter_map(|file| public_half(file)).collect();
    let is_wanted = |key: &PublicKey| wanted.iter().any(|w| w.key_data() == key.key_data());
    let mut offered: Vec<PublicKey> = held
        .iter()
        .map(|identity| identity.public_key().into_owned())
        .collect();
    offered.sort_by_key(|key| !is_wanted(key));
    if only_files || hop.entry.identities_only {
        offered.retain(is_wanted);
    }
    for key in offered {
        let hash = rsa_hash(handle, &key.algorithm()).await;
        let attempt = handle.authenticate_publickey_with(hop.user.clone(), key, hash, &mut agent);
        match timeout(SIGNING, attempt).await {
            Ok(Ok(result)) => {
                if signing.take(result) {
                    return Ok(true);
                }
            }
            Ok(Err(_)) => {}
            Err(_) => return Ok(false),
        }
        if handle.is_closed() {
            return Err(rejected(hop));
        }
        if !signing.allows(MethodKind::PublicKey) {
            break;
        }
    }
    Ok(false)
}

async fn with_files(
    signing: &mut Signing<'_>,
    handle: &mut Handle<Checker>,
    ask: &dyn Ask,
    files: &[PathBuf],
    may_unlock: bool,
) -> Result<bool, Problem> {
    let hop = signing.hop;
    for (ix, file) in files.iter().enumerate() {
        if !signing.allows(MethodKind::PublicKey) {
            break;
        }
        if !file.is_file() {
            if may_unlock && ix == 0 && !hop.as_written {
                return Err(Problem::new(
                    ProblemKind::NotFound,
                    format!("There’s no key at {}.", file.display()),
                    "Choose the private key file again.",
                ));
            }
            continue;
        }
        let key = match keys::load_secret_key(file, None) {
            Ok(key) => key,
            Err(keys::Error::KeyIsEncrypted) if may_unlock => unlock(ask, file)?,
            Err(_) => continue,
        };
        let hash = rsa_hash(handle, &key.algorithm()).await;
        let result = handle
            .authenticate_publickey(
                hop.user.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await
            .map_err(|_| rejected(hop))?;
        if signing.take(result) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unlock(ask: &dyn Ask, file: &Path) -> Result<PrivateKey, Problem> {
    let question = Question::Passphrase {
        key: file.to_path_buf(),
    };
    let Some(Answer::Secret(passphrase)) = ask.ask(question) else {
        return Err(cancelled());
    };
    keys::load_secret_key(file, Some(passphrase.reveal())).map_err(|_| {
        Problem::new(
            ProblemKind::SignInRefused,
            format!("That passphrase doesn’t open {}.", file.display()),
            "Connect again and type it once more.",
        )
    })
}

async fn password(
    signing: &mut Signing<'_>,
    handle: &mut Handle<Checker>,
    ask: &dyn Ask,
) -> Result<bool, Problem> {
    let hop = signing.hop;
    let plain = signing.allows(MethodKind::Password);
    if hop.jump || !signing.takes_passwords() {
        return Ok(false);
    }
    let question = Question::Password {
        server: hop.name.clone(),
        user: hop.user.clone(),
    };
    let Some(Answer::Secret(secret)) = ask.ask(question) else {
        return Err(cancelled());
    };
    if plain {
        let result = handle
            .authenticate_password(hop.user.clone(), secret.reveal())
            .await
            .map_err(|_| rejected(hop))?;
        if signing.take(result) {
            return Ok(true);
        }
        if !signing.allows(MethodKind::KeyboardInteractive) || handle.is_closed() {
            return Ok(false);
        }
    }
    let mut reply = handle
        .authenticate_keyboard_interactive_start(hop.user.clone(), None::<String>)
        .await
        .map_err(|_| rejected(hop))?;
    let mut answered = false;
    for _ in 0..DEEPEST {
        let responses = match reply {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                match prompts.as_slice() {
                    [] => Vec::new(),
                    [prompt] if !prompt.echo && !answered => {
                        answered = true;
                        vec![secret.reveal().to_string()]
                    }
                    _ => return Ok(false),
                }
            }
        };
        reply = handle
            .authenticate_keyboard_interactive_respond(responses)
            .await
            .map_err(|_| rejected(hop))?;
    }
    Ok(false)
}

fn unreachable(host: &str) -> Problem {
    Problem::new(
        ProblemKind::Unreachable,
        format!("{host} can’t be reached."),
        "Check the address and your network.",
    )
}

fn refused(host: &str, error: &io::Error) -> Problem {
    let mut problem = unreachable(host);
    if error.kind() == io::ErrorKind::ConnectionRefused {
        problem.next = "Check the port, and that SSH is running there.".into();
    }
    problem
}

fn lost(name: &str) -> Problem {
    Problem::new(
        ProblemKind::ConnectionLost,
        format!("The connection to {name} was lost."),
        "It’s tried again by itself.",
    )
}

fn changed(name: &str, line: Option<usize>) -> Problem {
    let next = match line {
        Some(line) => format!(
            "Nothing was sent. If you know why it changed, remove line {line} of known_hosts and connect again."
        ),
        None => "Nothing was sent. Find out why before connecting again.".into(),
    };
    Problem::new(
        ProblemKind::ServerKeyChanged,
        format!("{name}’s key isn’t the one saved for it."),
        next,
    )
}

fn cancelled() -> Problem {
    Problem::new(
        ProblemKind::SignInRefused,
        "Sign-in was cancelled.",
        "Connect again when you’re ready.",
    )
}

fn no_passwords(name: &str) -> Problem {
    Problem::new(
        ProblemKind::SignInRefused,
        format!("{name} doesn’t accept passwords."),
        "Sign in with the SSH agent or a key file instead.",
    )
}

fn rejected(hop: &Hop) -> Problem {
    let next = match hop.sign_in {
        SignIn::Password => "Check the user name and password.",
        SignIn::KeyFile(_) => "Check the user name and that the server has this key.",
        SignIn::Agent => "Check the user name and that your key is in the SSH agent.",
    };
    Problem::new(
        ProblemKind::SignInRefused,
        format!("{} didn’t accept the sign-in for {}.", hop.name, hop.user),
        next,
    )
}
