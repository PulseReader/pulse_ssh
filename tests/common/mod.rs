#![allow(dead_code)]

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use pulse_core::{Answer, Ask, Problem, Question, Secret, Server, SignIn};
use pulse_ssh::SshClient;
use russh::{
    Channel, ChannelId, MethodKind, MethodSet,
    keys::{
        Algorithm, PrivateKey, PublicKey, agent::server::Agent, key::safe_rng, ssh_key::LineEnding,
    },
    server::{self, Auth, ChannelOpenHandle, Msg, Session},
};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use tokio::{
    net::{TcpListener, TcpStream},
    runtime::Runtime,
    task::AbortHandle,
};

pub const PASSWORD: &str = "correct horse";

pub fn folder(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pulse-ssh-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

pub fn new_key() -> PrivateKey {
    PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap()
}

pub fn write_key(key: &PrivateKey, path: &Path, passphrase: Option<&str>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let written = match passphrase {
        Some(passphrase) => key.encrypt(&mut safe_rng(), passphrase).unwrap(),
        None => key.clone(),
    };
    written.write_openssh_file(path, LineEnding::LF).unwrap();
}

#[derive(Clone, Default)]
pub struct Rules {
    pub password: bool,
    pub interactive: bool,
    pub keys: Vec<PublicKey>,
}

#[derive(Default)]
pub struct Tried {
    pub passwords: AtomicUsize,
    pub keys: AtomicUsize,
}

pub struct Files {
    home: PathBuf,
    open: HashMap<Vec<u8>, Opened>,
    next: u64,
}

enum Opened {
    File(fs::File),
    Folder(Option<Vec<File>>),
}

fn attributes(found: &fs::Metadata) -> FileAttributes {
    FileAttributes::from(found)
}

fn failed(error: std::io::Error) -> StatusCode {
    match error.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

impl Files {
    fn keep(&mut self, id: u32, opened: Opened) -> Handle {
        self.next += 1;
        let handle = self.next.to_string();
        self.open.insert(handle.clone().into_bytes(), opened);
        Handle {
            id,
            handle: handle.into(),
        }
    }
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusCode> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusCode> {
        let path = if path == "." {
            self.home.to_string_lossy().into_owned()
        } else {
            path
        };
        Ok(Name {
            id,
            files: vec![File::dummy(path)],
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, StatusCode> {
        let mut found = vec![File::dummy("."), File::dummy("..")];
        for entry in fs::read_dir(&path).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let attrs = attributes(&fs::symlink_metadata(entry.path()).map_err(failed)?);
            found.push(File::new(
                entry.file_name().to_string_lossy().into_owned(),
                attrs,
            ));
        }
        Ok(self.keep(id, Opened::Folder(Some(found))))
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, StatusCode> {
        let Some(Opened::Folder(found)) = self.open.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        match found.take() {
            Some(files) => Ok(Name { id, files }),
            None => Err(StatusCode::Eof),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        if path.contains("secret") {
            return Err(StatusCode::PermissionDenied);
        }
        let file = fs::File::open(path).map_err(failed)?;
        Ok(self.keep(id, Opened::File(file)))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, StatusCode> {
        self.open.remove(handle.as_bytes());
        Ok(done(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, StatusCode> {
        let Some(Opened::File(file)) = self.open.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        file.seek(SeekFrom::Start(offset)).map_err(failed)?;
        let mut data = Vec::new();
        file.take(u64::from(len.min(32 * 1024)))
            .read_to_end(&mut data)
            .map_err(failed)?;
        if data.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Data { id, data })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusCode> {
        let attrs = attributes(&fs::metadata(path).map_err(failed)?);
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, StatusCode> {
        let attrs = attributes(&fs::symlink_metadata(path).map_err(failed)?);
        Ok(Attrs { id, attrs })
    }
}

struct Connection {
    rules: Rules,
    tried: Arc<Tried>,
    home: PathBuf,
    channels: HashMap<ChannelId, Channel<Msg>>,
    asked: HashSet<String>,
}

fn refuse() -> Auth {
    Auth::reject()
}

impl server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        self.tried.keys.fetch_add(1, Ordering::SeqCst);
        let known = self
            .rules
            .keys
            .iter()
            .any(|held| held.key_data() == key.public_key.key_data());
        Ok(if known { Auth::Accept } else { refuse() })
    }

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, russh::Error> {
        self.tried.passwords.fetch_add(1, Ordering::SeqCst);
        Ok(if self.rules.password && password == PASSWORD {
            Auth::Accept
        } else {
            refuse()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        if !self.rules.interactive {
            return Ok(refuse());
        }
        let Some(mut response) = response else {
            self.asked.insert(user.into());
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            });
        };
        let right = response
            .next()
            .is_some_and(|given| given.as_ref() == PASSWORD.as_bytes());
        Ok(if right { Auth::Accept } else { refuse() })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        let address = format!("{host}:{port}");
        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(mut onward) = TcpStream::connect(address).await {
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut onward).await;
            }
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        match self.channels.remove(&id).filter(|_| name == "sftp") {
            Some(channel) => {
                session.channel_success(id)?;
                let files = Files {
                    home: self.home.clone(),
                    open: HashMap::new(),
                    next: 0,
                };
                russh_sftp::server::run(channel.into_stream(), files).await;
            }
            None => session.channel_failure(id)?,
        }
        Ok(())
    }
}

pub struct TestServer {
    pub runtime: Runtime,
    pub address: SocketAddr,
    pub host_key: PublicKey,
    pub tried: Arc<Tried>,
    links: Arc<Mutex<Vec<AbortHandle>>>,
    down: Arc<AtomicBool>,
}

impl TestServer {
    pub fn start(home: &Path, rules: Rules) -> Self {
        let runtime = Runtime::new().unwrap();
        let key = new_key();
        let host_key = key.public_key().clone();
        let mut methods = MethodSet::empty();
        if rules.password {
            methods.push(MethodKind::Password);
        }
        if rules.interactive {
            methods.push(MethodKind::KeyboardInteractive);
        }
        if !rules.keys.is_empty() {
            methods.push(MethodKind::PublicKey);
        }
        let config = Arc::new(server::Config {
            keys: vec![key],
            methods,
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let tried = Arc::new(Tried::default());
        let links: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let down = Arc::new(AtomicBool::new(false));
        let home = home.to_path_buf();
        let address = runtime.block_on(async {
            let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let behind = inner.local_addr().unwrap();
            let outer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = outer.local_addr().unwrap();
            let tried = tried.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = inner.accept().await {
                    let connection = Connection {
                        rules: rules.clone(),
                        tried: tried.clone(),
                        home: home.clone(),
                        channels: HashMap::new(),
                        asked: HashSet::new(),
                    };
                    let config = config.clone();
                    tokio::spawn(async move {
                        if let Ok(session) = server::run_stream(config, socket, connection).await {
                            let _ = session.await;
                        }
                    });
                }
            });
            let links = links.clone();
            let down = down.clone();
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = outer.accept().await {
                    if down.load(Ordering::SeqCst) {
                        continue;
                    }
                    let task = tokio::spawn(async move {
                        let mut onward = TcpStream::connect(behind).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut onward).await;
                    });
                    links.lock().unwrap().push(task.abort_handle());
                }
            });
            address
        });
        Self {
            runtime,
            address,
            host_key,
            tried,
            links,
            down,
        }
    }

    pub fn cut(&self) {
        self.down.store(true, Ordering::SeqCst);
        for link in self.links.lock().unwrap().drain(..) {
            link.abort();
        }
    }

    pub fn open(&self) -> usize {
        let links = self.links.lock().unwrap();
        links.iter().filter(|link| !link.is_finished()).count()
    }

    pub fn restore(&self) {
        self.down.store(false, Ordering::SeqCst);
    }

    pub fn server(&self, sign_in: SignIn) -> Server {
        Server {
            name: "test".into(),
            host: "127.0.0.1".into(),
            port: self.address.port(),
            user: "tester".into(),
            sign_in,
        }
    }
}

#[derive(Default)]
pub struct Asked {
    pub questions: Mutex<Vec<Question>>,
    pub told: Mutex<Vec<Problem>>,
    pub trust: bool,
    pub secret: Option<String>,
}

impl Asked {
    pub fn trusting(secret: Option<&str>) -> Self {
        Self {
            trust: true,
            secret: secret.map(Into::into),
            ..Default::default()
        }
    }

    pub fn count(&self) -> usize {
        self.questions.lock().unwrap().len()
    }
}

impl Ask for Asked {
    fn ask(&self, question: Question) -> Option<Answer> {
        self.questions.lock().unwrap().push(question.clone());
        match question {
            Question::TrustServer { .. } => self.trust.then_some(Answer::Trust),
            _ => Some(match &self.secret {
                Some(secret) => Answer::Secret(Secret::new(secret.clone())),
                None => Answer::Cancel,
            }),
        }
    }

    fn tell(&self, problem: Problem) {
        self.told.lock().unwrap().push(problem);
    }
}

pub fn client(home: &Path) -> SshClient {
    fs::create_dir_all(home.join(".ssh")).unwrap();
    SshClient::at(home, "tester")
}

#[derive(Clone)]
pub struct Willing;

impl Agent for Willing {}

pub fn agent(runtime: &Runtime, socket: &Path, key: &PrivateKey) {
    runtime.block_on(async {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let incoming = futures_util::stream::unfold(listener, |listener| async {
            let stream = listener.accept().await.map(|(stream, _)| stream);
            Some((stream, listener))
        });
        tokio::spawn(russh::keys::agent::server::serve(
            Box::pin(incoming),
            Willing,
        ));
        let mut agent = russh::keys::agent::client::AgentClient::connect_uds(socket)
            .await
            .unwrap();
        agent.add_identity(key, &[]).await.unwrap();
    });
}
