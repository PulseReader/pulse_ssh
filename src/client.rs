use std::{env, path::PathBuf, sync::Arc, time::Duration};

use pulse_core::{Ask, Place, Problem, Server, Servers, SignIn};
use pulse_sources::Unpacked;
use tokio::runtime::{Builder, Runtime};

use crate::{
    config::{SshConfig, expand},
    connect::{Link, trusted},
    files::SshPlace,
};

pub(crate) struct Setup {
    pub home: PathBuf,
    pub agent: Option<PathBuf>,
    pub user: String,
    pub unpacked: Arc<Unpacked>,
    pub system_hosts: Option<PathBuf>,
    pub patience: Duration,
    pub runtime: Runtime,
}

impl Setup {
    pub fn known_hosts(&self) -> PathBuf {
        self.home.join(".ssh/known_hosts")
    }
}

pub struct SshClient {
    setup: Arc<Setup>,
}

impl Default for SshClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SshClient {
    pub fn new() -> Self {
        let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let agent = env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
        let user = env::var("USER").unwrap_or_default();
        Self::with(
            home,
            agent,
            user,
            Some(PathBuf::from("/etc/ssh/ssh_known_hosts")),
        )
    }

    pub fn at(home: impl Into<PathBuf>, user: impl Into<String>) -> Self {
        Self::with(home.into(), None, user.into(), None)
    }

    pub fn trusts(&self, server: &Server) -> bool {
        trusted(&self.setup, &server.host, server.port)
    }

    fn with(
        home: PathBuf,
        agent: Option<PathBuf>,
        user: String,
        system_hosts: Option<PathBuf>,
    ) -> Self {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("pulse-ssh")
            .enable_all()
            .build()
            .expect("the SSH thread couldn’t be started");
        Self {
            setup: Arc::new(Setup {
                home,
                agent,
                user,
                unpacked: Arc::new(Unpacked::new()),
                system_hosts,
                patience: Duration::from_secs(15),
                runtime,
            }),
        }
    }

    fn server(&self, config: &SshConfig, alias: &str) -> Server {
        let entry = config.lookup(alias);
        let host = entry.host.unwrap_or_else(|| alias.to_string());
        let user = entry.user.unwrap_or_else(|| self.setup.user.clone());
        let sign_in = match entry.identity_files.first() {
            Some(file) => SignIn::KeyFile(expand(file, &self.setup.home, &host, &user)),
            None => SignIn::Agent,
        };
        Server {
            name: alias.to_string(),
            port: entry.port.unwrap_or(22),
            host,
            user,
            sign_in,
        }
    }
}

impl Servers for SshClient {
    fn known(&self) -> Vec<Server> {
        let config = SshConfig::load(&self.setup.home);
        config
            .aliases()
            .iter()
            .map(|alias| self.server(&config, alias))
            .collect()
    }

    fn connect(&self, server: &Server, ask: &dyn Ask) -> Result<Arc<dyn Place>, Problem> {
        let config = SshConfig::load(&self.setup.home);
        let derived = self.server(&config, &server.name);
        let entry = if derived.host == server.host {
            config.lookup(&server.name)
        } else {
            config.lookup(&server.host)
        };
        let as_written = derived == *server;
        let setup = &self.setup;
        let link = setup
            .runtime
            .block_on(Link::open(setup, &config, server, entry, as_written, ask))?;
        Ok(Arc::new(SshPlace::new(
            setup.clone(),
            Arc::new(link),
            server,
        )))
    }
}
