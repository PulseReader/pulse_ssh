use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use pulse_core::{
    Answer, Ask, Place, Problem, ProblemKind, Question, Secret, Server, Servers, SignIn,
};

use crate::Vault;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|broken| broken.into_inner())
}

fn password_account(server: &Server) -> String {
    format!("{}@{}:{}", server.user, server.host, server.port)
}

fn passphrase_account(key: &Path) -> String {
    format!("key {}", key.display())
}

fn account(server: &Server, question: &Question) -> Option<String> {
    match question {
        Question::Password { .. } => Some(password_account(server)),
        Question::Passphrase { key } => Some(passphrase_account(key)),
        Question::TrustServer { .. } | Question::SecretKey { .. } => None,
    }
}

pub struct Remembering<S> {
    servers: S,
    vault: Arc<dyn Vault>,
    saving: bool,
    rejected: Mutex<HashSet<String>>,
}

impl<S: Servers> Remembering<S> {
    pub fn new(servers: S, vault: Arc<dyn Vault>) -> Self {
        Self {
            servers,
            vault,
            saving: true,
            rejected: Mutex::default(),
        }
    }

    pub fn without_saving(mut self) -> Self {
        self.saving = false;
        self
    }

    pub fn forget(&self, server: &Server) -> Result<(), Problem> {
        if let SignIn::KeyFile(key) = &server.sign_in {
            self.vault.forget(&passphrase_account(key))?;
        }
        self.vault.forget(&password_account(server))
    }
}

impl<S: Servers> Servers for Remembering<S> {
    fn known(&self) -> Vec<Server> {
        self.servers.known()
    }

    fn connect(&self, server: &Server, ask: &dyn Ask) -> Result<Arc<dyn Place>, Problem> {
        let attempt = || Attempt {
            vault: self.vault.as_ref(),
            rejected: &self.rejected,
            server,
            ask,
            seen: Mutex::default(),
        };
        let mut current = attempt();
        let mut result = self.servers.connect(server, &current);
        let refused = |result: &Result<_, Problem>| matches!(result, Err(problem) if problem.kind == ProblemKind::SignInRefused);
        if refused(&result) {
            let seen = std::mem::take(&mut *lock(&current.seen));
            if !seen.cancelled && !seen.saved.is_empty() {
                for account in seen.saved {
                    if self.saving
                        && let Err(problem) = self.vault.forget(&account)
                    {
                        ask.tell(problem);
                    }
                    lock(&self.rejected).insert(account);
                }
                if seen.typed.is_empty() {
                    current = attempt();
                    result = self.servers.connect(server, &current);
                }
            }
        }
        if result.is_ok() {
            for (account, secret) in std::mem::take(&mut lock(&current.seen).typed) {
                lock(&self.rejected).remove(&account);
                if self.saving
                    && let Err(problem) = self.vault.save(&account, &secret)
                {
                    ask.tell(problem);
                }
            }
        }
        result
    }
}

#[derive(Default)]
struct Seen {
    saved: HashSet<String>,
    typed: HashMap<String, Secret>,
    cancelled: bool,
}

struct Attempt<'a> {
    vault: &'a dyn Vault,
    rejected: &'a Mutex<HashSet<String>>,
    server: &'a Server,
    ask: &'a dyn Ask,
    seen: Mutex<Seen>,
}

impl Attempt<'_> {
    fn saved(&self, account: &str) -> Option<Secret> {
        if lock(&self.seen).saved.contains(account) {
            lock(self.rejected).insert(account.into());
        }
        if lock(self.rejected).contains(account) {
            return None;
        }
        let secret = self.vault.read(account).ok().flatten()?;
        lock(&self.seen).saved.insert(account.into());
        Some(secret)
    }
}

impl Ask for Attempt<'_> {
    fn ask(&self, question: Question) -> Option<Answer> {
        let account = account(self.server, &question);
        if let Some(secret) = account.as_deref().and_then(|account| self.saved(account)) {
            return Some(Answer::Secret(secret));
        }
        let answer = self.ask.ask(question);
        let mut seen = lock(&self.seen);
        match (&answer, account) {
            (Some(Answer::Secret(secret)), Some(account)) => {
                seen.typed
                    .insert(account, Secret::new(secret.reveal().into()));
            }
            (Some(Answer::Cancel) | None, _) => seen.cancelled = true,
            _ => {}
        }
        answer
    }

    fn tell(&self, problem: Problem) {
        self.ask.tell(problem);
    }
}
