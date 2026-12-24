use keyring::{Entry, Error};
use pulse_core::{Problem, ProblemKind, Secret};

pub trait Vault: Send + Sync {
    fn read(&self, account: &str) -> Result<Option<Secret>, Problem>;
    fn save(&self, account: &str, secret: &Secret) -> Result<(), Problem>;
    fn forget(&self, account: &str) -> Result<(), Problem>;
}

pub struct Keyring {
    service: String,
}

impl Default for Keyring {
    fn default() -> Self {
        Self::new("PulseReader")
    }
}

impl Keyring {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, account: &str) -> Result<Entry, Error> {
        Entry::new(&self.service, account)
    }
}

fn problem(what: &str, error: Error) -> Problem {
    Problem::new(
        ProblemKind::NotAllowed,
        format!("{what}: {}.", error.to_string().trim_end_matches('.')),
        "Check that the system keyring is unlocked.",
    )
}

impl Vault for Keyring {
    fn read(&self, account: &str) -> Result<Option<Secret>, Problem> {
        match self.entry(account).and_then(|entry| entry.get_password()) {
            Ok(password) => Ok(Some(Secret::new(password))),
            Err(Error::NoEntry) => Ok(None),
            Err(error) => Err(problem("The saved password couldn’t be read", error)),
        }
    }

    fn save(&self, account: &str, secret: &Secret) -> Result<(), Problem> {
        self.entry(account)
            .and_then(|entry| entry.set_password(secret.reveal()))
            .map_err(|error| problem("The password couldn’t be saved", error))
    }

    fn forget(&self, account: &str) -> Result<(), Problem> {
        match self
            .entry(account)
            .and_then(|entry| entry.delete_credential())
        {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(error) => Err(problem("The saved password couldn’t be removed", error)),
        }
    }
}
