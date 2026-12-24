use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use pulse_core::{
    Answer, Ask, FileInfo, FileSet, Place, Problem, ProblemKind, Question, Reader, Secret, Server,
    Servers, SignIn,
};
use pulse_ssh::{Keyring, Remembering, Vault};

struct Nothing;

impl Place for Nothing {
    fn list(&self, _: &str) -> Result<Vec<FileInfo>, Problem> {
        Ok(Vec::new())
    }

    fn reader(&self, _: &FileSet) -> Result<Box<dyn Reader>, Problem> {
        Err(Problem::new(ProblemKind::NotFound, "Nothing to read.", ""))
    }
}

struct Host {
    password: &'static str,
    tries: usize,
}

impl Servers for Host {
    fn known(&self) -> Vec<Server> {
        Vec::new()
    }

    fn connect(&self, server: &Server, ask: &dyn Ask) -> Result<Arc<dyn Place>, Problem> {
        for _ in 0..self.tries {
            let question = match &server.sign_in {
                SignIn::KeyFile(key) => Question::Passphrase { key: key.clone() },
                _ => Question::Password {
                    server: server.name.clone(),
                    user: server.user.clone(),
                },
            };
            match ask.ask(question) {
                Some(Answer::Secret(secret)) if secret.reveal() == self.password => {
                    return Ok(Arc::new(Nothing));
                }
                Some(Answer::Secret(_)) => {}
                _ => break,
            }
        }
        Err(Problem::new(
            ProblemKind::SignInRefused,
            "Sign-in was refused.",
            "",
        ))
    }
}

#[derive(Default)]
struct Memory {
    held: Mutex<BTreeMap<String, String>>,
    broken: bool,
}

impl Memory {
    fn holding(account: &str, secret: &str) -> Arc<Self> {
        let memory = Self::default();
        memory
            .held
            .lock()
            .unwrap()
            .insert(account.into(), secret.into());
        Arc::new(memory)
    }

    fn get(&self, account: &str) -> Option<String> {
        self.held.lock().unwrap().get(account).cloned()
    }

    fn check(&self) -> Result<(), Problem> {
        match self.broken {
            true => Err(Problem::new(ProblemKind::NotAllowed, "Locked.", "")),
            false => Ok(()),
        }
    }
}

impl Vault for Memory {
    fn read(&self, account: &str) -> Result<Option<Secret>, Problem> {
        self.check()?;
        Ok(self.get(account).map(Secret::new))
    }

    fn save(&self, account: &str, secret: &Secret) -> Result<(), Problem> {
        self.check()?;
        self.held
            .lock()
            .unwrap()
            .insert(account.into(), secret.reveal().into());
        Ok(())
    }

    fn forget(&self, account: &str) -> Result<(), Problem> {
        self.check()?;
        self.held.lock().unwrap().remove(account);
        Ok(())
    }
}

#[derive(Default)]
struct User {
    types: Mutex<VecDeque<&'static str>>,
    asked: Mutex<usize>,
    told: Mutex<Vec<Problem>>,
}

impl User {
    fn types(words: &[&'static str]) -> Self {
        Self {
            types: Mutex::new(words.iter().copied().collect()),
            ..Self::default()
        }
    }

    fn asked(&self) -> usize {
        *self.asked.lock().unwrap()
    }
}

impl Ask for User {
    fn ask(&self, _: Question) -> Option<Answer> {
        *self.asked.lock().unwrap() += 1;
        match self.types.lock().unwrap().pop_front() {
            Some(word) => Some(Answer::Secret(Secret::new(word.into()))),
            None => Some(Answer::Cancel),
        }
    }

    fn tell(&self, problem: Problem) {
        self.told.lock().unwrap().push(problem);
    }
}

const ACCOUNT: &str = "reader@prod.example:22";

fn server(sign_in: SignIn) -> Server {
    Server {
        name: "prod".into(),
        host: "prod.example".into(),
        port: 22,
        user: "reader".into(),
        sign_in,
    }
}

fn host(vault: &Arc<Memory>, tries: usize) -> Remembering<Host> {
    let host = Host {
        password: "right",
        tries,
    };
    Remembering::new(host, vault.clone())
}

#[test]
fn a_password_is_asked_for_once() {
    let vault = Arc::new(Memory::default());
    let server = server(SignIn::Password);
    let user = User::types(&["right"]);
    assert!(host(&vault, 1).connect(&server, &user).is_ok());
    assert_eq!(vault.get(ACCOUNT).as_deref(), Some("right"));
    let user = User::default();
    assert!(host(&vault, 1).connect(&server, &user).is_ok());
    assert_eq!(user.asked(), 0);
}

#[test]
fn a_saved_password_that_stopped_working_is_replaced() {
    for tries in [1, 3] {
        let vault = Memory::holding(ACCOUNT, "old");
        let user = User::types(&["right"]);
        let server = server(SignIn::Password);
        assert!(host(&vault, tries).connect(&server, &user).is_ok());
        assert_eq!(user.asked(), 1, "{tries} tries");
        assert_eq!(vault.get(ACCOUNT).as_deref(), Some("right"));
    }
}

#[test]
fn a_wrong_or_cancelled_password_is_not_saved() {
    let server = server(SignIn::Password);
    for words in [&["wrong"][..], &[][..]] {
        let vault = Arc::new(Memory::default());
        let user = User::types(words);
        assert!(host(&vault, 1).connect(&server, &user).is_err());
        assert_eq!(user.asked(), 1);
        assert_eq!(vault.get(ACCOUNT), None);
    }
}

#[test]
fn a_saved_password_is_not_sent_to_another_host() {
    let vault = Memory::holding(ACCOUNT, "right");
    let moved = Server {
        host: "elsewhere.example".into(),
        ..server(SignIn::Password)
    };
    let user = User::default();
    assert!(host(&vault, 1).connect(&moved, &user).is_err());
    assert_eq!(user.asked(), 1);
}

#[test]
fn without_saving_nothing_in_the_keyring_changes() {
    let server = server(SignIn::Password);
    let vault = Memory::holding(ACCOUNT, "right");
    let reading = host(&vault, 1).without_saving();
    assert!(reading.connect(&server, &User::default()).is_ok());

    let vault = Memory::holding(ACCOUNT, "old");
    let reading = host(&vault, 1).without_saving();
    let user = User::types(&["right"]);
    assert!(reading.connect(&server, &user).is_ok());
    assert_eq!(user.asked(), 1);
    assert_eq!(vault.get(ACCOUNT).as_deref(), Some("old"));
}

#[test]
fn a_key_passphrase_is_remembered_and_can_be_forgotten() {
    let vault = Arc::new(Memory::default());
    let server = server(SignIn::KeyFile(PathBuf::from("/keys/id")));
    let ssh = host(&vault, 1);
    assert!(ssh.connect(&server, &User::types(&["right"])).is_ok());
    assert_eq!(vault.get("key /keys/id").as_deref(), Some("right"));
    ssh.forget(&server).unwrap();
    assert_eq!(vault.get("key /keys/id"), None);
}

#[test]
fn a_locked_keyring_still_lets_you_sign_in_and_says_why_it_was_not_saved() {
    let vault = Arc::new(Memory {
        broken: true,
        ..Memory::default()
    });
    let user = User::types(&["right"]);
    let server = server(SignIn::Password);
    assert!(host(&vault, 1).connect(&server, &user).is_ok());
    assert_eq!(user.told.lock().unwrap().len(), 1);
}

#[test]
#[ignore = "writes to the real system keyring"]
fn the_system_keyring_keeps_and_removes_a_password() {
    let keyring = Keyring::new("PulseReader test");
    let account = format!("test {:?}", std::process::id());
    assert!(keyring.read(&account).unwrap().is_none());
    keyring
        .save(&account, &Secret::new("open sesame".into()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let held = keyring.read(&account).unwrap().unwrap();
    assert_eq!(held.reveal(), "open sesame");
    keyring.forget(&account).unwrap();
    assert!(keyring.read(&account).unwrap().is_none());
    keyring.forget(&account).unwrap();
}
