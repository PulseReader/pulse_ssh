mod common;

use std::{collections::HashMap, fs, io::Write, sync::Mutex, sync::atomic::Ordering};

use common::*;
use pulse_core::{Problem, ProblemKind, Question, Secret, Servers, SignIn, group_files};
use pulse_ssh::{Remembering, Vault};

fn logs(home: &std::path::Path) -> std::path::PathBuf {
    let logs = home.join("logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("app.log"), "one\ntwo\n").unwrap();
    logs
}

fn words() -> Rules {
    Rules {
        password: true,
        ..Default::default()
    }
}

fn kind<T>(result: Result<T, Problem>) -> ProblemKind {
    result.err().expect("it worked").kind
}

#[test]
fn a_new_server_is_shown_before_anything_is_sent() {
    let home = folder("trust");
    let server = TestServer::start(&home, words());
    let client = client(&home);
    let target = server.server(SignIn::Password);
    assert!(!client.trusts(&target));

    let refusing = Asked::default();
    assert_eq!(
        kind(client.connect(&target, &refusing)),
        ProblemKind::NotAllowed
    );
    assert_eq!(server.tried.passwords.load(Ordering::SeqCst), 0);
    assert!(!home.join(".ssh/known_hosts").exists());
    let questions = refusing.questions.lock().unwrap();
    let [Question::TrustServer { fingerprint, .. }] = questions.as_slice() else {
        panic!("{questions:?}");
    };
    assert_eq!(
        *fingerprint,
        server
            .host_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );

    assert!(!client.trusts(&target));
    let trusting = Asked::trusting(Some(PASSWORD));
    client.connect(&target, &trusting).unwrap();
    assert_eq!(trusting.count(), 2);
    assert!(client.trusts(&target));
    let again = Asked::trusting(Some(PASSWORD));
    client.connect(&target, &again).unwrap();
    assert_eq!(again.count(), 1);
}

#[test]
fn a_changed_key_is_refused() {
    let home = folder("changed");
    let server = TestServer::start(&home, words());
    let client = client(&home);
    let other = new_key().public_key().to_openssh().unwrap();
    fs::write(
        home.join(".ssh/known_hosts"),
        format!("[127.0.0.1]:{} {other}\n", server.address.port()),
    )
    .unwrap();
    let asked = Asked::trusting(Some(PASSWORD));
    assert_eq!(
        kind(client.connect(&server.server(SignIn::Password), &asked)),
        ProblemKind::ServerKeyChanged
    );
    assert_eq!(asked.count(), 0);
    assert_eq!(server.tried.passwords.load(Ordering::SeqCst), 0);
}

#[test]
fn passwords_work_and_wrong_ones_are_refused() {
    let home = folder("password");
    let server = TestServer::start(&home, words());
    let client = client(&home);
    let target = server.server(SignIn::Password);
    let wrong = Asked::trusting(Some("guess"));
    assert_eq!(
        kind(client.connect(&target, &wrong)),
        ProblemKind::SignInRefused
    );
    let cancelling = Asked::trusting(None);
    assert_eq!(
        kind(client.connect(&target, &cancelling)),
        ProblemKind::SignInRefused
    );
    client
        .connect(&target, &Asked::trusting(Some(PASSWORD)))
        .unwrap();
}

#[test]
fn keyboard_interactive_servers_get_the_password() {
    let home = folder("interactive");
    let server = TestServer::start(
        &home,
        Rules {
            interactive: true,
            ..Default::default()
        },
    );
    client(&home)
        .connect(
            &server.server(SignIn::Password),
            &Asked::trusting(Some(PASSWORD)),
        )
        .unwrap();
}

#[test]
fn key_files_sign_in_with_their_passphrase() {
    let home = folder("key");
    let key = new_key();
    let server = TestServer::start(
        &home,
        Rules {
            keys: vec![key.public_key().clone()],
            ..Default::default()
        },
    );
    let client = client(&home);
    let path = home.join("keys/locked");
    write_key(&key, &path, Some("open up"));
    let target = server.server(SignIn::KeyFile(path.clone()));
    assert_eq!(
        kind(client.connect(&target, &Asked::trusting(Some("wrong")))),
        ProblemKind::SignInRefused
    );
    let asked = Asked::trusting(Some("open up"));
    client.connect(&target, &asked).unwrap();
    let questions = asked.questions.lock().unwrap();
    assert_eq!(*questions, [Question::Passphrase { key: path }]);
    let missing = server.server(SignIn::KeyFile(home.join("keys/none")));
    assert_eq!(
        kind(client.connect(&missing, &Asked::trusting(None))),
        ProblemKind::NotFound
    );
}

#[test]
fn a_default_key_needs_no_questions() {
    let home = folder("default-key");
    let key = new_key();
    let server = TestServer::start(
        &home,
        Rules {
            keys: vec![key.public_key().clone()],
            ..Default::default()
        },
    );
    let client = client(&home);
    write_key(&key, &home.join(".ssh/id_ed25519"), None);
    let asked = Asked::trusting(None);
    client
        .connect(&server.server(SignIn::Agent), &asked)
        .unwrap();
    assert_eq!(asked.count(), 1);
}

#[test]
fn an_agent_from_the_config_signs_in() {
    let home = folder("agent");
    let key = new_key();
    let server = TestServer::start(
        &home,
        Rules {
            keys: vec![key.public_key().clone()],
            ..Default::default()
        },
    );
    let client = client(&home);
    let socket = home.join("agent.sock");
    agent(&server.runtime, &socket, &key);
    fs::write(
        home.join(".ssh/config"),
        format!(
            "Host box\n HostName 127.0.0.1\n Port {}\n IdentityAgent \"{}\"\n",
            server.address.port(),
            socket.display()
        ),
    )
    .unwrap();
    let known = client.known();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].name, "box");
    assert_eq!(known[0].user, "tester");
    assert_eq!(known[0].sign_in, SignIn::Agent);
    let asked = Asked::trusting(None);
    client.connect(&known[0], &asked).unwrap();
    assert_eq!(asked.count(), 1);
    assert_eq!(server.tried.passwords.load(Ordering::SeqCst), 0);
}

#[test]
fn settings_for_every_host_apply_to_a_server_added_by_address() {
    let home = folder("every");
    let key = new_key();
    let server = TestServer::start(
        &home,
        Rules {
            keys: vec![key.public_key().clone()],
            ..Default::default()
        },
    );
    let client = client(&home);
    let socket = home.join("agent.sock");
    agent(&server.runtime, &socket, &key);
    fs::write(
        home.join(".ssh/config"),
        format!("Host *\n IdentityAgent \"{}\"\n", socket.display()),
    )
    .unwrap();
    client
        .connect(&server.server(SignIn::Agent), &Asked::trusting(None))
        .unwrap();
}

#[test]
fn a_server_without_password_sign_in_says_so() {
    let home = folder("keys-only");
    let server = TestServer::start(
        &home,
        Rules {
            keys: vec![new_key().public_key().clone()],
            ..Default::default()
        },
    );
    let asked = Asked::trusting(Some(PASSWORD));
    let refused = client(&home)
        .connect(&server.server(SignIn::Password), &asked)
        .err()
        .unwrap();
    assert_eq!(refused.kind, ProblemKind::SignInRefused);
    assert_eq!(&*refused.what, "test doesn’t accept passwords.");
    assert_eq!(asked.count(), 1);
}

#[test]
fn a_jump_host_is_passed_through() {
    let home = folder("jump");
    let key = new_key();
    let rules = Rules {
        keys: vec![key.public_key().clone()],
        ..Default::default()
    };
    let outer = TestServer::start(&home, rules.clone());
    let inner = TestServer::start(&logs(&home), rules);
    let client = client(&home);
    write_key(&key, &home.join(".ssh/id_ed25519"), None);
    fs::write(
        home.join(".ssh/config"),
        format!(
            "Host outer\n HostName 127.0.0.1\n Port {}\nHost inner\n HostName 127.0.0.1\n Port {}\n ProxyJump outer\n",
            outer.address.port(),
            inner.address.port()
        ),
    )
    .unwrap();
    let target = client
        .known()
        .into_iter()
        .find(|s| s.name == "inner")
        .unwrap();
    let asked = Asked::trusting(None);
    let place = client.connect(&target, &asked).unwrap();
    assert_eq!(asked.count(), 2);
    assert_eq!(outer.tried.keys.load(Ordering::SeqCst), 1);
    assert_eq!(place.list("").unwrap()[0].name, "app.log");
}

#[derive(Default)]
struct Memory(Mutex<HashMap<String, String>>);

impl Vault for Memory {
    fn read(&self, account: &str) -> Result<Option<Secret>, Problem> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(account)
            .map(|s| Secret::new(s.clone())))
    }

    fn save(&self, account: &str, secret: &Secret) -> Result<(), Problem> {
        self.0
            .lock()
            .unwrap()
            .insert(account.into(), secret.reveal().into());
        Ok(())
    }

    fn forget(&self, account: &str) -> Result<(), Problem> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

#[test]
fn a_saved_password_is_used_next_time() {
    let home = folder("saved");
    let server = TestServer::start(&home, words());
    let vault = std::sync::Arc::new(Memory::default());
    let client = Remembering::new(client(&home), vault.clone());
    let target = server.server(SignIn::Password);
    client
        .connect(&target, &Asked::trusting(Some(PASSWORD)))
        .unwrap();
    let silent = Asked::default();
    client.connect(&target, &silent).unwrap();
    assert_eq!(silent.count(), 0);
}

#[test]
fn folders_are_listed_with_what_can_be_read() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = folder("list");
    let server = TestServer::start(&home, words());
    let logs = logs(&home);
    fs::write(logs.join("app.log.1"), "zero\n").unwrap();
    fs::create_dir(logs.join("older")).unwrap();
    fs::write(logs.join("secret.log"), "x\n").unwrap();
    fs::set_permissions(logs.join("secret.log"), fs::Permissions::from_mode(0o600)).unwrap();
    symlink(logs.join("app.log"), logs.join("current.log")).unwrap();
    symlink(logs.join("nowhere"), logs.join("broken.log")).unwrap();
    let place = client(&home)
        .connect(
            &server.server(SignIn::Password),
            &Asked::trusting(Some(PASSWORD)),
        )
        .unwrap();
    let files = place.list("~/logs").unwrap();
    let seen: Vec<_> = files
        .iter()
        .map(|f| (f.name.as_str(), f.size, f.can_read))
        .collect();
    assert_eq!(
        seen,
        [
            ("app.log", 8, true),
            ("app.log.1", 5, true),
            ("current.log", 8, true),
            ("secret.log", 2, false),
        ]
    );
    assert_eq!(files[0].path, format!("{}/app.log", logs.display()));
    assert_eq!(files, place.list("logs/").unwrap());
    assert_eq!(kind(place.list("/nowhere/at/all")), ProblemKind::NotFound);

    fs::create_dir(logs.join(".hidden")).unwrap();
    symlink(logs.join("older"), logs.join("linked")).unwrap();
    fs::write(logs.join("older").join("old.log"), "then\n").unwrap();
    let inside = place.browse("~/logs").unwrap();
    assert_eq!(inside.folders, ["linked", "older", ".hidden"]);
    assert_eq!(inside.files, files);
    let older = place.browse("logs/linked").unwrap();
    assert!(older.folders.is_empty());
    assert_eq!(older.files[0].name, "old.log");
}

#[test]
fn files_are_read_whole_and_compressed_ones_unpacked() {
    let home = folder("read");
    let server = TestServer::start(&home, words());
    let logs = logs(&home);
    let big: Vec<u8> = (0..900_000u32).map(|n| (n % 251) as u8).collect();
    fs::write(logs.join("big.log"), &big).unwrap();
    let text = "packed line\n".repeat(50_000);
    let mut packing = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    packing.write_all(text.as_bytes()).unwrap();
    fs::write(logs.join("app.log.1.gz"), packing.finish().unwrap()).unwrap();
    fs::write(logs.join("app.log.2.gz"), "not gzip").unwrap();
    let place = client(&home)
        .connect(
            &server.server(SignIn::Password),
            &Asked::trusting(Some(PASSWORD)),
        )
        .unwrap();
    let sets = group_files(place.list("logs").unwrap());
    let read = |name: &str| {
        let set = sets.iter().find(|set| name.starts_with(&set.name)).unwrap();
        let file = set.files.iter().find(|f| f.name == name).unwrap();
        let mut reader = place.reader(set).unwrap();
        let mut all = Vec::new();
        let mut block = vec![0; 64 * 1024];
        loop {
            match reader.read(file, all.len() as u64, &mut block) {
                Ok(0) => return Ok((all, reader.unpacked_size(file)?)),
                Ok(read) => all.extend_from_slice(&block[..read]),
                Err(problem) => return Err(problem),
            }
        }
    };
    let (got, size) = read("big.log").unwrap();
    assert_eq!(size, None);
    assert!(got == big, "{} bytes", got.len());
    let (got, size) = read("app.log.1.gz").unwrap();
    assert_eq!(size, Some(text.len() as u64));
    assert!(got == text.as_bytes());
    assert_eq!(kind(read("app.log.2.gz")), ProblemKind::Unreadable);
}

#[test]
fn a_cut_connection_is_reported_as_lost() {
    let home = folder("cut");
    let server = TestServer::start(&home, words());
    logs(&home);
    let client = client(&home);
    let target = server.server(SignIn::Password);
    let place = client
        .connect(&target, &Asked::trusting(Some(PASSWORD)))
        .unwrap();
    let set = group_files(place.list("logs").unwrap()).remove(0);
    let mut reader = place.reader(&set).unwrap();
    assert_eq!(reader.files().unwrap().len(), 1);
    server.cut();
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    assert_eq!(kind(reader.files()), ProblemKind::ConnectionLost);
    assert_eq!(
        kind(client.connect(&target, &Asked::trusting(Some(PASSWORD)))),
        ProblemKind::Unreachable
    );
    server.restore();
    client
        .connect(&target, &Asked::trusting(Some(PASSWORD)))
        .unwrap();
}
