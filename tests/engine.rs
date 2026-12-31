mod common;

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use common::*;
use pulse_core::{
    Answer, Load, Location, Problem, Question, Row, Secret, SessionId, SignIn, SourceId, Status,
    UNMAPPED,
};
use pulse_engine::{
    Command, Engine, Update, everything,
    testing::{TestFiles, TestKeeper, TestServers, parts},
};
use pulse_ssh::{Remembering, Vault};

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

struct Front {
    engine: Engine,
    rows: Vec<Row>,
    questions: Vec<Question>,
    statuses: Vec<Status>,
}

impl Front {
    fn send(&self, command: Command) {
        self.engine.commands.send_blocking(command).unwrap();
    }

    fn wait<T>(&mut self, what: &str, mut found: impl FnMut(&Update, &[Row]) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let Ok(update) = self.engine.updates.try_recv() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            match &update {
                Update::Rows {
                    trimmed,
                    from,
                    rows,
                    ..
                } => {
                    self.rows.drain(..*trimmed);
                    self.rows.truncate(*from);
                    self.rows.extend(rows.iter().cloned());
                }
                Update::Status { status, .. } => self.statuses.push(status.clone()),
                Update::Question { id, question } => {
                    self.questions.push(question.clone());
                    let answer = match question {
                        Question::TrustServer { .. } => Answer::Trust,
                        _ => Answer::Secret(Secret::new(PASSWORD.into())),
                    };
                    self.send(Command::Answer {
                        question: *id,
                        answer,
                    });
                }
                Update::Problem { problem, .. } => eprintln!("{}", problem.what),
                _ => {}
            }
            if let Some(found) = found(&update, &self.rows) {
                return found;
            }
        }
        panic!(
            "never saw {what}: {:?} {:?}",
            self.messages(),
            self.statuses
        );
    }

    fn source_shown(&self) -> SourceId {
        self.rows
            .iter()
            .find_map(|row| match row {
                Row::Line { line, .. } => Some(line.id.source),
                Row::Marker { .. } => None,
            })
            .unwrap()
    }

    fn messages(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter_map(|row| match row {
                Row::Line { line, .. } => Some(line.message.to_string()),
                Row::Marker { .. } => None,
            })
            .collect()
    }

    fn until(&mut self, expected: &[&str]) {
        if self.messages() == expected {
            return;
        }
        let wanted: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        self.wait(&format!("{expected:?}"), |_, rows| {
            let seen: Vec<&str> = rows
                .iter()
                .filter_map(|row| match row {
                    Row::Line { line, .. } => Some(&*line.message),
                    Row::Marker { .. } => None,
                })
                .collect();
            (seen == wanted).then_some(())
        });
    }
}

fn append(path: &Path, text: &str) {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

#[test]
fn a_remote_log_is_followed_through_rotation_and_a_lost_connection() {
    let home = folder("engine");
    let server = TestServer::start(
        &home,
        Rules {
            password: true,
            ..Default::default()
        },
    );
    let logs = home.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let live = logs.join("app.log");
    let mut packing = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    packing.write_all(b"1000 INFO oldest\n").unwrap();
    fs::write(logs.join("app.log.2.gz"), packing.finish().unwrap()).unwrap();
    fs::write(logs.join("app.log.1"), "2000 INFO older\n").unwrap();
    append(&live, "3000 INFO first\n");

    let vault = Arc::new(Memory::default());
    let keeper = TestKeeper::default();
    let mut parts = parts(&TestFiles::default(), &TestServers::default(), &keeper);
    parts.servers = Arc::new(Remembering::new(client(&home), vault.clone()));
    let mut front = Front {
        engine: Engine::start(parts),
        rows: Vec::new(),
        questions: Vec::new(),
        statuses: Vec::new(),
    };

    front.send(Command::Connect(server.server(SignIn::Password)));
    front.wait("connected", |u, _| {
        matches!(u, Update::Connected(name) if name == "test").then_some(())
    });
    assert!(matches!(
        front.questions.as_slice(),
        [Question::TrustServer { .. }, Question::Password { .. }]
    ));

    let location = Location::Server("test".into());
    front.send(Command::Browse {
        location,
        folder: "logs".into(),
    });
    let sets = front.wait("the folder", |u, _| match u {
        Update::Folder { sets, .. } => Some(sets.clone()),
        _ => None,
    });
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].files.len(), 3);

    front.send(Command::AddRemote {
        project: UNMAPPED,
        location: Location::Server("test".into()),
        sets,
        load: Load::Everything,
    });
    front.wait("the source", |u, _| {
        matches!(u, Update::Workspace(w) if !w.sources.is_empty()).then_some(())
    });

    front.send(Command::Open {
        request: 1,
        project: UNMAPPED,
        sources: None,
        stream: true,
    });
    let mut session = SessionId(0);
    front.wait("ready", |u, _| {
        if let Update::Opened { session: id, .. } = u {
            session = *id;
        }
        matches!(u, Update::Ready(_)).then_some(())
    });
    front.send(Command::Show {
        session,
        view: 1,
        filter: everything(),
    });
    front.until(&["oldest", "older", "first"]);

    append(&live, "4000 INFO second\n");
    front.until(&["oldest", "older", "first", "second"]);

    fs::rename(logs.join("app.log.1"), logs.join("app.log.3")).unwrap();
    append(&live, "5000 INFO third\n");
    fs::rename(&live, logs.join("app.log.1")).unwrap();
    append(&live, "6000 INFO fourth\n");
    front.until(&["oldest", "older", "first", "second", "third", "fourth"]);

    server.cut();
    front.wait("a retry", |u, _| {
        matches!(
            u,
            Update::Status {
                status: Status::Retrying { .. } | Status::Disconnected,
                ..
            }
        )
        .then_some(())
    });
    append(&live, "7000 INFO while away\n");
    let asked = front.questions.len();
    server.restore();
    front.until(&[
        "oldest",
        "older",
        "first",
        "second",
        "third",
        "fourth",
        "while away",
    ]);
    assert_eq!(front.questions.len(), asked);

    let source = front.source_shown();
    assert!(server.open() > 0);
    front.send(Command::Disconnect { session, source });
    front.wait("the disconnect", |u, _| {
        matches!(
            u,
            Update::Status {
                status: Status::Disconnected,
                ..
            }
        )
        .then_some(())
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.open() > 0 {
        assert!(Instant::now() < deadline, "the connection stayed open");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(front.messages().len(), 7);
    append(&live, "8000 INFO after disconnect\n");

    front.send(Command::TryNow { session, source });
    front.until(&[
        "oldest",
        "older",
        "first",
        "second",
        "third",
        "fourth",
        "while away",
        "after disconnect",
    ]);
    assert!(server.open() > 0);
    assert_eq!(front.questions.len(), asked);
    assert!(front.engine.stop(Duration::from_secs(5)));
}
