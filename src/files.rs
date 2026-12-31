use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::FileExt,
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use futures_util::future::join_all;
use pulse_core::{
    FileInfo, FileSet, IndexRequest, Listed, Millis, Offer, Place, Problem, ProblemKind, Reader,
    Server, base_name, unpacked_name,
};
use russh_sftp::{
    client::error::Error,
    protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode},
};

use crate::{client::Setup, connect::Link, index};

const LISTED_FOR: Duration = Duration::from_secs(1);
const CHUNK: usize = 64 * 1024;
const AHEAD: usize = 4;

#[derive(Clone)]
struct Remote {
    setup: Arc<Setup>,
    link: Arc<Link>,
    name: Arc<str>,
    address: Arc<str>,
}

enum Found {
    Folder(String),
    File(FileInfo),
}

pub(crate) struct SshPlace {
    remote: Remote,
}

impl SshPlace {
    pub fn new(setup: Arc<Setup>, link: Arc<Link>, server: &Server) -> Self {
        Self {
            remote: Remote {
                setup,
                link,
                name: server.name.as_str().into(),
                address: format!("{}@{}:{}", server.user, server.host, server.port).into(),
            },
        }
    }
}

impl Place for SshPlace {
    fn list(&self, folder: &str) -> Result<Vec<FileInfo>, Problem> {
        Ok(self.browse(folder)?.files)
    }

    fn browse(&self, folder: &str) -> Result<Listed, Problem> {
        self.remote.list(folder, |_| true)
    }

    fn reader(&self, set: &FileSet) -> Result<Box<dyn Reader>, Problem> {
        let folder = set
            .files
            .first()
            .and_then(|file| file.path.rsplit_once('/'))
            .map(|(folder, _)| {
                if folder.is_empty() {
                    "/".to_string()
                } else {
                    folder.to_string()
                }
            })
            .ok_or_else(|| gone(&set.name))?;
        Ok(Box::new(SshReader {
            remote: self.remote.clone(),
            folder,
            name: set.name.clone(),
            listed: None,
            open: None,
            ahead: Ahead::default(),
            copy: None,
        }))
    }
}

fn join(folder: &str, name: &str) -> String {
    format!("{}/{name}", folder.trim_end_matches('/'))
}

fn info(path: String, name: String, attrs: &FileAttributes, can_read: bool) -> FileInfo {
    FileInfo {
        name,
        path,
        size: attrs.size.unwrap_or(0),
        modified: attrs.mtime.map(|seconds| Millis::from(seconds) * 1_000),
        identity: None,
        can_read,
    }
}

impl Remote {
    fn resolve(&self, folder: &str) -> String {
        let home = &self.link.home;
        match folder {
            "" | "." | "~" => home.clone(),
            _ => match folder.strip_prefix("~/") {
                Some(below) => join(home, below),
                None if folder.starts_with('/') => folder.to_string(),
                None => join(home, folder),
            },
        }
    }

    fn problem(&self, path: &str, error: &Error) -> Problem {
        let status = match error {
            Error::Status(status) if !self.link.closed() => Some(status.status_code),
            _ => None,
        };
        let (kind, what, next) = match status {
            Some(StatusCode::NoSuchFile) => (
                ProblemKind::NotFound,
                format!("{path} isn’t there on {}.", self.name),
                "Check that it still exists.",
            ),
            Some(StatusCode::PermissionDenied) => (
                ProblemKind::NotAllowed,
                format!("{path} can’t be opened on {}.", self.name),
                "Check its permissions on the server.",
            ),
            Some(StatusCode::NoConnection | StatusCode::ConnectionLost) | None => (
                ProblemKind::ConnectionLost,
                format!("The connection to {} was lost.", self.name),
                "It’s tried again by itself.",
            ),
            Some(_) => (
                ProblemKind::Unreadable,
                format!("{path} can’t be read on {}.", self.name),
                "Check the server and try again.",
            ),
        };
        Problem::new(kind, what, next)
    }

    fn list(&self, folder: &str, wanted: impl Fn(&str) -> bool) -> Result<Listed, Problem> {
        let folder = self.resolve(folder);
        self.setup
            .runtime
            .block_on(self.entries(&folder, wanted))
            .map_err(|error| self.problem(&folder, &error))
    }

    async fn entries(&self, folder: &str, wanted: impl Fn(&str) -> bool) -> Result<Listed, Error> {
        let sftp = &self.link.sftp;
        let handle = sftp.opendir(folder).await?.handle;
        let mut found = Vec::new();
        let listed = loop {
            match sftp.readdir(handle.clone()).await {
                Ok(names) => found.extend(names.files),
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => {
                    break Ok(());
                }
                Err(error) => break Err(error),
            }
        };
        let _ = sftp.close(handle).await;
        listed?;
        let looked = found.into_iter().filter_map(|entry| {
            let name = String::from_utf8(entry.filename.as_bytes().to_vec()).ok()?;
            (name != "." && name != ".." && wanted(&name)).then_some((name, entry.attrs))
        });
        let found = join_all(looked.map(|(name, mut attrs)| async move {
            let path = join(folder, &name);
            if attrs.is_symlink() {
                attrs = sftp.stat(path.as_str()).await.ok()?.attrs;
            }
            if attrs.is_dir() {
                return Some(Found::Folder(name));
            }
            if !attrs.is_regular() {
                return None;
            }
            let mut can_read = true;
            if attrs.permissions.is_some_and(|mode| mode & 0o004 == 0) {
                match self.open(&path).await {
                    Ok(handle) => {
                        let _ = sftp.close(handle).await;
                    }
                    Err(Error::Status(status)) => {
                        can_read = status.status_code != StatusCode::PermissionDenied;
                    }
                    Err(_) => {}
                }
            }
            Some(Found::File(info(path, name, &attrs, can_read)))
        }))
        .await;
        let (mut folders, mut files) = (Vec::new(), Vec::new());
        for one in found.into_iter().flatten() {
            match one {
                Found::Folder(name) => folders.push(name),
                Found::File(file) => files.push(file),
            }
        }
        folders.sort_by(|a, b| (a.starts_with('.'), a).cmp(&(b.starts_with('.'), b)));
        files.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Listed { folders, files })
    }

    async fn open(&self, path: &str) -> Result<SftpHandle, Error> {
        let opened = self
            .link
            .sftp
            .open(path, OpenFlags::READ, FileAttributes::empty())
            .await?;
        Ok(opened.handle)
    }

    async fn read(&self, handle: &SftpHandle, from: u64, wanted: usize) -> Result<Vec<u8>, Error> {
        let wanted = wanted.min(CHUNK) as u32;
        match self.link.sftp.read(handle.clone(), from, wanted).await {
            Ok(data) => Ok(data.data),
            Err(Error::Status(status)) if status.status_code == StatusCode::Eof => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    fn close(&self, handle: SftpHandle) {
        let _ = self.setup.runtime.block_on(self.link.sftp.close(handle));
    }
}

#[derive(Default)]
struct Ahead {
    from: u64,
    data: Vec<u8>,
    next: Option<u64>,
}

struct Open {
    path: String,
    handle: SftpHandle,
}

struct SshReader {
    remote: Remote,
    folder: String,
    name: String,
    listed: Option<(Instant, Vec<FileInfo>)>,
    open: Option<Open>,
    ahead: Ahead,
    copy: Option<(FileInfo, File, u64)>,
}

impl SshReader {
    fn drop_open(&mut self) {
        self.ahead = Ahead::default();
        if let Some(open) = self.open.take() {
            self.remote.close(open.handle);
        }
    }

    fn handle(&mut self, path: &str) -> Result<SftpHandle, Error> {
        if let Some(open) = &self.open
            && open.path == path
        {
            return Ok(open.handle.clone());
        }
        self.drop_open();
        let handle = self.remote.setup.runtime.block_on(self.remote.open(path))?;
        self.open = Some(Open {
            path: path.to_string(),
            handle: handle.clone(),
        });
        Ok(handle)
    }

    fn fetch(&mut self, path: &str, from: u64, into: &mut [u8]) -> Result<usize, Error> {
        let handle = self.handle(path)?;
        let held = from
            .checked_sub(self.ahead.from)
            .filter(|at| *at < self.ahead.data.len() as u64);
        if let Some(at) = held {
            let rest = &self.ahead.data[at as usize..];
            let taken = rest.len().min(into.len());
            into[..taken].copy_from_slice(&rest[..taken]);
            self.ahead.next = Some(from + taken as u64);
            return Ok(taken);
        }
        let in_order = self.ahead.next == Some(from) && into.len() >= CHUNK;
        let chunks = if in_order { AHEAD } else { 1 };
        let wanted = into.len().min(CHUNK);
        let remote = &self.remote;
        let parts = remote.setup.runtime.block_on(join_all(
            (0..chunks).map(|n| remote.read(&handle, from + (n * wanted) as u64, wanted)),
        ));
        let mut data = Vec::new();
        for (n, part) in parts.into_iter().enumerate() {
            let part = match part {
                Ok(part) => part,
                Err(error) if n == 0 => return Err(error),
                Err(_) => break,
            };
            let whole = part.len() == wanted;
            data.extend(part);
            if !whole {
                break;
            }
        }
        let taken = data.len().min(into.len());
        into[..taken].copy_from_slice(&data[..taken]);
        self.ahead = Ahead {
            from,
            data,
            next: Some(from + taken as u64),
        };
        Ok(taken)
    }

    fn unpack(&mut self, file: &FileInfo) -> Result<(&File, u64), Problem> {
        let held = self.copy.as_ref().is_some_and(|(of, _, _)| {
            of.path == file.path && of.size == file.size && of.modified == file.modified
        });
        if !held {
            let remote = self.remote.clone();
            let key = format!(
                "{}:{}:{}:{:?}",
                remote.address, file.path, file.size, file.modified
            );
            let failed = Arc::new(Mutex::new(None));
            let notes = failed.clone();
            let path = file.path.clone();
            let copied = self.remote.setup.unpacked.copy(&key, &file.name, || {
                let handle = remote
                    .setup
                    .runtime
                    .block_on(remote.open(&path))
                    .map_err(|error| remote.problem(&path, &error))?;
                Ok(Box::new(Download {
                    remote,
                    handle,
                    path,
                    at: 0,
                    waiting: Vec::new(),
                    taken: 0,
                    failed: notes,
                }))
            });
            let (open, size) = copied.map_err(|problem| {
                let seen = failed.lock().unwrap_or_else(PoisonError::into_inner).take();
                seen.unwrap_or(problem)
            })?;
            self.copy = Some((file.clone(), open, size));
        }
        match &self.copy {
            Some((_, open, size)) => Ok((open, *size)),
            None => Err(gone(&file.name)),
        }
    }
}

struct Download {
    remote: Remote,
    handle: SftpHandle,
    path: String,
    at: u64,
    waiting: Vec<u8>,
    taken: usize,
    failed: Arc<Mutex<Option<Problem>>>,
}

impl Read for Download {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.taken >= self.waiting.len() {
            let remote = &self.remote;
            let parts =
                remote
                    .setup
                    .runtime
                    .block_on(join_all((0..AHEAD).map(|n| {
                        remote.read(&self.handle, self.at + (n * CHUNK) as u64, CHUNK)
                    })));
            self.waiting.clear();
            self.taken = 0;
            for part in parts {
                let part = match part {
                    Ok(part) => part,
                    Err(error) => {
                        let problem = remote.problem(&self.path, &error);
                        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(problem);
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                };
                let whole = part.len() == CHUNK;
                self.waiting.extend(part);
                if !whole {
                    break;
                }
            }
            self.at += self.waiting.len() as u64;
        }
        let rest = &self.waiting[self.taken..];
        let taken = rest.len().min(into.len());
        into[..taken].copy_from_slice(&rest[..taken]);
        self.taken += taken;
        Ok(taken)
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        self.remote.close(self.handle.clone());
    }
}

impl Reader for SshReader {
    fn files(&mut self) -> Result<Vec<FileInfo>, Problem> {
        if let Some((at, files)) = &self.listed
            && at.elapsed() < LISTED_FOR
            && !self.remote.link.closed()
        {
            return Ok(files.clone());
        }
        self.drop_open();
        let name = self.name.clone();
        let files = match self
            .remote
            .list(&self.folder, |found| base_name(found) == name)
        {
            Err(problem) if problem.kind == ProblemKind::NotFound => Vec::new(),
            listed => listed?.files,
        };
        self.listed = Some((Instant::now(), files.clone()));
        Ok(files)
    }

    fn read(&mut self, file: &FileInfo, from: u64, into: &mut [u8]) -> Result<usize, Problem> {
        if unpacked_name(&file.name) != file.name {
            let (copy, _) = self.unpack(file)?;
            return copy.read_at(into, from).map_err(|_| {
                Problem::new(
                    ProblemKind::Unreadable,
                    format!("The unpacked copy of {} can’t be read.", file.name),
                    "Open the log again.",
                )
            });
        }
        match self.fetch(&file.path, from, into) {
            Ok(read) => Ok(read),
            Err(error) => {
                self.drop_open();
                let problem = self.remote.problem(&file.path, &error);
                if problem.kind == ProblemKind::NotFound && file.name == self.name {
                    Ok(0)
                } else {
                    Err(problem)
                }
            }
        }
    }

    fn wait(&mut self, longest: Duration) {
        thread::sleep(longest);
    }

    fn index(&mut self, file: &FileInfo, request: &IndexRequest) -> Result<Offer, Problem> {
        if unpacked_name(&file.name) != file.name {
            return Ok(Offer::No);
        }
        let remote = &self.remote;
        Ok(index::open(
            &remote.setup,
            &remote.link,
            &remote.name,
            &file.path,
            request,
        ))
    }

    fn unpacked_size(&mut self, file: &FileInfo) -> Result<Option<u64>, Problem> {
        if unpacked_name(&file.name) == file.name {
            return Ok(None);
        }
        self.unpack(file).map(|(_, size)| Some(size))
    }
}

impl Drop for SshReader {
    fn drop(&mut self) {
        self.drop_open();
    }
}

fn gone(name: &str) -> Problem {
    Problem::new(
        ProblemKind::NotFound,
        format!("{name} is no longer there."),
        "Open the log again to reload it.",
    )
}
