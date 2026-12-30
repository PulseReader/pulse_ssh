use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use futures_util::future::join_all;
use pulse_core::{
    Asked, INDEX_SERVICE, INDEX_VERSION, Index, IndexRequest, Kept, MOST_FRAME, Offer, Piece,
    Problem, ProblemKind, ToApp, ToServer,
};
use russh::{ChannelMsg, ChannelStream, client::Msg};
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::mpsc::{UnboundedSender, unbounded_channel},
    time::timeout,
};

use crate::{client::Setup, connect::Link};

const CHUNK: usize = 64 * 1024;
const TOGETHER: usize = 16;
const LINES_TOGETHER: usize = 128;
const SILENCE: Duration = Duration::from_secs(120);
const CHECK: Duration = Duration::from_millis(100);

enum Building {
    Piece(Box<Piece>),
    Built,
}

type Waiting = Arc<Mutex<Option<HashMap<u32, mpsc::Sender<ToApp>>>>>;

struct Served {
    setup: Arc<Setup>,
    link: Arc<Link>,
    handle: SftpHandle,
    outbox: UnboundedSender<Vec<u8>>,
    pieces: Mutex<mpsc::Receiver<Building>>,
    built: Mutex<bool>,
    waiting: Waiting,
    next: AtomicU32,
    end: Arc<AtomicU64>,
    server: Arc<str>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lost(server: &str) -> Problem {
    Problem::new(
        ProblemKind::ConnectionLost,
        format!("The connection to {server} was lost."),
        "It’s tried again by itself.",
    )
}

async fn frame(from: &mut (impl AsyncRead + Unpin)) -> Option<ToApp> {
    let length = from.read_u32_le().await.ok()? as usize;
    if length > MOST_FRAME {
        return None;
    }
    let mut payload = vec![0; length];
    from.read_exact(&mut payload).await.ok()?;
    ToApp::read(&payload)
}

async fn channel(link: &Link) -> Option<ChannelStream<Msg>> {
    let mut channel = link.session().await?;
    channel.request_subsystem(true, INDEX_SERVICE).await.ok()?;
    loop {
        match channel.wait().await? {
            ChannelMsg::Success => return Some(channel.into_stream()),
            ChannelMsg::Failure | ChannelMsg::Close => return None,
            _ => {}
        }
    }
}

pub(crate) fn open(
    setup: &Arc<Setup>,
    link: &Arc<Link>,
    server: &Arc<str>,
    path: &str,
    request: &IndexRequest,
) -> Offer {
    let asked = setup.runtime.block_on(async {
        timeout(
            setup.patience,
            ask(setup, link, server, path, request.clone()),
        )
        .await
    });
    asked.ok().flatten().unwrap_or(Offer::No)
}

async fn ask(
    setup: &Arc<Setup>,
    link: &Arc<Link>,
    server: &Arc<str>,
    path: &str,
    request: IndexRequest,
) -> Option<Offer> {
    let mut stream = channel(link).await?;
    let opening = ToServer::Open {
        version: INDEX_VERSION,
        path: path.to_string(),
        request,
    };
    stream.write_all(&opening.frame()).await.ok()?;
    let modified = match frame(&mut stream).await? {
        ToApp::Opened { modified } => modified,
        ToApp::Refused { busy: true, .. } => {
            let file = path.rsplit('/').next().unwrap_or(path);
            return Some(Offer::Busy(Problem::new(
                ProblemKind::Unreadable,
                format!("{server} is busy, so {file} is being read without its index."),
                "It loads as usual. Open it again later to use the index.",
            )));
        }
        _ => return None,
    };
    let (mut incoming, mut outgoing) = tokio::io::split(stream);
    let (outbox, mut queued) = unbounded_channel::<Vec<u8>>();
    let (found, pieces) = mpsc::channel();
    let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
    let end = Arc::new(AtomicU64::new(0));
    let (routed, reached) = (waiting.clone(), end.clone());
    let reading = tokio::spawn(async move {
        while let Some(message) = frame(&mut incoming).await {
            match message {
                ToApp::Piece(piece) => _ = found.send(Building::Piece(Box::new(piece))),
                ToApp::Built { end } => {
                    reached.store(end, Ordering::SeqCst);
                    _ = found.send(Building::Built);
                }
                ToApp::Marks { id, .. } | ToApp::Answered { id } | ToApp::Failed { id } => {
                    if let Some(held) = locked(&routed).as_ref()
                        && let Some(sender) = held.get(&id)
                    {
                        _ = sender.send(message);
                    }
                }
                ToApp::Opened { .. } | ToApp::Refused { .. } => {}
            }
        }
        locked(&routed).take();
    });
    let opened = link
        .sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await;
    let Ok(handle) = opened.map(|opened| opened.handle) else {
        reading.abort();
        return None;
    };
    tokio::spawn(async move {
        while let Some(frame) = queued.recv().await {
            if outgoing.write_all(&frame).await.is_err() || outgoing.flush().await.is_err() {
                break;
            }
        }
        _ = outgoing.shutdown().await;
        reading.abort();
    });
    Some(Offer::Index {
        modified,
        index: Arc::new(Served {
            setup: setup.clone(),
            link: link.clone(),
            handle,
            outbox,
            pieces: Mutex::new(pieces),
            built: Mutex::new(false),
            waiting,
            next: AtomicU32::new(0),
            end,
            server: server.clone(),
        }),
    })
}

impl Served {
    async fn fill(&self, at: u64, into: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < into.len() {
            let wanted = (into.len() - filled).min(CHUNK) as u32;
            let read = self
                .link
                .sftp
                .read(self.handle.clone(), at + filled as u64, wanted)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if read.data.is_empty() || read.data.len() > into.len() - filled {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            into[filled..filled + read.data.len()].copy_from_slice(&read.data);
            filled += read.data.len();
        }
        Ok(())
    }
}

impl Kept for Served {
    fn read_exact_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        self.setup.runtime.block_on(async {
            for (group, part) in into.chunks_mut(CHUNK * TOGETHER).enumerate() {
                let start = at + (group * CHUNK * TOGETHER) as u64;
                let reads = part
                    .chunks_mut(CHUNK)
                    .enumerate()
                    .map(|(n, chunk)| self.fill(start + (n * CHUNK) as u64, chunk));
                join_all(reads)
                    .await
                    .into_iter()
                    .collect::<io::Result<()>>()?;
            }
            Ok(())
        })
    }

    fn read_many(&self, wanted: &mut [(u64, Vec<u8>)]) -> io::Result<()> {
        self.setup.runtime.block_on(async {
            for group in wanted.chunks_mut(LINES_TOGETHER) {
                let reads = group.iter_mut().map(|(at, into)| self.fill(*at, into));
                join_all(reads)
                    .await
                    .into_iter()
                    .collect::<io::Result<()>>()?;
            }
            Ok(())
        })
    }
}

impl Index for Served {
    fn pieces(&self) -> Result<Option<Vec<Piece>>, Problem> {
        let mut built = locked(&self.built);
        if *built {
            return Ok(None);
        }
        let incoming = locked(&self.pieces);
        let first = incoming
            .recv_timeout(SILENCE)
            .map_err(|_| lost(&self.server))?;
        let mut pieces = Vec::new();
        for next in std::iter::once(first).chain(incoming.try_iter()) {
            match next {
                Building::Piece(piece) => pieces.push(*piece),
                Building::Built => {
                    *built = true;
                    break;
                }
            }
        }
        Ok((!pieces.is_empty() || !*built).then_some(pieces))
    }

    fn end(&self) -> u64 {
        self.end.load(Ordering::SeqCst)
    }

    fn marks(
        &self,
        query: &Asked,
        from: usize,
        stale: &dyn Fn() -> bool,
    ) -> Option<Vec<(usize, Vec<u16>)>> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (sender, answers) = mpsc::channel();
        locked(&self.waiting).as_mut()?.insert(id, sender);
        let asked = ToServer::Query {
            id,
            from: u32::try_from(from).ok()?,
            query: query.clone(),
        };
        let mut found = Vec::new();
        let mut heard = Instant::now();
        let answered = self.outbox.send(asked.frame()).is_ok()
            && loop {
                match answers.recv_timeout(CHECK) {
                    Ok(ToApp::Marks { piece, marks, .. }) => {
                        found.push((piece as usize, marks));
                        heard = Instant::now();
                    }
                    Ok(ToApp::Answered { .. }) => break true,
                    Err(mpsc::RecvTimeoutError::Timeout)
                        if !stale() && heard.elapsed() < SILENCE => {}
                    _ => {
                        _ = self.outbox.send(ToServer::Cancel { id }.frame());
                        break false;
                    }
                }
            };
        if let Some(held) = locked(&self.waiting).as_mut() {
            held.remove(&id);
        }
        answered.then_some(found)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let (link, handle) = (self.link.clone(), self.handle.clone());
        self.setup.runtime.spawn(async move {
            _ = link.sftp.close(handle).await;
        });
    }
}
