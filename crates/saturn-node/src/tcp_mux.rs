//! Multiplexed stream & datagram transport over TLS 1.3 / TCP fallback.
//!
//! Used automatically when UDP/QUIC is blocked or throttled by a censor.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use saturn_core::stream::{MuxFrame, MAX_MUX_PAYLOAD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};

const STREAM_CHAN_CAP: usize = 64;
const DATAGRAM_CHAN_CAP: usize = 128;

#[derive(Clone)]
pub struct MuxConnection {
    inner: Arc<MuxInner>,
}

struct MuxInner {
    write_tx: mpsc::Sender<MuxFrame>,
    accept_rx: Mutex<mpsc::Receiver<(MuxSendStream, MuxRecvStream)>>,
    datagram_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    streams: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    next_stream_id: AtomicU32,
    closed: AtomicBool,
    rtt_ms: AtomicU64,
    pending_pings: Mutex<HashMap<u64, Instant>>,
}

impl MuxConnection {
    /// Wrap an authenticated TLS stream into a multiplexed bidirectional connection.
    ///
    /// `is_client` controls stream ID parity (`1, 3, 5...` for client; `2, 4, 6...` for server).
    pub fn new<S>(stream: S, is_client: bool) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<MuxFrame>(256);
        let (accept_tx, accept_rx) = mpsc::channel::<(MuxSendStream, MuxRecvStream)>(64);
        let (datagram_tx, datagram_rx) = mpsc::channel::<Vec<u8>>(DATAGRAM_CHAN_CAP);

        let inner = Arc::new(MuxInner {
            write_tx: write_tx.clone(),
            accept_rx: Mutex::new(accept_rx),
            datagram_rx: Mutex::new(datagram_rx),
            streams: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            closed: AtomicBool::new(false),
            rtt_ms: AtomicU64::new(0),
            pending_pings: Mutex::new(HashMap::new()),
        });

        // Writer task: encodes frames in order with coalesced flush.
        let w_inner = inner.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(8192);
            while let Some(frame) = write_rx.recv().await {
                buf.clear();
                if frame.encode(&mut buf).is_err() {
                    continue;
                }
                while buf.len() < 64 * 1024 {
                    match write_rx.try_recv() {
                        Ok(more) => {
                            if more.encode(&mut buf).is_err() {
                                continue;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if wr.write_all(&buf).await.is_err() {
                    break;
                }
                if wr.flush().await.is_err() {
                    break;
                }
            }
            w_inner.closed.store(true, Ordering::Relaxed);
            w_inner.streams.lock().await.clear();
        });

        // Reader task: dispatches frames to streams, accepts, datagrams, and pings.
        let r_inner = inner.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 5];
            loop {
                if rd.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let kind = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if len > 4 + MAX_MUX_PAYLOAD && kind != MuxFrame::KIND_PAD {
                    break;
                }
                if len > u16::MAX as usize && kind == MuxFrame::KIND_PAD {
                    break;
                }
                let mut body = vec![0u8; len];
                if len > 0 && rd.read_exact(&mut body).await.is_err() {
                    break;
                }
                let Ok(frame) = MuxFrame::decode_body(kind, &body) else {
                    break;
                };
                match frame {
                    MuxFrame::Open { stream_id } => {
                        let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
                        r_inner.streams.lock().await.insert(stream_id, tx);
                        let send = MuxSendStream::new(stream_id, r_inner.write_tx.clone());
                        let recv = MuxRecvStream::new(rx);
                        if accept_tx.send((send, recv)).await.is_err() {
                            break;
                        }
                    }
                    MuxFrame::Data { stream_id, payload } => {
                        let tx = r_inner.streams.lock().await.get(&stream_id).cloned();
                        if let Some(tx) = tx {
                            if tx.send(payload).await.is_err() {
                                r_inner.streams.lock().await.remove(&stream_id);
                            }
                        }
                    }
                    MuxFrame::Fin { stream_id } | MuxFrame::Reset { stream_id, .. } => {
                        r_inner.streams.lock().await.remove(&stream_id);
                    }
                    MuxFrame::WindowUpdate { .. } | MuxFrame::Pad { .. } => {}
                    MuxFrame::Ping { nonce } => {
                        let _ = r_inner.write_tx.try_send(MuxFrame::Pong { nonce });
                    }
                    MuxFrame::Pong { nonce } => {
                        if let Some(sent_at) = r_inner.pending_pings.lock().await.remove(&nonce) {
                            let ms = sent_at.elapsed().as_millis().max(1) as u64;
                            r_inner.rtt_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                    MuxFrame::UdpDatagram { payload } => {
                        let _ = datagram_tx.try_send(payload);
                    }
                }
            }
            r_inner.closed.store(true, Ordering::Relaxed);
            r_inner.streams.lock().await.clear();
        });

        Self { inner }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    pub fn rtt_ms(&self) -> Option<u64> {
        let v = self.inner.rtt_ms.load(Ordering::Relaxed);
        if v > 0 {
            Some(v)
        } else {
            None
        }
    }

    pub async fn send_ping(&self) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"));
        }
        let nonce = crate::tunnel::rand_u64();
        let mut pings = self.inner.pending_pings.lock().await;
        // Keep map bounded.
        if pings.len() > 64 {
            pings.clear();
        }
        pings.insert(nonce, Instant::now());
        drop(pings);
        self.inner
            .write_tx
            .send(MuxFrame::Ping { nonce })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux write closed"))
    }

    pub async fn open_bi(&self) -> io::Result<(MuxSendStream, MuxRecvStream)> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"));
        }
        let id = self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
        self.inner.streams.lock().await.insert(id, tx);
        self.inner
            .write_tx
            .send(MuxFrame::Open { stream_id: id })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux write closed"))?;
        Ok((
            MuxSendStream::new(id, self.inner.write_tx.clone()),
            MuxRecvStream::new(rx),
        ))
    }

    pub async fn accept_bi(&self) -> Option<(MuxSendStream, MuxRecvStream)> {
        self.inner.accept_rx.lock().await.recv().await
    }

    pub async fn send_datagram(&self, payload: Vec<u8>) -> io::Result<()> {
        if payload.len() > MAX_MUX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mux datagram exceeds limit",
            ));
        }
        self.inner
            .write_tx
            .send(MuxFrame::UdpDatagram { payload })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux write closed"))
    }

    pub async fn recv_datagram(&self) -> io::Result<Vec<u8>> {
        self.inner
            .datagram_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"))
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
    }
}

pub struct MuxSendStream {
    stream_id: u32,
    write_tx: mpsc::Sender<MuxFrame>,
    finished: bool,
}

impl MuxSendStream {
    fn new(stream_id: u32, write_tx: mpsc::Sender<MuxFrame>) -> Self {
        Self {
            stream_id,
            write_tx,
            finished: false,
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.finished {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stream finished"));
        }
        for chunk in data.chunks(MAX_MUX_PAYLOAD) {
            self.write_tx
                .send(MuxFrame::Data {
                    stream_id: self.stream_id,
                    payload: chunk.to_vec(),
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"))?;
        }
        Ok(())
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        if !self.finished {
            self.finished = true;
            let _ = self
                .write_tx
                .send(MuxFrame::Fin {
                    stream_id: self.stream_id,
                })
                .await;
        }
        Ok(())
    }
}

impl Drop for MuxSendStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.write_tx.try_send(MuxFrame::Fin {
                stream_id: self.stream_id,
            });
        }
    }
}

impl AsyncWrite for MuxSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream finished",
            )));
        }
        let n = buf.len().min(MAX_MUX_PAYLOAD);
        let frame = MuxFrame::Data {
            stream_id: self.stream_id,
            payload: buf[..n].to_vec(),
        };
        match self.write_tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Yield briefly by returning Pending and waking immediately.
                _cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            self.finished = true;
            let _ = self.write_tx.try_send(MuxFrame::Fin {
                stream_id: self.stream_id,
            });
        }
        Poll::Ready(Ok(()))
    }
}

pub struct MuxRecvStream {
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl MuxRecvStream {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            pending: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.pending.len() {
            let avail = self.pending.len() - self.pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.pending.len() {
                self.pending.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }
        match self.rx.recv().await {
            Some(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending = chunk;
                    self.pos = n;
                }
                Ok(n)
            }
            None => {
                self.eof = true;
                Ok(0)
            }
        }
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream eof"));
            }
            filled += n;
        }
        Ok(())
    }
}

impl AsyncRead for MuxRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.pending.len() {
            let avail = self.pending.len() - self.pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.pending[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.pending.len() {
                self.pending.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending = chunk;
                    self.pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
