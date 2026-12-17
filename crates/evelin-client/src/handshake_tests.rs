// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use super::{build_client_offer, handshake_over};
use evelin_channel::Mux;
use evelin_core::Error;
use evelin_crypto::{os_rng, sig};
use evelin_handshake::{FINISH_LEN, ServerHandshake, framing};
use evelin_record::{RecordReceiver, RecordSender};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn count(&self, message: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .matches(message)
            .count()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn finish_and_first_authenticated_server_record_are_distinct() {
    for (version, deliver_finish) in [(1, false), (1, true), (2, false), (2, true)] {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .without_time()
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let server_id = sig::generate_keypair(&mut os_rng());
        let client_id = sig::generate_keypair(&mut os_rng());
        let server_pin = server_id.public_key().fingerprint();
        let client_pin = client_id.public_key().fingerprint();
        let (client_io, mut server_io) = duplex(64 * 1024);
        let client = handshake_over(client_io, client_id, server_pin, "test-peer", version, 64);
        let allow = |fp: &[u8; 32]| {
            if fp == &client_pin {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let server = async {
            let hello = framing::read_hello_client(&mut server_io, version == 2)
                .await
                .unwrap();
            let (state, hello) = ServerHandshake::respond(
                server_id,
                &hello,
                &allow,
                build_client_offer(version, 64),
            )
            .unwrap();
            server_io.write_all(&hello).await.unwrap();
            state
        };
        let (client, server_state) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        let (client, _state) = client.unwrap();
        assert_eq!(log.count("server authenticated, client Finish sent"), 1);
        assert_eq!(log.count("first authenticated server record received"), 0);

        // The transport has accepted the client's write. The server has not
        // read Finish yet and may close without ever verifying it.
        if !deliver_finish {
            drop(server_io);
            let opened =
                tokio::time::timeout(Duration::from_secs(5), client.open("session", vec![]))
                    .await
                    .unwrap();
            assert!(opened.is_err());
            assert_eq!(log.count("first authenticated server record received"), 0);
            continue;
        }
        let mut finish = vec![0; FINISH_LEN];
        tokio::time::timeout(Duration::from_secs(5), server_io.read_exact(&mut finish))
            .await
            .unwrap()
            .unwrap();
        let keys = server_state.finalize(&finish).unwrap();
        assert_eq!(log.count("first authenticated server record received"), 0);

        let (read, write) = split(server_io);
        let (server, mut opens, _tasks) = Mux::spawn(
            RecordSender::new(write, keys.outbound),
            RecordReceiver::new(read, keys.inbound),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            let accept = async {
                let open = opens.recv().await.unwrap();
                server.accept_inbound(open.peer_id, vec![]).await.unwrap()
            };
            let (opened, _accepted) = tokio::join!(client.open("session", vec![]), accept);
            opened.unwrap()
        })
        .await
        .unwrap();
        assert_eq!(log.count("first authenticated server record received"), 1);
    }
}
