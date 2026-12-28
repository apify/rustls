//! ALPS (draft-vvv-tls-alps) against a fake server: rustls's own server doesn't implement it.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use std::collections::HashMap;
use std::sync::Mutex;

use pki_types::{CertificateDer, ServerName};

use super::*;
use crate::crypto::cipher::{InboundOpaqueMessage, MessageEncrypter};
use crate::crypto::tls13::OkmBlock;
use crate::crypto::{CryptoProvider, aws_lc_rs};
use crate::enums::{CipherSuite, ContentType, ProtocolVersion};
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::Compression;
use crate::msgs::handshake::{
    CertificatePayloadTls13, HandshakeMessagePayload, HandshakePayload, KeyShareEntry,
    NewSessionTicketPayloadTls13, ProtocolName, Random, ServerExtensions, ServerHelloPayload,
    SessionId, SingleProtocolName,
};
use crate::msgs::message::{Message, MessagePayload, PlainMessage};
use crate::sync::Arc;
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key, hkdf_expand_label_block};
use crate::verify::{DigitallySignedStruct, NoVerifier};
use crate::version::TLS13;
use crate::{
    ClientConfig, ClientConnection, Error, KeyLog, PeerMisbehaved, SupportedProtocolVersion,
};

const ALPS_OLD: u16 = 0x4469;
const ALPS_NEW: u16 = 0x44cd;
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;

#[test]
fn alps_protocols_are_encoded_as_a_protocol_name_list() {
    for (new_codepoint, sent, not_sent) in [(true, ALPS_NEW, ALPS_OLD), (false, ALPS_OLD, ALPS_NEW)]
    {
        let hello = sent_extensions(config(&["h2"], new_codepoint, &["h2", "http/1.1"]));
        assert_eq!(
            hello.get(&sent),
            Some(&vec![0x00, 0x03, 0x02, b'h', b'2']),
            "list length, then each name with its length"
        );
        assert_eq!(hello.get(&not_sent), None);
    }
}

#[test]
fn alps_is_offered_only_for_protocols_in_alpn() {
    let offered = |alps: &[&str], alpn: &[&str]| {
        sent_extensions(config(alps, true, alpn))
            .get(&ALPS_NEW)
            .cloned()
    };

    assert_eq!(offered(&[], &["h2", "http/1.1"]), None);
    assert_eq!(offered(&["h2"], &[]), None);
    assert_eq!(offered(&["h2"], &["http/1.1"]), None);
    assert_eq!(
        offered(&["h2", "h3"], &["h3"]),
        Some(vec![0x00, 0x03, 0x02, b'h', b'3'])
    );
    assert_eq!(
        offered(&["h3", "h2"], &["h2", "h3"]),
        Some(vec![0x00, 0x06, 0x02, b'h', b'2', 0x02, b'h', b'3'])
    );
}

#[cfg(feature = "tls12")]
#[test]
fn alps_is_not_offered_without_tls13() {
    let config = config_for(&["h2"], true, &["h2"], &[&crate::version::TLS12]);
    assert_eq!(sent_extensions(config).get(&ALPS_NEW), None);
}

#[test]
fn alps_is_not_offered_without_supported_versions() {
    // As in OkHttp 3's fingerprint: without the extension, a server can't select TLS 1.3.
    let mut config = config(&["h2"], true, &["h2"]);
    extensions_config(&mut config).supported_versions = false;
    assert_eq!(sent_extensions(config).get(&ALPS_NEW), None);
}

#[test]
fn negotiated_alps_is_answered_with_client_encrypted_extensions() {
    for (new_codepoint, codepoint) in [(true, [0x44, 0xcd]), (false, [0x44, 0x69])] {
        let mut server = FakeServer::start(config(&["h2"], new_codepoint, &["h2", "http/1.1"]));
        server
            .send_encrypted_extensions(alps_reply(new_codepoint, Some("h2")))
            .unwrap();

        // EncryptedExtensions, holding only an empty extension with the same codepoint.
        let mut expected = vec![0x08, 0x00, 0x00, 0x06, 0x00, 0x04];
        expected.extend(codepoint);
        expected.extend([0x00, 0x00]);
        assert_eq!(server.finish_handshake(), expected);
    }
}

#[test]
fn unanswered_alps_offer_sends_no_client_encrypted_extensions() {
    let mut server = FakeServer::start(config(&["h2"], true, &["h2", "http/1.1"]));
    server
        .send_encrypted_extensions(ServerExtensions {
            selected_protocol: selected("h2"),
            ..ServerExtensions::default()
        })
        .unwrap();
    assert!(server.finish_handshake().is_empty());
}

#[test]
fn early_data_is_only_offered_with_the_alps_of_the_session() {
    let mut config = config(&["h2"], true, &["h2", "http/1.1"]);
    config.enable_early_data = true;
    let mut without_alps = config.clone();
    extensions_config(&mut without_alps)
        .alps_protocols
        .clear();
    let mut without_h2 = config.clone();
    without_h2.alpn_protocols = vec![b"http/1.1".to_vec()];

    let assert_offers = |config: &ClientConfig, early_data: bool| {
        let hello = sent_extensions(config.clone());
        assert!(hello.contains_key(&PRE_SHARED_KEY));
        assert_eq!(hello.contains_key(&EARLY_DATA), early_data);
    };

    // Each ticket is used once.
    let mut server = FakeServer::start(config.clone());
    server
        .send_encrypted_extensions(alps_reply(true, Some("h2")))
        .unwrap();
    server.finish_handshake();
    server.send_tickets(4);
    assert_offers(&without_alps, false);
    assert_offers(&without_h2, false);
    assert_offers(&config, true);

    // A session resumed with early data has the ALPS state of the original one.
    let mut server = FakeServer::start_resumed(config.clone());
    server
        .send_encrypted_extensions(ServerExtensions {
            selected_protocol: selected("h2"),
            early_data_ack: Some(()),
            ..ServerExtensions::default()
        })
        .unwrap();
    server.send_finished();
    server.send_tickets(2);
    assert_offers(&without_alps, false);
    assert_offers(&config, true);
}

#[test]
fn early_data_does_not_need_alps_if_the_session_has_none() {
    let mut config = config(&["h2"], true, &["h2"]);
    config.enable_early_data = true;
    let mut server = FakeServer::start(config.clone());
    server
        .send_encrypted_extensions(ServerExtensions {
            selected_protocol: selected("h2"),
            ..ServerExtensions::default()
        })
        .unwrap();
    server.finish_handshake();
    server.send_tickets(1);

    extensions_config(&mut config)
        .alps_protocols
        .clear();
    assert!(sent_extensions(config).contains_key(&EARLY_DATA));
}

#[test]
fn invalid_alps_replies_are_refused() {
    let reply_to = |alps: &[&str], reply: ServerExtensions<'_>| {
        FakeServer::start(config(alps, true, &["h2", "http/1.1"])).send_encrypted_extensions(reply)
    };

    // ALPS without ALPN, or for a protocol that we didn't offer it for.
    for selected in [None, Some("http/1.1")] {
        assert_eq!(
            reply_to(&["h2"], alps_reply(true, selected)),
            Err(PeerMisbehaved::ApplicationSettingsForUnofferedProtocol.into())
        );
    }

    // The codepoint that we didn't send.
    assert_eq!(
        reply_to(&["h2"], alps_reply(false, Some("h2"))),
        Err(PeerMisbehaved::UnsolicitedEncryptedExtension.into())
    );

    // We didn't offer ALPS at all.
    assert_eq!(
        reply_to(&[], alps_reply(true, Some("h2"))),
        Err(PeerMisbehaved::UnsolicitedEncryptedExtension.into())
    );
}

#[cfg(feature = "tls12")]
#[test]
fn alps_is_refused_in_tls12_server_hello() {
    let config = config_for(&["h2"], true, &["h2"], &[&TLS13, &crate::version::TLS12]);
    let (mut conn, _) = start(config);
    let hello = server_hello(ProtocolVersion::TLSv1_2, alps_reply(true, Some("h2")));
    assert_eq!(
        receive(&mut conn, &hello.into_wire_bytes()),
        Err(PeerMisbehaved::UnsolicitedServerHelloExtension.into())
    );
}

/// What a server accepting ALPS sends: its settings, for the `selected` ALPN protocol.
fn alps_reply(new_codepoint: bool, selected_protocol: Option<&str>) -> ServerExtensions<'static> {
    let settings = Some(Payload::new(b"server settings".to_vec()));
    let (application_settings, application_settings_new) = match new_codepoint {
        true => (None, settings),
        false => (settings, None),
    };
    ServerExtensions {
        selected_protocol: selected_protocol.and_then(selected),
        application_settings,
        application_settings_new,
        ..ServerExtensions::default()
    }
}

fn selected(protocol: &str) -> Option<SingleProtocolName> {
    Some(SingleProtocolName::new(ProtocolName::from(
        protocol.as_bytes().to_vec(),
    )))
}

fn config(alps: &[&str], new_codepoint: bool, alpn: &[&str]) -> ClientConfig {
    config_for(alps, new_codepoint, alpn, &[&TLS13])
}

fn config_for(
    alps: &[&str],
    use_new_alps_codepoint: bool,
    alpn: &[&str],
    versions: &[&'static SupportedProtocolVersion],
) -> ClientConfig {
    let names = |list: &[&str]| -> Vec<Vec<u8>> {
        list.iter()
            .map(|name| name.as_bytes().to_vec())
            .collect()
    };
    let fingerprint = TlsFingerprint::new(
        vec![
            FingerprintCipherSuite::TLS13_AES_128_GCM_SHA256,
            FingerprintCipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ],
        // P-256 rather than X25519: `fips` builds drop X25519 from the provider.
        vec![FingerprintKeyExchangeGroup::Secp256r1],
        vec![FingerprintSignatureAlgorithm::EcdsaSecp256r1Sha256],
        TlsExtensionsConfig {
            alps_protocols: names(alps),
            use_new_alps_codepoint,
            supported_versions: true,
            ..TlsExtensionsConfig::default()
        },
        Vec::new(),
        None,
    );
    let provider = CryptoProvider::builder()
        .with_tls_fingerprint(fingerprint.clone())
        .build();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier::with_default_schemes()))
        .with_tls_fingerprint(fingerprint)
        .with_no_client_auth();
    config.alpn_protocols = names(alpn);
    config
}

fn extensions_config(config: &mut ClientConfig) -> &mut TlsExtensionsConfig {
    &mut config
        .tls_fingerprint
        .as_mut()
        .unwrap()
        .extensions
}

/// Starts a client, returning its ClientHello message.
fn start(config: ClientConfig) -> (ClientConnection, Vec<u8>) {
    let mut conn =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut record = Vec::new();
    conn.write_tls(&mut record).unwrap();
    // With early data, a fake ChangeCipherSpec follows.
    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    (conn, record[5..5 + len].to_vec())
}

/// The bodies of the ClientHello extensions `config` produces, by type.
fn sent_extensions(config: ClientConfig) -> HashMap<u16, Vec<u8>> {
    let (_, hello) = start(config);
    let mut rest = &hello[4 + 2 + 32..]; // handshake header, legacy_version, random
    let mut take = |len_bytes: usize| {
        let (len, tail) = rest.split_at(len_bytes);
        let len = len
            .iter()
            .fold(0, |len, byte| len << 8 | usize::from(*byte));
        let (body, tail) = tail.split_at(len);
        rest = tail;
        body
    };
    take(1); // legacy_session_id
    take(2); // cipher_suites
    take(1); // legacy_compression_methods
    let mut extensions = take(2);

    let mut out = HashMap::new();
    while !extensions.is_empty() {
        let typ = u16::from_be_bytes([extensions[0], extensions[1]]);
        let end = 4 + usize::from(u16::from_be_bytes([extensions[2], extensions[3]]));
        assert!(
            out.insert(typ, extensions[4..end].to_vec())
                .is_none()
        );
        extensions = &extensions[end..];
    }
    out
}

fn server_hello(
    version: ProtocolVersion,
    extensions: ServerExtensions<'static>,
) -> Message<'static> {
    let cipher_suite = match version {
        ProtocolVersion::TLSv1_3 => CipherSuite::TLS13_AES_128_GCM_SHA256,
        _ => CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    };
    Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random([0; 32]),
                session_id: SessionId::empty(),
                cipher_suite,
                compression_method: Compression::Null,
                extensions: Box::new(extensions),
            },
        ))),
    }
}

fn receive(conn: &mut ClientConnection, mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        conn.read_tls(&mut bytes).unwrap();
        conn.process_new_packets()?;
    }
    Ok(())
}

/// A TLS1.3 server, which gets the traffic secrets from the client's key log.
struct FakeServer {
    conn: ClientConnection,
    secrets: Arc<Secrets>,
    transcript: Vec<u8>,
    encrypter: Box<dyn MessageEncrypter>,
    sent: u64,
}

impl FakeServer {
    /// Goes up to the ServerHello.
    fn start(config: ClientConfig) -> Self {
        Self::start_with(config, None)
    }

    /// Like `start`, resuming the session that the client offers.
    fn start_resumed(config: ClientConfig) -> Self {
        Self::start_with(config, Some(0))
    }

    fn start_with(mut config: ClientConfig, preshared_key: Option<u16>) -> Self {
        let secrets = Arc::new(Secrets::default());
        config.key_log = secrets.clone();
        let (mut conn, mut transcript) = start(config);

        let key_share = aws_lc_rs::kx_group::SECP256R1
            .start()
            .unwrap();
        let hello = server_hello(
            ProtocolVersion::TLSv1_3,
            ServerExtensions {
                key_share: Some(KeyShareEntry::new(key_share.group(), key_share.pub_key())),
                selected_version: Some(ProtocolVersion::TLSv1_3),
                preshared_key,
                ..ServerExtensions::default()
            },
        )
        .into_wire_bytes();
        transcript.extend(&hello[5..]);
        receive(&mut conn, &hello).unwrap();

        let encrypter = secrets.encrypter("SERVER_HANDSHAKE_TRAFFIC_SECRET");
        Self {
            conn,
            secrets,
            transcript,
            encrypter,
            sent: 0,
        }
    }

    fn send(&mut self, payload: HandshakePayload<'_>) -> Result<(), Error> {
        let message = HandshakeMessagePayload(payload);
        message.encode(&mut self.transcript);
        let message = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(message),
        });
        let record = self
            .encrypter
            .encrypt(message.borrow_outbound(), self.sent)
            .unwrap()
            .encode();
        self.sent += 1;
        receive(&mut self.conn, &record)
    }

    fn send_encrypted_extensions(&mut self, exts: ServerExtensions<'_>) -> Result<(), Error> {
        self.send(HandshakePayload::EncryptedExtensions(Box::new(exts)))
    }

    /// Sends the rest of the server's flight, and checks that the client's one is valid.
    ///
    /// Returns what the client sent before its Finished.
    fn finish_handshake(&mut self) -> Vec<u8> {
        let cert = CertificateDer::from(&b"not checked"[..]);
        self.send(HandshakePayload::CertificateTls13(
            CertificatePayloadTls13::new([&cert].into_iter(), None),
        ))
        .unwrap();
        self.send(HandshakePayload::CertificateVerify(
            DigitallySignedStruct::new(SignatureScheme::ECDSA_NISTP256_SHA256, Vec::new()),
        ))
        .unwrap();
        self.send_finished();

        let mut flight = self.receive_client_flight();
        let finished = flight.split_off(flight.len() - 36);
        self.transcript.extend(&flight);
        assert_eq!(finished[..4], [20, 0, 0, 32]);
        assert_eq!(
            finished[4..],
            self.verify_data("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
        );
        flight
    }

    /// Sends the server's Finished, which completes the client's handshake.
    fn send_finished(&mut self) {
        let verify_data = self.verify_data("SERVER_HANDSHAKE_TRAFFIC_SECRET");
        self.send(HandshakePayload::Finished(Payload::new(verify_data)))
            .unwrap();
        assert!(!self.conn.is_handshaking());

        self.encrypter = self
            .secrets
            .encrypter("SERVER_TRAFFIC_SECRET_0");
        self.sent = 0;
    }

    /// Sends `count` tickets that allow early data.
    fn send_tickets(&mut self, count: u8) {
        for i in 0..count {
            let mut ticket = NewSessionTicketPayloadTls13::new(3600, 0, vec![i], vec![i]);
            ticket.extensions.max_early_data_size = Some(1024);
            self.send(HandshakePayload::NewSessionTicketTls13(ticket))
                .unwrap();
        }
    }

    fn receive_client_flight(&mut self) -> Vec<u8> {
        let expander = suite().hkdf_provider.expander_for_okm(
            &self
                .secrets
                .get("CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
        );
        let mut decrypter = suite().aead_alg.decrypter(
            derive_traffic_key(expander.as_ref(), suite().aead_alg),
            derive_traffic_iv(expander.as_ref()),
        );

        let mut records = Vec::new();
        self.conn
            .write_tls(&mut records)
            .unwrap();
        // The client's fake ChangeCipherSpec is plaintext.
        let mut records = records
            .strip_prefix(&[20, 3, 3, 0, 1, 1][..])
            .unwrap()
            .to_vec();
        let (header, body) = records.split_at_mut(5);
        assert_eq!(
            usize::from(u16::from_be_bytes([header[3], header[4]])),
            body.len(),
            "the flight is a single record"
        );
        let message = decrypter
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    body,
                ),
                0,
            )
            .unwrap();
        assert_eq!(message.typ, ContentType::Handshake);
        message.payload.to_vec()
    }

    /// The contents of a Finished at this point of the handshake.
    fn verify_data(&self, secret: &str) -> Vec<u8> {
        let hash = suite()
            .common
            .hash_provider
            .hash(&self.transcript);
        let expander = suite()
            .hkdf_provider
            .expander_for_okm(&self.secrets.get(secret));
        let key = hkdf_expand_label_block(expander.as_ref(), b"finished", &[]);
        suite()
            .hkdf_provider
            .hmac_sign(&key, hash.as_ref())
            .as_ref()
            .to_vec()
    }
}

fn suite() -> &'static Tls13CipherSuite {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
}

#[derive(Debug, Default)]
struct Secrets(Mutex<HashMap<String, Vec<u8>>>);

impl Secrets {
    fn get(&self, label: &str) -> OkmBlock {
        OkmBlock::new(&self.0.lock().unwrap()[label])
    }

    fn encrypter(&self, label: &str) -> Box<dyn MessageEncrypter> {
        let expander = suite()
            .hkdf_provider
            .expander_for_okm(&self.get(label));
        suite().aead_alg.encrypter(
            derive_traffic_key(expander.as_ref(), suite().aead_alg),
            derive_traffic_iv(expander.as_ref()),
        )
    }
}

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .insert(label.to_string(), secret.to_vec());
    }
}
