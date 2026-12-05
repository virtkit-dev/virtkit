use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection,
};
use vk_tls::{Backend, backend, provider_for};

/// Move a flight over memory, including any records read_tls takes in separate reads.
fn transfer(sender: &mut Connection, receiver: &mut Connection) -> usize {
    let mut flight = Vec::new();
    while sender.wants_write() {
        assert!(sender.write_tls(&mut flight).unwrap() > 0);
    }
    let mut bytes = flight.as_slice();
    while !bytes.is_empty() {
        assert!(receiver.read_tls(&mut bytes).unwrap() > 0);
        receiver.process_new_packets().unwrap();
    }
    flight.len()
}

fn handshake(client: Backend, server: Backend, group: NamedGroup) {
    if [client, server].contains(&Backend::Graviola) && backend() != Backend::Graviola {
        eprintln!("skipped: this CPU cannot run graviola");
        return;
    }
    let cert = CertificateDer::from_pem_slice(include_bytes!("fixtures/server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/server-key.pem")).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let client = ClientConfig::builder_with_provider(Arc::new(provider_for(client)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(provider_for(server)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let name = ServerName::from(Ipv4Addr::LOCALHOST);
    let mut client = Connection::Client(ClientConnection::new(Arc::new(client), name).unwrap());
    let mut server = Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    while client.is_handshaking() || server.is_handshaking() {
        let sent = transfer(&mut client, &mut server);
        let received = transfer(&mut server, &mut client);
        assert!(sent + received > 0, "handshake stalled");
    }
    for peer in [client, server] {
        assert_eq!(peer.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(peer.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(peer.negotiated_key_exchange_group().unwrap().name(), group);
    }
}

#[test]
fn ring_to_ring() {
    handshake(Backend::Ring, Backend::Ring, NamedGroup::X25519);
}

#[test]
fn ring_to_graviola() {
    handshake(Backend::Ring, Backend::Graviola, NamedGroup::X25519);
}

#[test]
fn graviola_to_ring() {
    handshake(Backend::Graviola, Backend::Ring, NamedGroup::X25519);
}

#[test]
fn graviola_to_graviola() {
    handshake(
        Backend::Graviola,
        Backend::Graviola,
        NamedGroup::X25519MLKEM768,
    );
}

#[test]
fn rsa_pkcs1_certificate_with_absent_parameters() {
    // The RSA CA signed the leaf with SHA-256 after omitting the NULL parameters
    // from both the inner and outer signature AlgorithmIdentifiers.
    let mut chain =
        CertificateDer::pem_slice_iter(include_bytes!("fixtures/rsa-absent-params-chain.pem"));
    let leaf = chain.next().unwrap().unwrap();
    let leaf = ParsedCertificate::try_from(&leaf).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(chain.next().unwrap().unwrap()).unwrap();
    let verify = |provider: &CryptoProvider| {
        verify_server_cert_signed_by_trust_anchor(
            &leaf,
            &roots,
            &[],
            UnixTime::now(),
            provider.signature_verification_algorithms.all,
        )
    };
    // Only ring's algorithms match this signature identifier, so webpki can verify
    // the certificate even on CPUs that cannot run graviola's cryptography.
    for backend in [Backend::Ring, Backend::Graviola] {
        verify(&provider_for(backend)).unwrap();
    }
    // Graviola's own provider lacks the added algorithms.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    verify(&rustls_graviola::default_provider()).unwrap_err();
}
