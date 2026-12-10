//! Exercise the upstream as a client of a loopback HTTPS resolver.
use super::*;
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame, Incoming},
    header,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const MIME: &str = "application/dns-message";
struct Seen {
    parts: hyper::http::request::Parts,
    body: Bytes,
    sni: Option<String>,
}

async fn respond(
    req: Request<Incoming>,
    seen: mpsc::UnboundedSender<Seen>,
    sni: Option<String>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let path = parts.uri.path().to_owned();
    let msg = Message::from_vec(&body).unwrap();
    seen.send(Seen { parts, body, sni }).unwrap();
    let mut resp = Message::response(msg.metadata.id, msg.metadata.op_code);
    resp.queries = msg.queries;
    resp.metadata.response_code = ResponseCode::NXDomain;
    if path == "/wrong-id" {
        resp.metadata.id ^= 1;
    }
    let mut bytes = resp.to_vec().unwrap();
    let mut builder = Response::builder();
    match path.as_str() {
        "/status" => builder = builder.status(503),
        "/redirect" => builder = builder.status(307).header(header::LOCATION, "/followed"),
        "/bad-wire" => bytes = vec![0],
        "/oversize" | "/streamed" => bytes.resize(65_536, 0),
        "/stall" => return std::future::pending().await,
        _ => (),
    }
    if path != "/missing-type" {
        builder = builder.header(
            header::CONTENT_TYPE,
            if path == "/bad-type" {
                "text/html"
            } else {
                MIME
            },
        );
    }
    let body = if path == "/streamed" {
        // No Content-Length, and each individual data frame is below the DNS message limit.
        let tail = bytes.split_off(32_768);
        StreamBody::new(futures::stream::iter(
            [bytes, tail].map(|b| Ok(Frame::data(Bytes::from(b)))),
        ))
        .boxed()
    } else {
        Full::new(Bytes::from(bytes)).boxed()
    };
    Ok(builder.body(body).unwrap())
}

async fn serve(config: rustls::ServerConfig) -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                let service = service_fn(move |req| respond(req, tx.clone(), sni.clone()));
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (addr, rx)
}

fn credentials() -> (rustls::ServerConfig, tokio_rustls::TlsConnector) {
    let ck = rcgen::generate_simple_self_signed(vec!["resolver.test".into(), "127.0.0.1".into()])
        .unwrap();
    let cert = ck.cert.der().clone();
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            ck.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (server, tokio_rustls::TlsConnector::from(Arc::new(client)))
}

async fn exchange(
    endpoint: &str,
    q: &Message,
    connector: &tokio_rustls::TlsConnector,
) -> Result<Message> {
    let Upstream::Https {
        addr, sni, path, ..
    } = Upstream::parse(endpoint)?
    else {
        unreachable!()
    };
    doh::query(addr, &sni, &path, q, connector.clone()).await
}

#[tokio::test]
async fn verified_post_and_response_validation() {
    let (config, connector) = credentials();
    let (addr, mut seen) = serve(config).await;
    let mut q = Message::query();
    q.metadata.id = 0x1234;
    q.add_query(Query::query(
        Name::from_ascii("question.test.").unwrap(),
        RecordType::AAAA,
    ));
    let base = format!("https://{addr}");
    for (identity, host) in [("#resolver.test", "resolver.test"), ("", "127.0.0.1")] {
        let endpoint = format!("{base}/resolver/tenant{identity}");
        let answer = exchange(&endpoint, &q, &connector).await.unwrap();
        assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(answer.metadata.id, q.metadata.id);
        let request = seen.try_recv().unwrap();
        assert_eq!(request.parts.method, hyper::Method::POST);
        assert_eq!(request.parts.uri.path(), "/resolver/tenant");
        assert_eq!(request.parts.headers[header::CONTENT_TYPE], MIME);
        assert_eq!(request.parts.headers[header::ACCEPT], MIME);
        assert_eq!(
            request.parts.headers[header::HOST],
            format!("{host}:{}", addr.port())
        );
        assert_eq!(request.sni.as_deref(), identity.strip_prefix('#'));
        assert_eq!(request.body.as_ref(), q.to_vec().unwrap());
    }
    let trusted_name = format!("{base}/resolver#resolver.test");
    let (_, unrelated_root) = credentials();
    assert!(exchange(&trusted_name, &q, &unrelated_root).await.is_err());
    assert!(
        exchange(&format!("{base}/resolver#wrong.test"), &q, &connector)
            .await
            .is_err()
    );
    assert!(
        seen.try_recv().is_err(),
        "verification failures must precede the POST"
    );

    for path in [
        "/status",
        "/redirect",
        "/missing-type",
        "/bad-type",
        "/bad-wire",
        "/wrong-id",
        "/oversize",
        "/streamed",
    ] {
        assert!(
            exchange(&format!("{base}{path}#resolver.test"), &q, &connector)
                .await
                .is_err(),
            "accepted invalid response from {path}"
        );
        assert_eq!(seen.try_recv().unwrap().parts.uri.path(), path);
        assert!(
            seen.try_recv().is_err(),
            "unexpected extra request after {path}"
        );
    }
}

#[tokio::test]
async fn race_deadline_bounds_stalled_https_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = Upstream::parse(&format!(
        "https://{}/dns-query",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let q = Message::query();
    let upstreams = [upstream];
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        let (connection, reply) = tokio::join!(
            listener.accept(),
            race(&upstreams, &q, Duration::from_millis(150))
        );
        connection.unwrap();
        reply.unwrap_err()
    })
    .await
    .expect("race did not enforce the configured deadline");
    assert!(result.to_string().contains("timeout"), "{result:#}");
}
