use trillium::{Conn, KnownHeaderName as H, Method, Status};
use trillium_cors::Cors;
use trillium_testing::{TestServer, harness, test};

// the shape a protocol crate exports its CORS requirements in: plain lists, to be combined
// with whatever the application adds of its own
const LIBRARY_ALLOWED: [&str; 6] = [
    "content-type",
    "connect-protocol-version",
    "connect-timeout-ms",
    "grpc-timeout",
    "x-grpc-web",
    "x-user-agent",
];
const LIBRARY_EXPOSED: [&str; 3] = ["grpc-status", "grpc-message", "grpc-status-details-bin"];

fn app(cors: Cors) -> impl trillium::Handler {
    (cors, |conn: Conn| async move { conn.ok("the app ran") })
}

fn origin() -> Cors {
    Cors::allow_origins(["https://app.example.com"])
}

#[test(harness)]
async fn allow_headers_accumulates() {
    let cors = origin()
        .allow_headers(LIBRARY_ALLOWED)
        .allow_headers(["authorization"]);
    let app = TestServer::new(app(cors)).await;

    // one header from each call: approval consults the accumulated list, and the response
    // names all of it
    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(
            H::AccessControlRequestHeaders,
            "authorization, connect-protocol-version, content-type",
        )
        .await
        .assert_status(Status::NoContent)
        .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
        .assert_header(
            H::AccessControlAllowHeaders,
            "Content-Type, connect-protocol-version, connect-timeout-ms, grpc-timeout, \
             x-grpc-web, x-user-agent, Authorization",
        );

    // still strict: a header neither call named refuses the whole preflight
    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(H::AccessControlRequestHeaders, "content-type, x-unlisted")
        .await
        .assert_status(Status::NoContent)
        .assert_no_header("access-control-allow-origin")
        .assert_no_header("access-control-allow-headers");
}

#[test(harness)]
async fn the_accumulated_list_is_sent_whole_with_credentials() {
    let cors = origin()
        .allow_headers(LIBRARY_ALLOWED)
        .allow_headers(["authorization"])
        .allow_credentials();
    let app = TestServer::new(app(cors)).await;

    // credentials change how the wildcard is sent, not how a list is
    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(H::AccessControlRequestHeaders, "authorization, x-grpc-web")
        .await
        .assert_header(H::AccessControlAllowCredentials, "true")
        .assert_header(
            H::AccessControlAllowHeaders,
            "Content-Type, connect-protocol-version, connect-timeout-ms, grpc-timeout, \
             x-grpc-web, x-user-agent, Authorization",
        );

    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(H::AccessControlRequestHeaders, "authorization, x-unlisted")
        .await
        .assert_no_header("access-control-allow-origin");
}

#[test(harness)]
async fn allowed_headers_are_deduplicated_ignoring_case() {
    let cors = origin()
        .allow_headers(["content-type", "x-custom", "X-Custom"])
        .allow_headers([
            H::ContentType.into(),
            trillium::HeaderName::from("X-CUSTOM"),
        ])
        .allow_headers(["x-other"]);
    let app = TestServer::new(app(cors)).await;

    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(H::AccessControlRequestHeaders, "x-custom")
        .await
        .assert_header(
            H::AccessControlAllowHeaders,
            "Content-Type, x-custom, x-other",
        );
}

#[test(harness)]
async fn allow_any_header_wins_in_either_order() {
    for cors in [
        origin().allow_any_header().allow_headers(["x-listed"]),
        origin().allow_headers(["x-listed"]).allow_any_header(),
    ] {
        let app = TestServer::new(app(cors)).await;

        app.build(Method::Options, "/")
            .with_request_header(H::Origin, "https://app.example.com")
            .with_request_header(H::AccessControlRequestMethod, "POST")
            .with_request_header(H::AccessControlRequestHeaders, "x-unlisted")
            .await
            .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
            .assert_header(H::AccessControlAllowHeaders, "*");
    }
}

#[test(harness)]
async fn allow_any_header_wins_in_either_order_with_credentials() {
    for cors in [
        origin().allow_any_header().allow_headers(["x-listed"]),
        origin().allow_headers(["x-listed"]).allow_any_header(),
    ] {
        let app = TestServer::new(app(cors.allow_credentials())).await;

        // the names the preflight asked for, not the list that `any` superseded
        app.build(Method::Options, "/")
            .with_request_header(H::Origin, "https://app.example.com")
            .with_request_header(H::AccessControlRequestMethod, "POST")
            .with_request_header(H::AccessControlRequestHeaders, "x-unlisted, x-else")
            .await
            .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
            .assert_header(H::AccessControlAllowHeaders, "x-unlisted, x-else");
    }
}

#[test(harness)]
async fn expose_headers_accumulates_and_deduplicates() {
    let cors = origin()
        .expose_headers(LIBRARY_EXPOSED)
        .expose_headers(["trailer-x-cost", "Grpc-Status"]);
    let app = TestServer::new(app(cors)).await;

    app.get("/")
        .with_request_header(H::Origin, "https://app.example.com")
        .await
        .assert_ok()
        .assert_header(
            H::AccessControlExposeHeaders,
            "grpc-status, grpc-message, grpc-status-details-bin, trailer-x-cost",
        );
}

#[test(harness)]
async fn expose_any_header_wins_in_either_order() {
    for cors in [
        origin().expose_any_header().expose_headers(["x-listed"]),
        origin().expose_headers(["x-listed"]).expose_any_header(),
    ] {
        let app = TestServer::new(app(cors)).await;

        app.get("/")
            .with_request_header(H::Origin, "https://app.example.com")
            .await
            .assert_header(H::AccessControlExposeHeaders, "*");
    }
}

#[test(harness)]
async fn allow_methods_accumulates_and_deduplicates() {
    let cors = origin()
        .allow_methods([Method::Put, Method::Delete])
        .allow_methods([Method::Delete, Method::Patch, Method::Patch]);
    let app = TestServer::new(app(cors)).await;

    for method in ["PUT", "DELETE", "PATCH"] {
        app.build(Method::Options, "/")
            .with_request_header(H::Origin, "https://app.example.com")
            .with_request_header(H::AccessControlRequestMethod, method)
            .await
            .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
            .assert_header(H::AccessControlAllowMethods, "PUT, DELETE, PATCH");
    }
}

#[test(harness)]
async fn an_empty_list_changes_nothing() {
    let none = std::iter::empty::<&'static str>;

    let cors = origin()
        .allow_methods([Method::Delete])
        .allow_methods([])
        .allow_headers(["x-custom"])
        .allow_headers(none())
        .expose_headers(["x-page-count"])
        .expose_headers(none());
    let app = TestServer::new(app(cors)).await;

    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "DELETE")
        .with_request_header(H::AccessControlRequestHeaders, "x-custom")
        .await
        .assert_header(H::AccessControlAllowMethods, "DELETE")
        .assert_header(H::AccessControlAllowHeaders, "x-custom");

    app.get("/")
        .with_request_header(H::Origin, "https://app.example.com")
        .await
        .assert_header(H::AccessControlExposeHeaders, "x-page-count");

    // on a handler with nothing configured there is still nothing to send
    let cors = origin()
        .allow_methods([])
        .allow_headers(none())
        .expose_headers(none());
    let app = TestServer::new(self::app(cors)).await;

    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .await
        .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
        .assert_no_header("access-control-allow-methods")
        .assert_no_header("access-control-allow-headers");

    app.get("/")
        .with_request_header(H::Origin, "https://app.example.com")
        .await
        .assert_header(H::AccessControlAllowOrigin, "https://app.example.com")
        .assert_no_header("access-control-expose-headers");

    // and it does not narrow a wildcard
    let cors = origin()
        .allow_any_header()
        .allow_headers(none())
        .expose_any_header()
        .expose_headers(none());
    let app = TestServer::new(self::app(cors)).await;

    app.build(Method::Options, "/")
        .with_request_header(H::Origin, "https://app.example.com")
        .with_request_header(H::AccessControlRequestMethod, "POST")
        .with_request_header(H::AccessControlRequestHeaders, "x-whatever")
        .await
        .assert_header(H::AccessControlAllowHeaders, "*");

    app.get("/")
        .with_request_header(H::Origin, "https://app.example.com")
        .await
        .assert_header(H::AccessControlExposeHeaders, "*");
}
