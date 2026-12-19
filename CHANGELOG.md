# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-19

One behavior change, and it is the reason for the version: the list setters now add to each
other instead of replacing. Code that calls each setter once needs no changes.

### Changed

- **Breaking:** `allow_headers`, `expose_headers`, and `allow_methods` accumulate. Each call
  adds to what earlier calls configured, so a list that comes from another crate can be
  combined with an application's own:

  ```rust
  Cors::allow_origins(["https://app.example.com"])
      .allow_headers(FROM_A_LIBRARY)
      .allow_headers(["authorization"])
  ```

  Previously the second call replaced the first. Code that relied on that still compiles, and
  now allows both lists, which is a wider policy than it had before. Nothing removes a name
  once it has been added; to narrow a policy, build the `Cors` from the narrower list.

- **Breaking:** `allow_any_header` and `expose_any_header` take precedence over
  `allow_headers` and `expose_headers` whichever is called first. Previously a list given
  after the wildcard replaced it; now the wildcard stays.

- A name given more than once is listed once in the response header. Header names compare
  case-insensitively, methods by equality.

## [0.1.0] - 2026-08-26

Initial release.

### Added

- `Cors` handler implementing the Fetch standard's CORS protocol: preflight responses and
  cross-origin response headers.
- Origin policies via `Cors::allow_origins`, `Cors::allow_origin_fn`, and
  `Cors::allow_any_origin`, plus the `cors(origins)` alias.
- `allow_methods`, `allow_headers`, `allow_any_header`, `expose_headers`,
  `expose_any_header`, `allow_credentials`, and `max_age`.
- `reject_disallowed_origins` to answer a disallowed origin with `403` rather than omitting
  the CORS headers.
- `CorsConnExt` with `cors_origin` and `is_cors_preflight`.
- `log_formatter::cors_origin` and `log_formatter::cors_preflight` for use with a request
  logger.
