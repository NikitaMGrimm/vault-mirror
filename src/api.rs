//! HTTP client for the Bitwarden server API, as implemented by Bitwarden and Vaultwarden.
//!
//! Requests and responses stay as JSON values here. The API is not a stable
//! public contract, so this layer knows endpoints and transport rules only;
//! `vault` interprets the payloads.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use bytes::Bytes;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::RwLock;

/// The Bitwarden CLI release this tool stands in for. Dependabot proposes newer
/// ones, and CI tests with the same release.
const CLI_PACKAGE: &str = include_str!("bitwarden-cli/package.json");

/// The Linux CLI device type, the client this tool stands in for.
const DEVICE_TYPE: &str = "25";

const MAX_ATTEMPTS: u32 = 5;

const ATTACHMENT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The longest a server's `Retry-After` is honoured for, per attempt.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// How long one request waits out rate limits in total. Bitwarden's cloud
/// accepts about 60 new items a minute, so a large first run is mostly
/// waiting.
const RATE_LIMIT_PATIENCE: Duration = Duration::from_secs(15 * 60);

#[derive(thiserror::Error)]
pub enum ApiError {
    #[error("{context}: the server answered {status}: {message}")]
    Status {
        context: String,
        status: StatusCode,
        message: String,
        /// How long the server asked to wait before trying again.
        retry_after: Option<Duration>,
    },
    #[error("{context}: {}", describe_transport(cause))]
    Transport {
        context: String,
        // Deliberately not exposed as the error's source: its own message
        // includes the request URL, and download URLs carry access tokens.
        cause: reqwest::Error,
    },
    #[error("{context}: unexpected response: {detail}")]
    Unexpected { context: String, detail: String },
    #[error("invalid server URL: {detail}")]
    InvalidUrl { detail: String },
}

impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl ApiError {
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// True when the server definitely did not apply the request.
    fn not_applied(&self) -> bool {
        match self {
            Self::Status { status, .. } => *status == StatusCode::TOO_MANY_REQUESTS,
            Self::Transport { cause, .. } => cause.is_connect() && !is_certificate_error(cause),
            _ => false,
        }
    }

    /// How long to wait before the next attempt: as long as the server
    /// asked, if it did, otherwise an exponential backoff.
    fn retry_delay(&self, attempt: u32) -> Duration {
        match self {
            Self::Status {
                retry_after: Some(wait),
                ..
            } => *wait,
            _ => backoff(attempt),
        }
    }

    fn transient(&self) -> bool {
        match self {
            Self::Status { status, .. } => matches!(
                *status,
                StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            ),
            Self::Transport { cause, .. } => {
                (cause.is_connect()
                    || cause.is_timeout()
                    || cause.is_request()
                    || cause.is_body()
                    || cause.is_decode())
                    && !is_certificate_error(cause)
            }
            _ => false,
        }
    }
}

fn causes(error: &reqwest::Error) -> impl Iterator<Item = &(dyn std::error::Error + 'static)> {
    std::iter::successors(std::error::Error::source(error), |cause| cause.source())
}

/// A certificate the client does not trust stays untrusted, so retrying is pointless.
fn is_certificate_error(error: &reqwest::Error) -> bool {
    fn invalid(cause: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(tls) = cause.downcast_ref::<rustls::Error>() {
            return matches!(tls, rustls::Error::InvalidCertificate(_));
        }
        // TLS failures travel inside I/O errors, sometimes nested, and an
        // I/O error's `source` skips over what it wraps.
        cause
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
            .is_some_and(|inner| invalid(inner))
    }
    causes(error).any(invalid)
}

/// Names what went wrong without repeating the URL.
fn describe_transport(error: &reqwest::Error) -> String {
    let kind = if error.is_timeout() {
        "the request timed out"
    } else if error.is_connect() {
        "could not connect"
    } else if error.is_body() || error.is_decode() {
        "the response could not be read"
    } else {
        "the request failed"
    };
    match causes(error).last() {
        Some(root) => format!("{kind} ({root})"),
        None => kind.to_string(),
    }
}

type Result<T> = std::result::Result<T, ApiError>;

/// Where a server's API and identity services live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrls {
    pub api: String,
    pub identity: String,
}

impl ServerUrls {
    /// Accepts what users paste as their "server": a self-hosted base URL, or
    /// the address of the Bitwarden cloud web vault.
    pub fn from_server(server: &str) -> Result<Self> {
        let invalid = |detail: &str| ApiError::InvalidUrl {
            detail: detail.to_string(),
        };
        let trimmed = server.trim().trim_end_matches('/');
        let url = reqwest::Url::parse(trimmed).map_err(|err| invalid(&err.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(invalid("expected an http or https URL"));
        }
        let host = url.host_str().ok_or_else(|| invalid("missing host"))?;
        let cloud = |region: &str| Self {
            api: format!("https://api.bitwarden.{region}"),
            identity: format!("https://identity.bitwarden.{region}"),
        };
        Ok(match host {
            "bitwarden.com" | "vault.bitwarden.com" | "api.bitwarden.com" => cloud("com"),
            "bitwarden.eu" | "vault.bitwarden.eu" | "api.bitwarden.eu" => cloud("eu"),
            _ => Self {
                api: format!("{trimmed}/api"),
                identity: format!("{trimmed}/identity"),
            },
        })
    }
}

#[derive(Clone)]
pub struct ApiCredentials {
    pub client_id: String,
    pub client_secret: String,
    /// Stable per installation. A fresh id on every run makes the server
    /// treat each run as a login from a new device.
    pub device_id: String,
}

impl std::fmt::Debug for ApiCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("device_id", &self.device_id)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub timeout: Duration,
    /// Extra root certificates in PEM form, for servers behind a private CA.
    pub extra_root_certs: Vec<Vec<u8>>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            extra_root_certs: Vec::new(),
        }
    }
}

/// Sent as `Bitwarden-Client-Version`. Servers hide newer item types from
/// clients that report an old version, so this has to track current releases.
/// They can also send a newer client data that an older one would damage by
/// saving it back, so check the server's `PamPartialCipherMinimumVersion` and
/// its like before raising it.
fn client_version() -> String {
    let package: Value = serde_json::from_str(CLI_PACKAGE).expect("package.json is valid");
    package["dependencies"]["@bitwarden/cli"]
        .as_str()
        .expect("package.json names the Bitwarden CLI's version")
        .to_string()
}

pub fn build_http_client(options: &ClientOptions) -> Result<reqwest::Client> {
    // Idempotent; the first caller in the process installs the provider.
    // rustls deprecates ring for lacking post-quantum key exchange; its
    // replacement, aws-lc-rs, needs a C toolchain on every release target.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut headers = reqwest::header::HeaderMap::new();
    let mut header = |name: &'static str, value: &str| {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    };
    header("bitwarden-client-name", "cli");
    header("bitwarden-client-version", &client_version());
    header("device-type", DEVICE_TYPE);
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("vault-mirror/", env!("CARGO_PKG_VERSION")))
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .timeout(options.timeout)
        .connect_timeout(Duration::from_secs(20));
    for pem in &options.extra_root_certs {
        let transport = |source| ApiError::Transport {
            context: "loading extra root certificate".to_string(),
            cause: source,
        };
        for cert in reqwest::Certificate::from_pem_bundle(pem).map_err(transport)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().map_err(|source| ApiError::Transport {
        context: "building HTTP client".to_string(),
        cause: source,
    })
}

/// An authenticated connection to one account on one server.
pub struct Session {
    http: reqwest::Client,
    urls: ServerUrls,
    credentials: ApiCredentials,
    token: RwLock<String>,
    /// Key derivation settings from the login response, when the server sends them.
    pub login_kdf: Option<(u64, u64, Option<u64>, Option<u64>)>,
}

/// How a failed request may be retried.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Retry {
    /// Reads and idempotent writes: retry anything transient.
    Safe,
    /// Writes that must not be applied twice: retry only when the server
    /// provably did not apply the request.
    OnlyIfNotApplied,
}

/// Repeats `attempt` until it succeeds, fails in a way `retry` rules out, or
/// has been tried often enough.
async fn retrying<T>(retry: Retry, attempt: impl AsyncFn() -> Result<T>) -> Result<T> {
    let mut tries = 1;
    let mut rate_limited_for = Duration::ZERO;
    loop {
        let error = match attempt().await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let retryable = match retry {
            Retry::Safe => error.transient(),
            Retry::OnlyIfNotApplied => error.not_applied(),
        };
        let delay = match retryable {
            true => next_attempt(&error, tries, &mut rate_limited_for),
            false => None,
        };
        let Some(delay) = delay else {
            return Err(error);
        };
        tokio::time::sleep(delay).await;
        tries += 1;
    }
}

impl Session {
    pub async fn login(
        http: reqwest::Client,
        urls: ServerUrls,
        credentials: ApiCredentials,
    ) -> Result<Self> {
        let (token, login_kdf) = request_token(&http, &urls, &credentials).await?;
        Ok(Self {
            http,
            urls,
            credentials,
            token: RwLock::new(token),
            login_kdf,
        })
    }

    pub fn api_url(&self) -> &str {
        &self.urls.api
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.call(Method::GET, path, None, Retry::Safe).await
    }

    /// A write that is safe to repeat, such as a delete or a full replacement.
    pub async fn send_idempotent(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        self.call(method, path, body, Retry::Safe).await
    }

    /// A write that creates something, so a blind retry could duplicate it.
    pub async fn send_once(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        self.call(method, path, body, Retry::OnlyIfNotApplied).await
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        retry: Retry,
    ) -> Result<Value> {
        let url = format!("{}{}", self.urls.api, path);
        let context = format!("{method} {path}");
        self.authorized(retry, async |token, secrets| {
            let mut request = self.http.request(method.clone(), &url).bearer_auth(token);
            if let Some(body) = body {
                request = request.json(body);
            }
            send(request, &context, secrets).await
        })
        .await
    }

    /// Retries `attempt`, which gets the access token and the secrets it
    /// sends. Access tokens are short-lived and a long attachment transfer
    /// can outlive one, so a refused token is renewed once.
    async fn authorized<T>(
        &self,
        retry: Retry,
        attempt: impl AsyncFn(&str, &[&str]) -> Result<T>,
    ) -> Result<T> {
        let renewed = AtomicBool::new(false);
        // Renewing inside the attempt keeps one retry limit for the request.
        retrying(retry, async || {
            let with_token = async || {
                let token = self.token.read().await.clone();
                let secrets = [self.credentials.client_secret.as_str(), token.as_str()];
                attempt(&token, &secrets).await
            };
            match with_token().await {
                Err(error)
                    if error.status() == Some(StatusCode::UNAUTHORIZED)
                        && !renewed.swap(true, Ordering::Relaxed) => {}
                result => return result,
            }
            let (fresh, _) = request_token(&self.http, &self.urls, &self.credentials).await?;
            *self.token.write().await = fresh;
            with_token().await
        })
        .await
    }

    /// Downloads a file from a URL the server handed out. Those URLs carry
    /// their own authorization and may point at separate storage.
    pub async fn download(&self, url: &str) -> Result<Vec<u8>> {
        retrying(Retry::Safe, async || {
            self.download_once(url, "downloading attachment").await
        })
        .await
    }

    async fn download_once(&self, url: &str, context: &str) -> Result<Vec<u8>> {
        let transport = |source| ApiError::Transport {
            context: context.to_string(),
            cause: source,
        };
        let response = self
            .http
            .get(url)
            .timeout(ATTACHMENT_TIMEOUT)
            .send()
            .await
            .map_err(transport)?;
        if !response.status().is_success() {
            return Err(storage_error(context, response));
        }
        Ok(response.bytes().await.map_err(transport)?.to_vec())
    }

    /// Uploads an encrypted attachment through the API server itself.
    pub async fn upload_direct(&self, path: &str, file_name: &str, blob: Vec<u8>) -> Result<()> {
        let context = "uploading attachment";
        let url = format!("{}{}", self.urls.api, path);
        let blob = Bytes::from(blob);
        self.authorized(Retry::OnlyIfNotApplied, async |token, secrets| {
            let part =
                reqwest::multipart::Part::stream_with_length(blob.clone(), blob.len() as u64)
                    .file_name(file_name.to_string())
                    .mime_str("application/octet-stream")
                    .map_err(|source| transport(context, source))?;
            let request = self
                .http
                .post(&url)
                .bearer_auth(token)
                .timeout(ATTACHMENT_TIMEOUT)
                .multipart(reqwest::multipart::Form::new().part("data", part));
            expect_success(request, context, secrets).await
        })
        .await
    }

    /// Uploads an encrypted attachment straight to Azure blob storage, which
    /// the Bitwarden cloud uses. `url` is the signed location the server
    /// issued. A repeat replaces the blob with the same content.
    pub async fn upload_azure(&self, url: &str, blob: Vec<u8>) -> Result<()> {
        let context = "uploading attachment to blob storage";
        let blob = Bytes::from(blob);
        // The signed URL names the storage API version it was issued for.
        let version = reqwest::Url::parse(url).ok().and_then(|parsed| {
            parsed
                .query_pairs()
                .find_map(|(key, value)| (key == "sv").then(|| value.into_owned()))
        });
        retrying(Retry::Safe, async || {
            let mut request = self
                .http
                .put(url)
                .timeout(ATTACHMENT_TIMEOUT)
                .header("x-ms-blob-type", "BlockBlob")
                .header(
                    "x-ms-date",
                    httpdate::fmt_http_date(std::time::SystemTime::now()),
                );
            if let Some(version) = &version {
                request = request.header("x-ms-version", version);
            }
            let response = request
                .body(blob.clone())
                .send()
                .await
                .map_err(|source| transport(context, source))?;
            if response.status().is_success() {
                Ok(())
            } else {
                Err(storage_error(context, response))
            }
        })
        .await
    }
}

fn storage_error(context: &str, response: reqwest::Response) -> ApiError {
    ApiError::Status {
        context: context.to_string(),
        status: response.status(),
        message: "attachment storage request failed".to_string(),
        retry_after: retry_after(response.headers(), std::time::SystemTime::now()),
    }
}

fn transport(context: &str, source: reqwest::Error) -> ApiError {
    ApiError::Transport {
        context: context.to_string(),
        cause: source,
    }
}

async fn expect_success(
    request: reqwest::RequestBuilder,
    context: &str,
    secrets: &[&str],
) -> Result<()> {
    let response = request
        .send()
        .await
        .map_err(|source| transport(context, source))?;
    if response.status().is_success() {
        return Ok(());
    }
    Err(status_error(context, response, secrets).await)
}

/// `secrets` are values sent with the request, removed from the server's
/// message in case it repeats them.
async fn status_error(context: &str, response: reqwest::Response, secrets: &[&str]) -> ApiError {
    let status = response.status();
    let retry_after = retry_after(response.headers(), std::time::SystemTime::now());
    ApiError::Status {
        context: context.to_string(),
        status,
        message: error_message(&response.text().await.unwrap_or_default(), secrets),
        retry_after,
    }
}

/// Reads `Retry-After`, which is either a number of seconds or a date.
fn retry_after(
    headers: &reqwest::header::HeaderMap,
    now: std::time::SystemTime,
) -> Option<Duration> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let wait = match value.parse::<u64>() {
        Ok(seconds) => Duration::from_secs(seconds),
        Err(_) => httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or(Duration::ZERO),
    };
    Some(wait.min(MAX_RETRY_AFTER))
}

/// The wait before the next attempt at a request that failed with a
/// retryable error, or `None` to give up. A rate limit is the server asking
/// to slow down, not a failure, so it is waited out for longer than other
/// errors are retried.
fn next_attempt(
    error: &ApiError,
    attempt: u32,
    rate_limited_for: &mut Duration,
) -> Option<Duration> {
    let delay = error.retry_delay(attempt);
    if error.status() == Some(StatusCode::TOO_MANY_REQUESTS) {
        let delay = delay.max(Duration::from_secs(1));
        *rate_limited_for += delay;
        return (*rate_limited_for <= RATE_LIMIT_PATIENCE).then_some(delay);
    }
    (attempt < MAX_ATTEMPTS).then_some(delay)
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_millis(500 * 2u64.pow(attempt.saturating_sub(1).min(4)))
}

async fn send(request: reqwest::RequestBuilder, context: &str, secrets: &[&str]) -> Result<Value> {
    let response = request.send().await.map_err(|source| ApiError::Transport {
        context: context.to_string(),
        cause: source,
    })?;
    if !response.status().is_success() {
        return Err(status_error(context, response, secrets).await);
    }
    let text = response
        .text()
        .await
        .map_err(|source| ApiError::Transport {
            context: context.to_string(),
            cause: source,
        })?;
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|err| ApiError::Unexpected {
        context: context.to_string(),
        detail: format!("response is not JSON ({err})"),
    })
}

/// Extracts the human-readable part of an error body without echoing
/// arbitrary server output, which could include request data.
fn error_message(body: &str, secrets: &[&str]) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let text = parsed
        .as_ref()
        .and_then(|value| {
            ["message", "Message", "error_description", "error"]
                .iter()
                .find_map(|key| value.get(key).and_then(Value::as_str))
        })
        .unwrap_or("no error message");
    // Bitwarden's server answers invalid requests with a generic message and
    // the reasons in a map from field to messages.
    let reasons: Vec<String> = parsed
        .as_ref()
        .and_then(|value| value.get("validationErrors"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .flat_map(|(field, messages)| {
            messages
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(move |message| match field.as_str() {
                    "" => message.to_string(),
                    field => format!("{field}: {message}"),
                })
        })
        .collect();
    let mut text = match reasons.is_empty() {
        true => text.to_string(),
        false => format!("{text} {}", reasons.join(" ")),
    };
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        text = text.replace(secret, "[redacted]");
    }
    let text = redact_urls(&text);
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(300).collect()
}

/// Replaces every http and https URL. Servers quote the URL of a failed
/// request, and attachment URLs carry access tokens.
fn redact_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    while let Some(start) = ["http://", "https://"]
        .iter()
        .filter_map(|scheme| lower[done..].find(scheme))
        .min()
        .map(|offset| done + offset)
    {
        let rest = &text[start..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(rest.len());
        // Punctuation that ends the sentence is not part of the URL.
        let url = rest[..end].trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}']);
        out.push_str(&text[done..start]);
        out.push_str("[URL]");
        done = start + url.len();
    }
    out.push_str(&text[done..]);
    out
}

type LoginKdf = Option<(u64, u64, Option<u64>, Option<u64>)>;

async fn request_token(
    http: &reqwest::Client,
    urls: &ServerUrls,
    credentials: &ApiCredentials,
) -> Result<(String, LoginKdf)> {
    let context = "logging in with the API key";
    let form = [
        ("grant_type", "client_credentials"),
        ("scope", "api"),
        ("client_id", credentials.client_id.as_str()),
        ("client_secret", credentials.client_secret.as_str()),
        ("deviceType", DEVICE_TYPE),
        ("deviceIdentifier", credentials.device_id.as_str()),
        ("deviceName", "vault-mirror"),
    ];
    // A login request changes nothing, so every transient failure is retryable.
    let value = retrying(Retry::Safe, async || {
        let request = http
            .post(format!("{}/connect/token", urls.identity))
            .form(&form);
        send(request, context, &[&credentials.client_secret]).await
    })
    .await?;
    let token = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Unexpected {
            context: context.to_string(),
            detail: "no access token in the login response".to_string(),
        })?
        .to_string();
    Ok((token, login_kdf(&value)))
}

fn login_kdf(value: &Value) -> LoginKdf {
    // Servers have spelled these fields in both PascalCase and camelCase.
    let field = |name: &str| {
        value.as_object()?.iter().find_map(|(key, value)| {
            key.eq_ignore_ascii_case(name)
                .then(|| value.as_u64())
                .flatten()
        })
    };
    Some((
        field("Kdf")?,
        field("KdfIterations")?,
        field("KdfMemory"),
        field("KdfParallelism"),
    ))
}

/// Asks the server for an account's key derivation settings. Used when the
/// login response does not carry them.
pub async fn prelogin(http: &reqwest::Client, urls: &ServerUrls, email: &str) -> Result<LoginKdf> {
    let value = retrying(Retry::Safe, async || {
        let request = http
            .post(format!("{}/accounts/prelogin", urls.identity))
            .json(&json!({ "email": email }));
        send(request, "reading key derivation settings", &[]).await
    })
    .await?;
    Ok(login_kdf(&value))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[tokio::test]
    async fn transport_diagnostics_never_expose_signed_urls() {
        let token = "synthetic-signed-download-token";
        let url = format!("http://127.0.0.1:1/attachment?token={token}");
        let cause = build_http_client(&ClientOptions::default())
            .unwrap()
            .get(&url)
            .send()
            .await
            .unwrap_err();
        assert!(format!("{cause:?}").contains(token));
        let error = transport("downloading an attachment", cause);
        for output in [
            format!("{error}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(
                !output.contains(token),
                "diagnostic exposed the signed token"
            );
            assert!(!output.contains(&url), "diagnostic exposed the request URL");
            assert!(output.contains("downloading an attachment"));
        }
        let wrapped = anyhow::Error::new(error).context("backing up the vault");
        for output in [format!("{wrapped:?}"), format!("{wrapped:#?}")] {
            assert!(
                !output.contains(token),
                "wrapped diagnostic exposed the signed token"
            );
            assert!(
                !output.contains(&url),
                "wrapped diagnostic exposed the request URL"
            );
        }
    }

    #[test]
    fn diagnostic_output_redacts_api_secrets() {
        let credentials = ApiCredentials {
            client_id: "user.synthetic".into(),
            client_secret: "synthetic-api-secret".into(),
            device_id: "synthetic-device".into(),
        };
        let diagnostic = format!("{credentials:?}");
        assert!(!diagnostic.contains(&credentials.client_secret));
        assert!(diagnostic.contains("[redacted]"));
    }

    pub(crate) fn http_server(
        responses: Vec<String>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        http_server_with_delays(responses, Duration::ZERO, Duration::ZERO)
    }

    fn http_server_with_delays(
        responses: Vec<String>,
        header_delay: Duration,
        body_delay: Duration,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let task = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return requests;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("{error}"),
                    }
                };
                // Windows can inherit the listener's nonblocking mode.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let size = stream.read(&mut buffer).unwrap();
                    assert_ne!(size, 0);
                    request.extend_from_slice(&buffer[..size]);
                    if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8_lossy(&request).into_owned());
                let (headers, body) = response.split_once("\r\n\r\n").unwrap();
                std::thread::sleep(header_delay);
                if write!(stream, "{headers}\r\n\r\n").is_err() {
                    continue;
                }
                std::thread::sleep(body_delay);
                let _ = stream.write_all(body.as_bytes());
            }
            requests
        });
        (url, task)
    }

    pub(crate) fn http_response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn test_credentials() -> ApiCredentials {
        ApiCredentials {
            client_id: "user.test".into(),
            client_secret: "synthetic-api-secret".into(),
            device_id: "test-device".into(),
        }
    }

    #[tokio::test]
    async fn attachment_requests_allow_more_time_than_api_requests() {
        let delay = Duration::from_millis(400);
        for (kind, header_delay, body_delay) in [
            ("download", Duration::ZERO, delay),
            ("direct upload", delay, Duration::ZERO),
            ("Azure upload", delay, Duration::ZERO),
            ("API request", delay, Duration::ZERO),
        ] {
            let (origin, received) = http_server_with_delays(
                vec![http_response("200 OK", "", "synthetic attachment")],
                header_delay,
                body_delay,
            );
            let session = Session {
                http: build_http_client(&ClientOptions {
                    timeout: Duration::from_millis(100),
                    ..ClientOptions::default()
                })
                .unwrap(),
                urls: ServerUrls::from_server(&origin).unwrap(),
                credentials: test_credentials(),
                token: RwLock::new("synthetic-token".into()),
                login_kdf: None,
            };
            let result = match kind {
                "download" => session
                    .download_once(&format!("{origin}/file"), "downloading attachment")
                    .await
                    .map(|bytes| assert_eq!(bytes, b"synthetic attachment")),
                "direct upload" => {
                    session
                        .upload_direct("/file", "synthetic.txt", vec![1])
                        .await
                }
                "Azure upload" => {
                    session
                        .upload_azure(&format!("{origin}/file"), vec![1])
                        .await
                }
                _ => session
                    .send_once(Method::POST, "/items", Some(&json!({"type": 2})))
                    .await
                    .map(|_| ()),
            };
            if kind == "API request" {
                assert!(matches!(
                    result,
                    Err(ApiError::Transport { cause, .. }) if cause.is_timeout()
                ));
            } else {
                result.unwrap_or_else(|error| panic!("{kind}: {error}"));
            }
            assert_eq!(received.join().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn interrupted_response_bodies_are_retried_for_safe_requests() {
        let token = http_response("200 OK", "", r#"{"access_token":"synthetic-token"}"#);
        let item = http_response("200 OK", "", r#"{"id":"synthetic-item"}"#);
        let file = http_response("200 OK", "", "synthetic attachment");
        let interrupted = |response: &str| response[..response.len() - 1].to_string();
        let (origin, received) = http_server(vec![
            interrupted(&token),
            token,
            interrupted(&item),
            item.clone(),
            interrupted(&item),
            item,
            interrupted(&file),
            file,
        ]);
        let session = Session::login(
            build_http_client(&ClientOptions::default()).unwrap(),
            ServerUrls::from_server(&origin).unwrap(),
            test_credentials(),
        )
        .await
        .unwrap();
        assert_eq!(session.get("/item").await.unwrap()["id"], "synthetic-item");
        assert_eq!(
            session
                .send_idempotent(Method::PUT, "/item", Some(&json!({"type": 2})))
                .await
                .unwrap()["id"],
            "synthetic-item"
        );
        assert_eq!(
            session.download(&format!("{origin}/file")).await.unwrap(),
            b"synthetic attachment"
        );
        let requests = received.join().unwrap();
        assert_eq!(requests.len(), 8);
        for [first, second] in requests.as_chunks::<2>().0 {
            assert_eq!(first, second);
        }
    }

    #[tokio::test]
    async fn uploads_are_repeated_only_when_that_cannot_store_a_file_twice() {
        let ok = || http_response("201 Created", "", "");
        let limited = http_response("429 Too Many Requests", "Retry-After: 0\r\n", "");
        let unavailable = || http_response("503 Service Unavailable", "Retry-After: 0\r\n", "");
        for (azure, responses, succeeds, sent) in [
            (true, vec![unavailable(), ok()], true, 2),
            (false, vec![limited, ok()], true, 2),
            (false, vec![unavailable(), ok()], false, 1),
        ] {
            let (origin, received) = http_server(responses);
            let session = Session {
                http: build_http_client(&ClientOptions::default()).unwrap(),
                urls: ServerUrls::from_server(&origin).unwrap(),
                credentials: test_credentials(),
                token: RwLock::new("synthetic-token".into()),
                login_kdf: None,
            };
            let blob = b"synthetic blob".to_vec();
            let result = match azure {
                true => session.upload_azure(&format!("{origin}/blob"), blob).await,
                false => session.upload_direct("/file", "name", blob).await,
            };
            assert_eq!(result.is_ok(), succeeds, "{result:?}");
            let requests = received.join().unwrap();
            assert_eq!(requests.len(), sent);
            for request in requests {
                assert!(request.contains("synthetic blob"), "{request}");
                assert!(!request.to_lowercase().contains("transfer-encoding"));
            }
        }
    }

    #[tokio::test]
    async fn an_upload_renews_a_refused_token_once() {
        let refused = || http_response("401 Unauthorized", "", "");
        let renewed = || http_response("200 OK", "", r#"{"access_token":"renewed-token"}"#);
        for (last, succeeds) in [
            (http_response("201 Created", "", ""), true),
            (refused(), false),
        ] {
            let (origin, received) = http_server(vec![refused(), renewed(), last]);
            let session = Session {
                http: build_http_client(&ClientOptions::default()).unwrap(),
                urls: ServerUrls::from_server(&origin).unwrap(),
                credentials: test_credentials(),
                token: RwLock::new("expired-token".into()),
                login_kdf: None,
            };
            let result = session.upload_direct("/file", "name", b"blob".to_vec());
            assert_eq!(result.await.is_ok(), succeeds);
            let requests = received.join().unwrap();
            assert_eq!(requests.len(), 3);
            assert!(requests[0].contains("Bearer expired-token"));
            assert!(requests[2].contains("Bearer renewed-token"));
        }
    }

    #[tokio::test]
    async fn an_interrupted_creation_response_does_not_repeat_the_write() {
        let response = http_response("200 OK", "", r#"{"id":"synthetic-item"}"#);
        let (origin, received) =
            http_server(vec![response[..response.len() - 1].to_string(), response]);
        let session = Session {
            http: build_http_client(&ClientOptions::default()).unwrap(),
            urls: ServerUrls::from_server(&origin).unwrap(),
            credentials: test_credentials(),
            token: RwLock::new("synthetic-token".into()),
            login_kdf: None,
        };
        let error = session
            .send_once(Method::POST, "/items", Some(&json!({"type": 2})))
            .await
            .unwrap_err();
        assert!(matches!(error, ApiError::Transport { .. }));
        assert_eq!(received.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn login_does_not_forward_credentials_through_a_redirect() {
        let (target, received) = http_server(vec![http_response(
            "200 OK",
            "",
            r#"{"access_token":"stolen"}"#,
        )]);
        let redirect = http_response(
            "307 Temporary Redirect",
            &format!("Location: {target}/stolen\r\n"),
            "",
        );
        let (origin, sent) = http_server(vec![redirect]);
        let http = build_http_client(&ClientOptions::default()).unwrap();
        let result = Session::login(
            http,
            ServerUrls::from_server(&origin).unwrap(),
            test_credentials(),
        )
        .await;
        assert!(result.is_err());
        assert!(sent.join().unwrap()[0].contains("client_secret=synthetic-api-secret"));
        assert!(received.join().unwrap().is_empty());
    }

    #[tokio::test]
    async fn attachment_requests_neither_follow_redirects_nor_repeat_storage_errors() {
        let (target, received) = http_server(vec![http_response("200 OK", "", "unexpected")]);
        let redirect = http_response("302 Found", &format!("Location: {target}/stolen\r\n"), "");
        let denied = http_response(
            "403 Forbidden",
            "",
            r#"{"message":"rejected signed-token-value"}"#,
        );
        let (origin, sent) = http_server(vec![redirect, denied.clone(), denied]);
        let http = build_http_client(&ClientOptions::default()).unwrap();
        let session = Session {
            http,
            urls: ServerUrls::from_server(&origin).unwrap(),
            credentials: test_credentials(),
            token: RwLock::new("synthetic-access-token".into()),
            login_kdf: None,
        };
        let redirected = session
            .download(&format!("{origin}/attachment?token=signed-token-value"))
            .await;
        assert!(redirected.is_err());
        let downloaded = session
            .download(&format!("{origin}/attachment?token=signed-token-value"))
            .await
            .unwrap_err();
        let uploaded = session
            .upload_azure(&format!("{origin}/blob?sig=signed-token-value"), vec![1])
            .await
            .unwrap_err();
        for error in [downloaded, uploaded] {
            assert!(!error.to_string().contains("signed-token-value"));
            assert_eq!(error.status(), Some(StatusCode::FORBIDDEN));
        }
        assert_eq!(sent.join().unwrap().len(), 3);
        assert!(received.join().unwrap().is_empty());
    }

    #[test]
    fn backoff_stays_capped_after_many_rate_limits() {
        for attempt in [5, 64, 65, 100, u32::MAX] {
            assert_eq!(backoff(attempt), Duration::from_secs(8));
        }
    }

    #[test]
    fn self_hosted_servers_use_path_prefixes() {
        let urls = ServerUrls::from_server("https://vault.example.com/").unwrap();
        assert_eq!(urls.api, "https://vault.example.com/api");
        assert_eq!(urls.identity, "https://vault.example.com/identity");
        let nested = ServerUrls::from_server("http://127.0.0.1:8080/bw").unwrap();
        assert_eq!(nested.api, "http://127.0.0.1:8080/bw/api");
    }

    #[test]
    fn the_bitwarden_cloud_uses_dedicated_hosts() {
        let us = ServerUrls::from_server("https://vault.bitwarden.com").unwrap();
        assert_eq!(us.api, "https://api.bitwarden.com");
        assert_eq!(us.identity, "https://identity.bitwarden.com");
        let eu = ServerUrls::from_server("https://vault.bitwarden.eu/").unwrap();
        assert_eq!(eu.api, "https://api.bitwarden.eu");
        assert_eq!(eu.identity, "https://identity.bitwarden.eu");
    }

    #[test]
    fn malformed_server_urls_are_rejected() {
        assert!(ServerUrls::from_server("vault.example.com").is_err());
        assert!(ServerUrls::from_server("ftp://vault.example.com").is_err());
        assert!(ServerUrls::from_server("").is_err());
    }

    #[test]
    fn rejected_server_urls_do_not_expose_secrets_in_diagnostics() {
        let secret = "synthetic-url-secret";
        for (server, reason) in [
            (
                format!("ftp://127.0.0.1/?token={secret}"),
                "expected an http or https URL",
            ),
            (
                format!("127.0.0.1/?token={secret}"),
                "relative URL without a base",
            ),
            (
                format!("http://{secret}:{secret}@127.0.0.1:invalid/"),
                "invalid port number",
            ),
        ] {
            let error = ServerUrls::from_server(&server).unwrap_err();
            for diagnostic in [error.to_string(), format!("{error:?}")] {
                assert!(!diagnostic.contains(secret), "a URL secret was exposed");
                assert!(
                    !diagnostic.contains(&server),
                    "the rejected URL was exposed"
                );
                assert!(diagnostic.contains(reason), "the parse reason was lost");
            }
            // Do not print the error on failure: it may contain the secret.
            assert!(error.to_string() == format!("invalid server URL: {reason}"));
        }
    }

    #[test]
    fn error_messages_are_reduced_to_the_server_message() {
        assert_eq!(
            error_message(r#"{"message":"Invalid  item","x":"secret"}"#, &[]),
            "Invalid item"
        );
        assert_eq!(
            error_message(
                r#"{"error":"invalid_client","error_description":"Bad\nkey"}"#,
                &[]
            ),
            "Bad key"
        );
        assert_eq!(
            error_message(
                r#"{"message":"The model state is invalid.","validationErrors":{"Cipher.Name":["Too long."],"":["Needs a collection."]}}"#,
                &[]
            ),
            "The model state is invalid. Cipher.Name: Too long. Needs a collection."
        );
        assert_eq!(
            error_message("<html>secret dump</html>", &[]),
            "no error message"
        );
    }

    #[test]
    fn error_messages_leave_out_urls() {
        let body = r#"{"message":"Blob https://store.example/att/1?sv=2024&sig=TOKEN%3D not found.","validationErrors":{"Url":["Use HTTP://a.example/x?token=T (or 'https://b.example')."]}}"#;
        assert_eq!(
            error_message(body, &[]),
            "Blob [URL] not found. Url: Use [URL] (or '[URL]')."
        );
        assert_eq!(
            error_message(r#"{"message":"see https://"}"#, &[]),
            "see [URL]"
        );
    }

    #[test]
    fn error_messages_leave_out_what_was_sent() {
        let body = r#"{"error":"invalid_client","error_description":"Unknown secret Sx9-k2 for user.1 (Sx9-k2)"}"#;
        assert_eq!(
            error_message(body, &["Sx9-k2", ""]),
            "Unknown secret [redacted] for user.1 ([redacted])"
        );
    }

    #[test]
    fn login_kdf_is_read_in_either_casing() {
        let pascal = json!({"Kdf": 1, "KdfIterations": 3, "KdfMemory": 64, "KdfParallelism": 4});
        assert_eq!(login_kdf(&pascal), Some((1, 3, Some(64), Some(4))));
        let camel = json!({"kdf": 0, "kdfIterations": 600000, "kdfMemory": null});
        assert_eq!(login_kdf(&camel), Some((0, 600000, None, None)));
        assert_eq!(login_kdf(&json!({"access_token": "x"})), None);
    }

    #[test]
    fn the_reported_client_version_is_an_exact_release() {
        let version = client_version();
        let numbers: Vec<&str> = version.split('.').collect();
        assert_eq!(numbers.len(), 3, "{version}");
        assert!(
            numbers.iter().all(|number| number.parse::<u32>().is_ok()),
            "{version}"
        );
    }

    #[test]
    fn rate_limits_are_waited_out_longer_than_other_errors() {
        let error = |status, retry_after| ApiError::Status {
            context: String::new(),
            status,
            message: String::new(),
            retry_after,
        };
        let mut waited = Duration::ZERO;
        let unavailable = error(StatusCode::SERVICE_UNAVAILABLE, None);
        assert!(next_attempt(&unavailable, MAX_ATTEMPTS - 1, &mut waited).is_some());
        assert!(next_attempt(&unavailable, MAX_ATTEMPTS, &mut waited).is_none());

        let limited = error(StatusCode::TOO_MANY_REQUESTS, Some(MAX_RETRY_AFTER));
        let mut attempts = 0;
        while next_attempt(&limited, attempts + 1, &mut waited).is_some() {
            attempts += 1;
        }
        assert_eq!(
            attempts as u64,
            RATE_LIMIT_PATIENCE.as_secs() / MAX_RETRY_AFTER.as_secs()
        );
    }

    #[test]
    fn retry_after_is_read_as_seconds_or_a_date_and_capped() {
        use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let read = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, HeaderValue::from_static(value));
            retry_after(&headers, now)
        };
        assert_eq!(read("7"), Some(Duration::from_secs(7)));
        assert_eq!(read("3600"), Some(MAX_RETRY_AFTER));
        let in_ten_seconds = httpdate::fmt_http_date(now + Duration::from_secs(10));
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, in_ten_seconds.parse().unwrap());
        assert_eq!(retry_after(&headers, now), Some(Duration::from_secs(10)));
        assert_eq!(read("Thu, 01 Jan 1970 00:00:00 GMT"), Some(Duration::ZERO));
        assert_eq!(read("soon"), None);
        assert_eq!(retry_after(&HeaderMap::new(), now), None);
    }

    #[test]
    fn a_requested_wait_replaces_the_backoff() {
        let error = |retry_after| ApiError::Status {
            context: "test".into(),
            status: StatusCode::TOO_MANY_REQUESTS,
            message: String::new(),
            retry_after,
        };
        assert_eq!(error(None).retry_delay(3), backoff(3));
        assert_eq!(
            error(Some(Duration::from_secs(20))).retry_delay(1),
            Duration::from_secs(20)
        );
    }
}
