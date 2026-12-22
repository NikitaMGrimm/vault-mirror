//! `vault-mirror init`: asks for what a first setup needs, checks the
//! logins, and writes `vault-mirror.env` and `compose.yaml`.

use std::{
    collections::HashMap,
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Result, anyhow, bail};
use dialoguer::{Confirm, Input, Password, Select, theme::ColorfulTheme};
use vault_mirror::{
    app::{self, RunFlags},
    config::Config,
    vault::{Account, Organization, Scope},
};

use crate::{Console, check_config, describe_vault};

pub const ENV_FILE: &str = "vault-mirror.env";
const COMPOSE_FILE: &str = "compose.yaml";
const CA_CERT_TARGET: &str = "/run/vault-mirror-ca.pem";

/// Bitwarden's cloud regions, then any other server.
const SERVERS: &[(&str, Option<&str>)] = &[
    (
        "Bitwarden cloud, US (vault.bitwarden.com)",
        Some("https://vault.bitwarden.com"),
    ),
    (
        "Bitwarden cloud, EU (vault.bitwarden.eu)",
        Some("https://vault.bitwarden.eu"),
    ),
    ("Self-hosted Bitwarden or Vaultwarden", None),
];

/// The schedule choices and the cron expression each one writes.
const SCHEDULES: &[(&str, &str)] = &[
    ("Every day at 03:00", "0 3 * * *"),
    ("Every 6 hours", "0 */6 * * *"),
    ("Every hour", "0 * * * *"),
];

pub async fn init(dir: &Path) -> Result<ExitCode> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!(
            "init asks questions, so it needs a terminal. To write the settings by hand, see \
             https://github.com/NikitaMGrimm/vault-mirror/blob/main/docs/configuration.md"
        );
    }
    let dir = &dir
        .canonicalize()
        .map_err(|error| anyhow!("{}: {error}", dir.display()))?;
    let env_path = dir.join(ENV_FILE);
    let compose_path = dir.join(COMPOSE_FILE);
    for path in [&env_path, &compose_path] {
        if path.exists() {
            bail!("{} already exists; move it away first", path.display());
        }
    }
    println!(
        "This writes {ENV_FILE} and {COMPOSE_FILE} to {}.\n\
         Each account needs a personal API key: in the web vault, open\n\
         Settings → Security → Keys → View API key.\n",
        dir.display()
    );

    let theme = ColorfulTheme::default();
    // The logins below record their device ids here, where the scheduled
    // runs will find them, so the server sees one device throughout.
    let backups = dir.join("backups");
    // The passphrase is asked for last; until then a placeholder makes
    // the settings complete enough to log in with. Nothing is encrypted.
    let mut env: HashMap<String, String> = HashMap::from([
        ("BACKUPS_DIR".into(), backups.display().to_string()),
        ("BACKUP_PASSPHRASE".into(), "placeholder".into()),
    ]);
    let mut written: Vec<(&str, String)> = Vec::new();
    // A server with a private CA needs it for the logins below too.
    let ca_cert = configured_ca_cert()?;
    if let Some(path) = &ca_cert {
        let path = path.display().to_string();
        env.insert("CA_CERT_FILE".into(), path.clone());
        written.push(("CA_CERT_FILE", path));
    }

    let source = ask_vault(&theme, &mut env, "SOURCE", "the source", None).await?;
    let source_organization = source.organization.clone();
    written.extend(source.settings());
    let mirror = confirm(&theme, "Mirror the source into a second account?", true)?;
    if mirror {
        let place = match source_organization {
            Some(_) => "an organization that this account owns or administers",
            None => "this account",
        };
        println!(
            "vault-mirror keeps a copy of every source item in {place}.\n\
             It leaves everything else in the account as it is."
        );
        let source = source_organization.as_deref();
        let dest = ask_vault(&theme, &mut env, "DEST", "the destination", source).await?;
        let allow_loss = dest.organization.is_some()
            && !dest.organization_updates_safe
            && allow_metadata_loss(&theme)?;
        written.extend(dest.settings());
        if allow_loss {
            written.push(("ALLOW_ORGANIZATION_METADATA_LOSS", "true".into()));
        }
    }

    let choice = Select::with_theme(&theme)
        .with_prompt("How often should it run?")
        .items(SCHEDULES.iter().map(|(label, ..)| *label))
        .default(0)
        .interact()?;
    written.push(("SCHEDULE", SCHEDULES[choice].1.to_string()));
    let zone: String = Input::with_theme(&theme)
        .with_prompt("Time zone")
        .default(local_timezone())
        .validate_with(|zone: &String| {
            jiff::tz::TimeZone::get(zone)
                .map(|_| ())
                .map_err(|_| "not a time zone name, such as Europe/Berlin")
        })
        .interact_text()?;
    written.push(("TZ", zone));

    let generate = Select::with_theme(&theme)
        .with_prompt("Backups are encrypted with a passphrase")
        .items(["Generate one", "Enter my own"])
        .default(0)
        .interact()?
        == 0;
    let passphrase = if generate {
        generate_passphrase()?
    } else {
        Password::with_theme(&theme)
            .with_prompt("Backup passphrase")
            .with_confirmation("Repeat it", "The two entries differ")
            .interact()?
    };
    written.push(("BACKUP_PASSPHRASE", passphrase));

    write_new(&env_path, &env_file(&written), true)?;
    if readable_only_by_owner(&env_path) {
        Console::status("Created", &format!("{ENV_FILE}, readable only by you"));
    } else {
        Console::status("Created", ENV_FILE);
        Console::warning(&format!(
            "{ENV_FILE} holds your passwords and API keys, and other accounts on this \
             computer may be able to read it; make it readable only by you"
        ));
    }
    write_new(
        &compose_path,
        &compose_file(dir, ca_cert.as_deref())?,
        false,
    )?;
    Console::status("Created", COMPOSE_FILE);
    Console::note("save BACKUP_PASSPHRASE separately from your vault and backups.");
    Console::note("after the first run, save backups/key.age there too. Recovery needs both.");

    if mirror {
        let mut settings = env.clone();
        settings.extend(written.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let config = Config::from_env(&settings).map_err(|error| anyhow!("{error}"))?;
        // The files are written either way; a safety stop here is about the
        // vaults' contents, not the settings.
        if let Err(error) = check_config(&config, RunFlags::default(), false).await {
            Console::error(&format!("{error:#}"));
            println!("{}", next_steps(dir, true));
            return Ok(ExitCode::FAILURE);
        }
    }
    println!("{}", next_steps(dir, false));
    Ok(ExitCode::SUCCESS)
}

fn next_steps(dir: &Path, check_failed: bool) -> String {
    let (action, compose, command) = if check_failed {
        (
            "once the error is resolved, check again with",
            "docker compose run --rm vault-mirror check",
            "check",
        )
    } else {
        ("start it with", "docker compose up -d", "daemon")
    };
    format!(
        "\nSetup directory: {}\n\
         If you ran init in Docker, use the host directory mounted at this path.\n\n\
         In that directory, {action}:\n  \
         {compose}\n\nOr without Docker:\n  \
         vault-mirror --env-file {ENV_FILE} {command}",
        dir.display()
    )
}

/// Asks a yes or no question. It waits for Enter: a prompt that took `y`
/// alone would leave the Enter pressed after it to answer the next question.
fn confirm(theme: &ColorfulTheme, prompt: &str, default: bool) -> Result<bool> {
    Ok(Confirm::with_theme(theme)
        .with_prompt(prompt)
        .default(default)
        .wait_for_newline(true)
        .interact()?)
}

/// Bitwarden's servers clear what members keep about an item for themselves
/// when it is updated, so runs stop at the first update without permission.
fn allow_metadata_loss(theme: &ColorfulTheme) -> Result<bool> {
    println!(
        "\nWhen a run updates an item in this organization, Bitwarden's server can erase the\n\
         folder, favorite and archive state its members gave that item. Without permission\n\
         for that, runs stop once a source item has changed. It affects nobody if you are\n\
         the only member and don't use these in the organization."
    );
    confirm(
        theme,
        "Allow updates that can erase members' folders, favorites and archive state?",
        false,
    )
}

/// An account whose login worked, and the vault in it to use.
struct Chosen {
    names: [&'static str; 4],
    values: [String; 4],
    organization_name: &'static str,
    /// Absent for the personal vault.
    organization: Option<String>,
    organization_updates_safe: bool,
}

impl Chosen {
    fn settings(self) -> impl Iterator<Item = (&'static str, String)> {
        let organization = self.organization.map(|id| (self.organization_name, id));
        self.names.into_iter().zip(self.values).chain(organization)
    }
}

/// Asks for one account until its login works, and for the vault in it if it
/// has organizations. A destination needs one when the source is
/// `source_organization`.
async fn ask_vault(
    theme: &ColorfulTheme,
    env: &mut HashMap<String, String>,
    prefix: &str,
    role: &str,
    source_organization: Option<&str>,
) -> Result<Chosen> {
    let names = match prefix {
        "SOURCE" => [
            "SOURCE_SERVER",
            "SOURCE_CLIENT_ID",
            "SOURCE_CLIENT_SECRET",
            "SOURCE_PASSWORD",
        ],
        _ => [
            "DEST_SERVER",
            "DEST_CLIENT_ID",
            "DEST_CLIENT_SECRET",
            "DEST_PASSWORD",
        ],
    };
    println!();
    loop {
        let choice = Select::with_theme(theme)
            .with_prompt(format!("Server of {role}"))
            .items(SERVERS.iter().map(|(label, _)| *label))
            .default(0)
            .interact()?;
        let server = match SERVERS[choice].1 {
            Some(url) => url.to_string(),
            None => Input::with_theme(theme)
                .with_prompt("Server URL")
                .with_initial_text(env.get(names[0]).cloned().unwrap_or_default())
                .validate_with(|url: &String| {
                    if url.starts_with("https://") || url.starts_with("http://") {
                        Ok(())
                    } else {
                        Err("start with https://")
                    }
                })
                .interact_text()?,
        };
        let client_id: String = Input::with_theme(theme)
            .with_prompt("client_id")
            .with_initial_text(env.get(names[1]).cloned().unwrap_or_default())
            .interact_text()?;
        let client_secret = Password::with_theme(theme)
            .with_prompt("client_secret")
            .interact()?;
        let password = Password::with_theme(theme)
            .with_prompt("Master password")
            .interact()?;
        let values = [
            server,
            client_id.trim().to_string(),
            client_secret.trim().to_string(),
            password,
        ];
        for (name, value) in names.iter().zip(&values) {
            env.insert(name.to_string(), value.clone());
        }
        match choose_vault(theme, env, prefix, role, source_organization).await {
            Ok((organization, organization_updates_safe)) => {
                return Ok(Chosen {
                    names,
                    values,
                    organization_name: match prefix {
                        "SOURCE" => "SOURCE_ORGANIZATION_ID",
                        _ => "DEST_ORGANIZATION_ID",
                    },
                    organization,
                    organization_updates_safe,
                });
            }
            Err(error) => {
                Console::error(&format!("{error:#}"));
                if !confirm(theme, "Try again?", true)? {
                    bail!("the login to {role} did not work");
                }
            }
        }
    }
}

/// Logs in, and returns the organization to use, or none for the personal
/// vault, and whether the server updates organization items safely.
async fn choose_vault(
    theme: &ColorfulTheme,
    env: &HashMap<String, String>,
    prefix: &str,
    role: &str,
    source_organization: Option<&str>,
) -> Result<(Option<String>, bool)> {
    loop {
        // A login lists the organizations, so one made meanwhile shows up.
        let account = log_in(env, prefix).await?;
        // Personal vaults only go into personal vaults.
        let personal = source_organization.is_none();
        let organizations: Vec<&Organization> = match (prefix, source_organization) {
            ("SOURCE", _) => account.organizations.iter().collect(),
            (_, Some(source)) => (account.organizations.iter())
                .filter(|organization| organization.id != source)
                .collect(),
            (_, None) => Vec::new(),
        };
        if organizations.is_empty() {
            if personal {
                let safe = read_scope(&account, &Scope::Personal, role).await?;
                return Ok((None, safe));
            }
            Console::error(
                "this account has no other organization to copy into. Create one in its web \
                 vault, then look again",
            );
            if !confirm(theme, "Look again?", true)? {
                bail!("{role} has no organization");
            }
            continue;
        }
        let mut labels = organization_labels(&organizations);
        if personal {
            labels.insert(0, "Personal vault".into());
        }
        let choice = Select::with_theme(theme)
            .with_prompt(format!("Vault to use as {role}"))
            .items(&labels)
            .default(0)
            .interact()?;
        let organization = match (personal, choice) {
            (true, 0) => None,
            (true, choice) => Some(organizations[choice - 1].id.clone()),
            (false, choice) => Some(organizations[choice].id.clone()),
        };
        let scope = organization
            .clone()
            .map_or(Scope::Personal, Scope::Organization);
        match read_scope(&account, &scope, role).await {
            Ok(safe) => return Ok((organization, safe)),
            // The login works, so only the vault needs another answer.
            Err(error) => Console::error(&format!("{error:#}")),
        }
    }
}

/// The organizations' names as the menu shows them, with the id where two
/// share a name.
fn organization_labels(organizations: &[&Organization]) -> Vec<String> {
    (organizations.iter())
        .map(|organization| {
            let shared = |other: &&&Organization| other.name == organization.name;
            // The server chose the name; it must not control the terminal.
            let name = organization.name.replace(char::is_control, " ");
            match organizations.iter().filter(shared).count() {
                1 => format!("Organization {name}"),
                _ => format!("Organization {name} ({})", organization.id),
            }
        })
        .collect()
}

/// Require backup's visibility checks before setup writes the account's
/// settings. Returns whether the server updates organization items safely.
async fn read_scope(account: &Account, scope: &Scope, role: &str) -> Result<bool> {
    let loaded = account.load_with_traits(scope).await?;
    Console::status(
        "Logged in",
        &format!("to {role}: {}", describe_vault(loaded.vault())),
    );
    Ok(loaded.traits().organization_updates_safe)
}

async fn log_in(env: &HashMap<String, String>, prefix: &str) -> Result<Account> {
    let config = Config::from_env(env).map_err(|error| anyhow!("{error}"))?;
    let vault = match prefix {
        "SOURCE" => &config.source,
        _ => config
            .dest
            .as_ref()
            .ok_or_else(|| anyhow!("no destination settings"))?,
    };
    // A personal API key's client id names its account on any server address.
    if prefix == "DEST" && vault.client_id == config.source.client_id {
        bail!("this is the source account; the destination must be another account");
    }
    let http = app::http_client(&config)?;
    app::open_account(&config.backups_dir, &http, vault, &prefix.to_lowercase()).await
}

/// The settings as `NAME=value` lines, taken literally: no quotes, no
/// variables, as `--env-file` reads them.
fn env_file(settings: &[(&str, String)]) -> String {
    let mut text = String::from(
        "# Written by `vault-mirror init`. Values are taken literally, without quotes.\n\
         # Every setting: https://github.com/NikitaMGrimm/vault-mirror/blob/main/docs/configuration.md\n",
    );
    let mut last_group = "";
    for (name, value) in settings {
        let group = match name.split('_').next().unwrap_or_default() {
            "TZ" => "SCHEDULE",
            group => group,
        };
        if group != last_group {
            text.push('\n');
        }
        last_group = group;
        text.push_str(&format!("{name}={value}\n"));
    }
    text
}

/// `CA_CERT_FILE` made absolute against the working directory, where the
/// logins read it, so the settings file and Compose's bind mount find it
/// from the generated directory too.
fn configured_ca_cert() -> Result<Option<PathBuf>> {
    crate::settings(|name| name == "CA_CERT_FILE")?
        .get("CA_CERT_FILE")
        .filter(|value| !value.trim().is_empty())
        .map(|value| ca_cert_file(value.trim()))
        .transpose()
}

fn ca_cert_file(value: &str) -> Result<PathBuf> {
    std::path::absolute(value).map_err(|error| anyhow!("CA_CERT_FILE {value}: {error}"))
}

fn compose_file(dir: &Path, ca_cert: Option<&Path>) -> Result<String> {
    let version = env!("CARGO_PKG_VERSION");
    let tag = version
        .rsplit_once('.')
        .map_or(version, |(major_minor, _)| major_minor);
    // A directory Docker creates for a bind mount belongs to root, and the
    // image runs unprivileged, so the container runs as the directory's owner.
    let user = owner(&dir.join("backups"))?
        .map(|(uid, gid)| format!("    user: \"{uid}:{gid}\"\n"))
        .unwrap_or_default();
    // The container reads the CA where it is mounted; its environment
    // overrides the host path in the settings file. A missing file must fail
    // the start rather than become an empty directory.
    let (environment, ca_volume) = match ca_cert {
        Some(path) => (
            format!("    environment:\n      CA_CERT_FILE: {CA_CERT_TARGET}\n"),
            format!(
                "      - type: bind\n        \
                   source: {}\n        \
                   target: {CA_CERT_TARGET}\n        \
                   read_only: true\n        \
                   bind:\n          \
                     create_host_path: false\n",
                // A JSON string is a YAML double-quoted scalar; `$$` keeps
                // Compose from reading `$` as a variable.
                serde_json::to_string(&path.display().to_string().replace('$', "$$"))?
            ),
        ),
        None => Default::default(),
    };
    Ok(format!(
        "services:\n  \
           vault-mirror:\n    \
             image: ghcr.io/nikitamgrimm/vault-mirror:{tag}\n    \
             entrypoint: [\"/vault-mirror\", \"--env-file\", \"/run/vault-mirror.env\"]\n    \
             command: daemon\n\
         {user}    \
             read_only: true\n    \
             cap_drop: [ALL]\n    \
             security_opt: [\"no-new-privileges:true\"]\n\
         {environment}    \
             volumes:\n      \
               - ./backups:/data\n      \
               - ./vault-mirror.env:/run/vault-mirror.env:ro\n\
         {ca_volume}    \
             healthcheck:\n      \
               test: [\"CMD\", \"/vault-mirror\", \"--env-file\", \"/run/vault-mirror.env\", \"healthcheck\"]\n    \
             restart: unless-stopped\n    \
             # Gives a run in progress up to 5 minutes to finish when the container stops.\n    \
             stop_grace_period: 5m\n"
    ))
}

#[cfg(unix)]
fn owner(path: &Path) -> Result<Option<(u32, u32)>> {
    use std::os::unix::fs::MetadataExt;
    fs::create_dir_all(path)?;
    let metadata = fs::metadata(path)?;
    Ok(Some((metadata.uid(), metadata.gid())))
}

#[cfg(not(unix))]
fn owner(path: &Path) -> Result<Option<(u32, u32)>> {
    fs::create_dir_all(path)?;
    Ok(None)
}

#[cfg(unix)]
fn readable_only_by_owner(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    // Some file systems, such as a Windows drive mounted in WSL, ignore the
    // mode a file is created with.
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o077 == 0)
}

/// Windows access lists are not checked, so the file is never called private.
#[cfg(not(unix))]
fn readable_only_by_owner(_: &Path) -> bool {
    false
}

/// Writes a file that must not exist yet, readable only by its owner if
/// `private`.
fn write_new(path: &Path, content: &str, private: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut file = options
        .open(path)
        .map_err(|error| anyhow!("creating {}: {error}", path.display()))?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

/// 30 characters from a 32-letter alphabet: 150 random bits, in groups of
/// five without look-alike characters.
fn generate_passphrase() -> Result<String> {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 30];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("no randomness: {error}"))?;
    let letters: Vec<char> = bytes
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
        .collect();
    Ok(letters
        .chunks(5)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

/// The machine's time zone name, or UTC.
fn local_timezone() -> String {
    let from_link = || {
        let target = fs::read_link("/etc/localtime").ok()?;
        let target = target.to_string_lossy();
        let (_, name) = target.split_once("zoneinfo/")?;
        Some(name.to_string())
    };
    std::env::var("TZ")
        .ok()
        .or_else(|| {
            fs::read_to_string("/etc/timezone")
                .ok()
                .map(|zone| zone.trim().to_string())
        })
        .or_else(from_link)
        .filter(|zone| jiff::tz::TimeZone::get(zone).is_ok())
        .unwrap_or_else(|| "UTC".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_handoff_names_the_directory_for_both_installations() {
        let dir = tempfile::tempdir().unwrap();
        let setup = dir.path().join("setup with spaces");
        for (check_failed, command, compose) in [
            (false, "daemon", "docker compose up -d"),
            (true, "check", "docker compose run --rm vault-mirror check"),
        ] {
            let text = next_steps(&setup, check_failed);
            assert!(text.contains(&format!("Setup directory: {}", setup.display())));
            assert!(text.contains("host directory mounted at this path"));
            assert!(text.contains(compose));
            assert!(text.contains(&format!("vault-mirror --env-file {ENV_FILE} {command}")));
        }
    }

    #[tokio::test]
    async fn setup_accepts_servers_that_hide_item_types() {
        use std::{
            io::{BufRead, BufReader, Read},
            net::TcpListener,
            sync::mpsc,
            thread,
            time::Duration,
        };

        use serde_json::json;
        use vault_mirror::crypto::{KdfParams, MasterSecret};

        let password = generate_passphrase().unwrap();
        let email = format!("{}@example.com", uuid::Uuid::new_v4());
        let master =
            MasterSecret::derive(&password, &email, &KdfParams::Pbkdf2 { iterations: 5000 })
                .unwrap();
        let keys = master.new_account_keys().unwrap();
        for visible in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let profile = json!({
                "id": "synthetic-user",
                "email": email,
                "key": keys.wrapped_user_key,
                "organizations": [],
            });
            let (stop, stopped) = mpsc::channel::<()>();
            let server = thread::spawn(move || {
                while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(error) => panic!("{error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).unwrap();
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        assert!(reader.read_line(&mut line).unwrap() > 0);
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    reader.read_exact(&mut vec![0; length]).unwrap();
                    let response = match request.split_whitespace().nth(1).unwrap() {
                        "/identity/connect/token" => json!({
                            "access_token": "synthetic-token", "Kdf": 0, "KdfIterations": 5000,
                        }),
                        "/api/accounts/profile" => profile.clone(),
                        "/api/config" => json!({
                            "featureStates": { "pm-32009-new-item-types": visible },
                        }),
                        "/api/sync?excludeDomains=true" => json!({
                            "folders": [], "collections": [], "ciphers": [],
                        }),
                        _ => panic!("unexpected setup request"),
                    }
                    .to_string();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                        response.len()
                    )
                    .unwrap();
                }
            });
            let env = HashMap::from([
                ("SOURCE_SERVER".into(), format!("http://{address}")),
                ("SOURCE_CLIENT_ID".into(), "user.synthetic".into()),
                ("SOURCE_CLIENT_SECRET".into(), "synthetic secret".into()),
                ("SOURCE_PASSWORD".into(), password.clone()),
                ("BACKUPS_DIR".into(), dir.path().display().to_string()),
                ("BACKUP_PASSPHRASE".into(), "synthetic passphrase".into()),
            ]);
            let result = match log_in(&env, "SOURCE").await {
                Ok(account) => read_scope(&account, &Scope::Personal, "the source").await,
                Err(error) => Err(error),
            };
            drop(stop);
            server.join().unwrap();
            result.unwrap();
        }
    }

    #[test]
    fn organizations_are_told_apart_and_cannot_control_the_terminal() {
        let organization = |id: &str, name: &str| Organization {
            id: id.into(),
            name: name.into(),
        };
        let organizations = [
            organization("a", "Family"),
            organization("b", "Work\u{1b}[2J"),
            organization("c", "Family"),
        ];
        assert_eq!(
            organization_labels(&organizations.iter().collect::<Vec<_>>()),
            [
                "Organization Family (a)",
                "Organization Work [2J",
                "Organization Family (c)"
            ]
        );
    }

    #[test]
    fn generated_passphrases_are_long_and_differ() {
        let first = generate_passphrase().unwrap();
        assert_eq!(first.len(), 35);
        assert_eq!(first.split('-').count(), 6);
        assert_ne!(first, generate_passphrase().unwrap());
    }

    #[test]
    fn the_compose_file_lets_a_run_finish_on_stop() {
        let dir = tempfile::tempdir().unwrap();
        let compose = compose_file(dir.path(), None).unwrap();
        assert!(
            compose.contains("\n    command: daemon\n"),
            "missing daemon command"
        );
        assert!(
            compose.contains(
                "    entrypoint: [\"/vault-mirror\", \"--env-file\", \"/run/vault-mirror.env\"]\n"
            ),
            "missing validation entrypoint"
        );
        assert!(
            compose.contains("      - ./vault-mirror.env:/run/vault-mirror.env:ro\n"),
            "missing read-only settings mount"
        );
        assert!(
            compose.contains("\n    stop_grace_period: 5m\n"),
            "missing stop grace period"
        );
    }

    #[test]
    fn the_compose_file_takes_away_what_the_container_does_not_need() {
        let dir = tempfile::tempdir().unwrap();
        let compose = compose_file(dir.path(), None).unwrap();
        assert!(
            compose.contains(
                "    read_only: true\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n    volumes:\n"
            ),
            "the container keeps privileges"
        );
    }

    #[test]
    fn compose_reads_settings_only_from_the_mounted_file() {
        let dir = tempfile::tempdir().unwrap();
        let compose = compose_file(dir.path(), None).unwrap();
        assert!(
            !compose.contains("env_file:"),
            "settings injected into the container environment"
        );
        assert!(compose.contains("    healthcheck:\n      test: [\"CMD\", \"/vault-mirror\", \"--env-file\", \"/run/vault-mirror.env\", \"healthcheck\"]\n"), "healthcheck does not read the mounted settings");
    }

    #[test]
    fn compose_mounts_the_ca_file_where_the_settings_point() {
        let dir = tempfile::tempdir().unwrap();
        let without = compose_file(dir.path(), None).unwrap();
        assert!(!without.contains("environment:"), "{without}");
        assert!(!without.contains(CA_CERT_TARGET), "{without}");

        let ca = Path::new("/home/me/my certs/$HOME \"a\":b.pem");
        let compose = compose_file(dir.path(), Some(ca)).unwrap();
        let environment = "    environment:\n      CA_CERT_FILE: /run/vault-mirror-ca.pem\n";
        let bind = "      - type: bind\n        \
                      source: \"/home/me/my certs/$$HOME \\\"a\\\":b.pem\"\n        \
                      target: /run/vault-mirror-ca.pem\n        \
                      read_only: true\n        \
                      bind:\n          \
                        create_host_path: false\n";
        assert!(compose.contains(environment), "{compose}");
        assert!(
            compose.contains(&format!(
                "      - ./vault-mirror.env:/run/vault-mirror.env:ro\n{bind}    healthcheck:\n"
            )),
            "{compose}"
        );
        assert_eq!(compose.replace(environment, "").replace(bind, ""), without);
    }

    #[test]
    fn a_relative_ca_file_is_saved_from_the_working_directory() {
        let path = ca_cert_file("certs/ca.pem").unwrap();
        assert!(path.is_absolute());
        assert_eq!(path, std::env::current_dir().unwrap().join("certs/ca.pem"));
        let dir = tempfile::tempdir().unwrap();
        let absolute = dir.path().join("ca.pem");
        assert_eq!(ca_cert_file(absolute.to_str().unwrap()).unwrap(), absolute);
    }

    #[test]
    fn setup_uses_the_ca_from_the_settings_file_with_environment_precedence() {
        use std::process::Command;

        const PROBE: &str = "VAULT_MIRROR_TEST_CA_SETTINGS";
        const EXPECTED: &str = "VAULT_MIRROR_TEST_EXPECTED_CA";
        if let Some(path) = std::env::var_os(PROBE) {
            let settings = crate::parse_env_file(&fs::read_to_string(path).unwrap()).unwrap();
            crate::ENV_FILE.set(settings).unwrap();
            assert_eq!(
                configured_ca_cert().unwrap(),
                Some(
                    std::env::current_dir()
                        .unwrap()
                        .join(std::env::var(EXPECTED).unwrap())
                )
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.env");
        fs::write(&path, "CA_CERT_FILE= file-ca.pem \n").unwrap();
        for override_path in [None, Some("environment-ca.pem")] {
            let mut probe = Command::new(std::env::current_exe().unwrap());
            probe
                .arg("--exact")
                .arg("wizard::tests::setup_uses_the_ca_from_the_settings_file_with_environment_precedence")
                .env_clear()
                .env(PROBE, &path)
                .env(EXPECTED, override_path.unwrap_or("file-ca.pem"))
                .current_dir(dir.path());
            if let Some(root) = std::env::var_os("SystemRoot") {
                probe.env("SystemRoot", root);
            }
            if let Some(path) = override_path {
                probe.env("CA_CERT_FILE", path);
            }
            let result = probe.output().unwrap();
            assert!(
                result.status.success(),
                "CA settings probe failed: {}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }

    #[test]
    fn the_env_file_takes_values_literally() {
        let text = env_file(&[
            ("SOURCE_SERVER", "https://vault.bitwarden.com".into()),
            ("SOURCE_PASSWORD", "it's $HOME \"#x\" ".into()),
            ("SCHEDULE", "0 3 * * *".into()),
            ("TZ", "Europe/Berlin".into()),
        ]);
        assert!(text.contains("\nSOURCE_PASSWORD=it's $HOME \"#x\" \n"));
        let parsed = crate::parse_env_file(&text).unwrap();
        assert_eq!(parsed["SOURCE_PASSWORD"], "it's $HOME \"#x\" ");
        assert_eq!(parsed["SCHEDULE"], "0 3 * * *");
    }

    #[test]
    fn the_settings_file_is_called_private_only_when_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ENV_FILE);
        write_new(&path, "", true).unwrap();
        assert_eq!(readable_only_by_owner(&path), cfg!(unix));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!readable_only_by_owner(&path));
        }
    }
}
