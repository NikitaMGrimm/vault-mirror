use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::OnceLock,
    time::{Duration, Instant},
};

mod console;
mod wizard;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use console::Console;
use jiff::Timestamp;
use time::OffsetDateTime;
use vault_mirror::{
    app::{self, RunFlags},
    config::{self, Config},
    mirror::{self, Endpoint},
    schedule::Timetable,
    snapshot,
    store::{self, FolderReceipts, Keys, Snapshot, Store},
    text::count,
};

/// Mirror and back up a Bitwarden or Vaultwarden vault.
///
/// Configuration comes from environment variables or --env-file; `init`
/// writes one.
#[derive(Parser)]
#[command(name = "vault-mirror", version, max_term_width = 100)]
struct Cli {
    /// Read settings from this file of NAME=value lines, as `init` writes
    /// it. The environment takes precedence.
    #[arg(long, global = true, value_name = "PATH")]
    env_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// Each lets one run past one safety check. `check` takes them too, to show
/// what such a run would do.
#[derive(Args, Clone, Copy)]
struct RunArgs {
    /// Let this run delete more than half of the copies.
    #[arg(long)]
    allow_mass_delete: bool,
    /// Let this run take over copies made the other way round, after you switched the source and destination.
    #[arg(long)]
    reverse: bool,
    /// Let this run replace or delete copies changed in the destination. The destination backup keeps the changes.
    #[arg(long)]
    allow_overwrite: bool,
    /// Allow Bitwarden organization updates that can erase members' private folder, favorite and archive data. Backups cannot restore it.
    #[arg(long)]
    allow_organization_metadata_loss: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Ask for the accounts, check the logins, and write vault-mirror.env and compose.yaml.
    Init {
        /// Existing directory to write the files to.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Back up, then mirror the source into the destination, once.
    Run(RunArgs),
    /// Run now, then on SCHEDULE, until stopped.
    Daemon,
    /// Log in to the configured vaults and report what a run would do, without changing them.
    Check(RunArgs),
    /// List the snapshots in the backup directory.
    Snapshots {
        /// Whose backups to list.
        #[arg(long, value_enum, default_value_t = Role::Source)]
        from: Role,
    },
    /// Decrypt a snapshot and its attachments into a directory, in the clear.
    Export {
        #[command(flatten)]
        snapshot: SnapshotArgs,
        /// Directory to write to. It must not exist yet.
        #[arg(long)]
        output: PathBuf,
    },
    /// Exit successfully only if the last run succeeded recently. For container health checks.
    Healthcheck {
        /// The oldest a successful run may be, in hours. Without it, 26, or longer if SCHEDULE runs less than daily.
        #[arg(long)]
        max_age_hours: Option<u64>,
    },
}

#[derive(Args)]
struct SnapshotArgs {
    /// Whose backups to read from.
    #[arg(long, value_enum, default_value_t = Role::Source)]
    from: Role,
    /// A snapshot id, as `snapshots` lists it, or `latest`.
    #[arg(long, default_value = "latest")]
    snapshot: String,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    Source,
    Dest,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Dest => "dest",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            Console::command_error(&format!("could not start the runtime: {error}"));
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(dispatch(cli)) {
        Ok(code) => code,
        Err(error) => {
            Console::command_error(&format!("{error:#}"));
            ExitCode::FAILURE
        }
    }
}

/// Settings read with `--env-file`.
static ENV_FILE: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Read only environment settings used by this command. A setting that
/// overrides the file must be readable before the command can use it.
fn settings(used: impl Fn(&str) -> bool) -> Result<HashMap<String, String>> {
    let mut env = ENV_FILE.get().cloned().unwrap_or_default();
    for (name, value) in std::env::vars_os() {
        let Some(name) = name.to_str().filter(|name| used(name)) else {
            continue;
        };
        let value = value.into_string().map_err(|_| {
            anyhow!("configuration: {name} is not valid UTF-8. Set it to a UTF-8 value")
        })?;
        env.insert(name.to_string(), value);
    }
    Ok(env)
}

fn uses_backup_directory(name: &str) -> bool {
    matches!(name, "BACKUPS_DIR" | "VAULT_MIRROR_DEFAULT_BACKUPS_DIR")
}

fn config() -> Result<Config> {
    let settings = settings(|name| config::is_setting(name) || uses_backup_directory(name))?;
    Config::from_env(&settings).map_err(|error| anyhow!("configuration: {error}"))
}

/// Reads `NAME=value` lines literally, as Docker Compose's `format: raw`
/// does: no quotes, no variables, no comments after a value. Blank lines
/// and lines starting with `#` are skipped.
fn parse_env_file(text: &str) -> Result<HashMap<String, String>> {
    let mut settings = HashMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("line {} is not NAME=value", number + 1))?;
        let name = name.trim();
        // The name is not repeated: it may be part of a secret that lost its
        // line break.
        if !config::is_setting(name) {
            bail!(
                "line {} sets a name that is not a setting. Check the spelling",
                number + 1
            );
        }
        settings.insert(name.to_string(), value.to_string());
    }
    Ok(settings)
}

async fn dispatch(cli: Cli) -> Result<ExitCode> {
    if let Some(path) = &cli.env_file {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let settings =
            parse_env_file(&text).with_context(|| format!("reading {}", path.display()))?;
        ENV_FILE.get_or_init(|| settings);
    }
    match cli.command {
        Command::Init { dir } => wizard::init(&dir).await,
        Command::Run(args) => run(args).await,
        Command::Daemon => daemon().await,
        Command::Check(args) => check(args).await,
        Command::Snapshots { from } => snapshots(from),
        Command::Export { snapshot, output } => export(snapshot, &output),
        Command::Healthcheck { max_age_hours } => healthcheck(max_age_hours),
    }
}

fn flags(args: RunArgs) -> RunFlags {
    RunFlags {
        allow_mass_delete: args.allow_mass_delete,
        reverse: args.reverse,
        allow_overwrite: args.allow_overwrite,
        allow_organization_metadata_loss: args.allow_organization_metadata_loss,
    }
}

async fn run_and_report(config: &Config, flags: RunFlags) -> bool {
    let console = Console::default();
    let status = app::run_once(config, flags, &console).await;
    if status.succeeded() {
        Console::finished(
            &finished(&status),
            console.has_warnings() || !status.warnings.is_empty(),
        );
    } else {
        Console::error(&app::describe(&status));
    }
    status.succeeded()
}

/// What a successful run did. Each kind of run has one fixed shape, so the
/// last line reads the same every time; details such as the snapshot name
/// are on the lines above.
fn finished(status: &app::Status) -> String {
    let seconds = status.duration_seconds;
    match &status.mirror {
        Some(app::MirrorRecord::Complete {
            summary: mirror, ..
        }) => format!(
            "{} created, {} updated, {} deleted, {} unchanged, {} deleted in {seconds:.1}s",
            mirror.items_created,
            mirror.items_updated,
            mirror.items_deleted,
            mirror.items_unchanged,
            count(mirror.folders_deleted, "folder")
        ),
        None => format!("backup in {seconds:.1}s"),
        Some(app::MirrorRecord::Incomplete { .. }) => app::describe(status),
    }
}

async fn run(args: RunArgs) -> Result<ExitCode> {
    let config = config()?;
    Ok(if run_and_report(&config, flags(args)).await {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn timetable(config: &Config) -> Result<Option<Timetable>> {
    let Some(schedule) = config.schedule.as_deref() else {
        return Ok(None);
    };
    let timetable = Timetable::new(schedule, config.timezone.as_deref())?;
    timetable.next(Timestamp::now())?;
    Ok(Some(timetable))
}

async fn daemon() -> Result<ExitCode> {
    let config = config()?;
    let timetable = timetable(&config)?
        .ok_or_else(|| anyhow!("configuration: the daemon needs SCHEDULE, a cron expression"))?;
    let mut stop = Stop::new()?;
    loop {
        // A run in progress is finished, not interrupted. A stop request that
        // arrives during it is kept, and ends the daemon right after.
        run_and_report(&config, RunFlags::default()).await;
        let next = timetable.next(Timestamp::now())?;
        tokio::select! {
            biased;
            () = stop.recv() => break,
            () = async {
                Console::status(
                    "Waiting",
                    &format!("for the next run at {}", next.strftime("%Y-%m-%d %H:%M %Z")),
                );
                let wait = next.timestamp().duration_since(Timestamp::now())
                    .try_into()
                    .unwrap_or(Duration::ZERO);
                tokio::time::sleep(wait).await;
            } => {}
        }
    }
    Console::status("Stopping", "the daemon");
    Ok(ExitCode::SUCCESS)
}

/// Requests to stop the daemon: Ctrl-C, and on Unix the signal Docker and
/// systemd stop it with. Each receiver keeps a signal until it is asked, so
/// one made before the first run misses none.
#[cfg(unix)]
struct Stop {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Stop {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

#[cfg(windows)]
struct Stop(tokio::signal::windows::CtrlC);

#[cfg(windows)]
impl Stop {
    fn new() -> std::io::Result<Self> {
        tokio::signal::windows::ctrl_c().map(Self)
    }

    async fn recv(&mut self) {
        self.0.recv().await;
    }
}

async fn check(args: RunArgs) -> Result<ExitCode> {
    check_config(&config()?, flags(args), true).await?;
    Ok(ExitCode::SUCCESS)
}

/// Item, folder, collection and attachment counts, leaving out zeros
/// except for items.
fn describe_vault(vault: &vault_mirror::vault::Vault) -> String {
    let live: Vec<_> = vault.items.iter().filter(|item| !item.in_trash).collect();
    let attachments = live.iter().map(|item| item.attachments.len()).sum();
    let mut parts = vec![count(live.len(), "item")];
    for (n, noun) in [
        (vault.folders.len(), "folder"),
        (vault.collections.len(), "collection"),
        (attachments, "attachment"),
    ] {
        if n > 0 {
            parts.push(count(n, noun));
        }
    }
    parts.join(", ")
}

/// Logs in to the configured vaults and reports what a run would do.
/// `init` has reported the logins already.
async fn check_config(config: &Config, flags: RunFlags, report_logins: bool) -> Result<()> {
    let started = Instant::now();
    timetable(config)?;
    Keys::existing(&config.backups_dir, &config.backup.passphrase)?;
    let http = app::http_client(config)?;
    let source = app::open_account(&config.backups_dir, &http, &config.source, "source").await?;
    let source = Endpoint {
        account: &source,
        scope: app::scope_of(&config.source),
    };
    let source_read = source.account.load_with_traits(&source.scope).await?;
    if report_logins {
        Console::status(
            "Logged in",
            &format!("to the source: {}", describe_vault(source_read.vault())),
        );
    }
    let Some(dest_config) = &config.dest else {
        Console::note("no destination is configured, so runs only back up the source");
        Console::finished(&checked(started), false);
        return Ok(());
    };
    let dest = app::open_account(&config.backups_dir, &http, dest_config, "dest").await?;
    let dest = Endpoint {
        account: &dest,
        scope: app::scope_of(dest_config),
    };
    let dest_read = dest.account.load_with_traits(&dest.scope).await?;
    if report_logins {
        Console::status(
            "Logged in",
            &format!("to the destination: {}", describe_vault(dest_read.vault())),
        );
    }

    let options = app::mirror_options(config, flags);
    let console = Console::default();
    let outcome = mirror::check(
        &source,
        &dest,
        &source_read,
        &dest_read,
        &options,
        &FolderReceipts::new(&config.backups_dir),
        &console,
    )
    .await?;
    Console::finished(&checked(started), !outcome.warnings.is_empty());
    Ok(())
}

fn checked(started: Instant) -> String {
    format!(
        "check in {:.1}s; neither vault was changed",
        started.elapsed().as_secs_f64()
    )
}

fn read_keys(backups: &Path, env: &HashMap<String, String>) -> Result<Keys> {
    let passphrase = config::backup_passphrase(env)?
        .ok_or_else(|| anyhow!("reading a backup needs BACKUP_PASSPHRASE"))?;
    Keys::from_key_file(backups, &passphrase)
}

fn snapshots(vault: Role) -> Result<ExitCode> {
    let backups = config::backups_dir(&settings(uses_backup_directory)?);
    let _lock = app::lock_backups_dir(&backups, app::BackupAccess::Read)?;
    let ids = store::list(&backups, vault.name())?;
    if ids.is_empty() {
        eprintln!(
            "No snapshots of the {} vault in {}.",
            vault.name(),
            backups.display()
        );
    }
    for id in ids {
        println!("{id}");
    }
    Ok(ExitCode::SUCCESS)
}

/// The snapshot `name`, as `snapshots` lists it, or the newest for `latest`.
fn locate_snapshot<'a>(store: &Store<'a>, role: Role, name: &str) -> Result<Snapshot<'a>> {
    let ids = store.list()?;
    let id = match name {
        "latest" => ids.last(),
        name => ids.iter().find(|id| *id == name),
    };
    let id = id.ok_or_else(|| anyhow!("no snapshot {name} of the {} vault", role.name()))?;
    Ok(store.snapshot(id))
}

fn export(args: SnapshotArgs, output: &Path) -> Result<ExitCode> {
    let env = settings(|name| {
        uses_backup_directory(name)
            || matches!(name, "BACKUP_PASSPHRASE" | "BACKUP_PASSPHRASE_FILE")
    })?;
    let backups = config::backups_dir(&env);
    let _lock = app::lock_backups_dir(&backups, app::BackupAccess::Read)?;
    let keys = read_keys(&backups, &env)?;
    let store = Store::new(&backups, args.from.name(), &keys);
    let backup = locate_snapshot(&store, args.from, &args.snapshot)?;
    let document = backup.document()?;
    let restorable = snapshot::parse(&document)?;
    if output.exists() {
        bail!(
            "{} already exists; choose a new --output directory",
            output.display()
        );
    }
    // A damaged backup exports nothing.
    for attachment in restorable.attachments() {
        backup.copy_attachment(&attachment.attachment_id, &mut std::io::sink())?;
    }

    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating {}; choose --output in a writable directory",
                parent.display()
            )
        })?;
    }
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory
        .create(output)
        .with_context(|| format!("creating {}", output.display()))?;
    Console::warning(&format!(
        "{} will contain unencrypted vault data. Import export.json with a Bitwarden client after the export succeeds. Delete the output when you are done.",
        output.display()
    ));
    let written = (|| -> Result<usize> {
        let path = output.join("export.json");
        fs::write(&path, serde_json::to_vec_pretty(&document)?)
            .with_context(|| format!("writing {}", path.display()))?;
        let mut written = 0;
        for attachment in restorable.attachments() {
            let directory = output.join("attachments").join(&attachment.attachment_id);
            fs::create_dir_all(&directory)
                .with_context(|| format!("creating {}", directory.display()))?;
            export_attachment(&backup, &attachment.attachment_id, &directory)
                .with_context(|| format!("writing an attachment in {}", directory.display()))?;
            written += 1;
        }
        Ok(written)
    })()
    .with_context(|| {
        format!(
            "export to {} failed; unencrypted files may remain. Inspect the output and choose a new --output directory to retry",
            output.display()
        )
    })?;
    Console::finished(
        &format!(
            "export of {} and {} to {}",
            count(restorable.items().len(), "item"),
            count(written, "attachment"),
            output.display()
        ),
        true,
    );
    Ok(ExitCode::SUCCESS)
}

/// Publish the file only once age has authenticated even its last chunk.
fn export_attachment(backup: &Snapshot<'_>, id: &str, directory: &Path) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    backup.copy_attachment(id, &mut file)?;
    file.persist_noclobber(directory.join("attachment"))?;
    Ok(())
}

/// The oldest a run may be when `healthcheck` is not told: 26 hours, or two
/// hours past the run that SCHEDULE has due after it, if that is later.
fn default_max_age(env: &HashMap<String, String>, status: &app::Status) -> Result<Duration> {
    let daily = Duration::from_secs(26 * 3600);
    let (Some(timetable), Ok(finished)) = (
        config::schedule(env)
            .map(|(schedule, zone)| Timetable::new(&schedule, zone.as_deref()))
            .transpose()?,
        // `health` reports a time it cannot read.
        status.finished_at.parse::<Timestamp>(),
    ) else {
        return Ok(daily);
    };
    let gap = timetable
        .next(finished)?
        .timestamp()
        .duration_since(finished);
    Ok(daily.max(gap.unsigned_abs() + Duration::from_secs(2 * 3600)))
}

fn healthcheck(max_age_hours: Option<u64>) -> Result<ExitCode> {
    let max_age = max_age_hours
        .map(|hours| {
            (hours.checked_mul(3600).map(Duration::from_secs))
                .ok_or_else(|| anyhow!("--max-age-hours is too large"))
        })
        .transpose()?;
    let env = settings(|name| uses_backup_directory(name) || matches!(name, "SCHEDULE" | "TZ"))?;
    let backups = config::backups_dir(&env);
    let status = match app::read_status(&backups) {
        Ok(status) => status,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            println!(
                "unhealthy: no run recorded in {}; check BACKUPS_DIR or --env-file and complete a run",
                backups.display()
            );
            return Ok(ExitCode::FAILURE);
        }
        Err(error) => return Err(error),
    };
    let max_age = match max_age {
        Some(max_age) => max_age,
        None => default_max_age(&env, &status)?,
    };
    match app::health(&status, max_age, OffsetDateTime::now_utc()) {
        Ok(()) => {
            println!("healthy: {}", app::describe(&status));
            Ok(ExitCode::SUCCESS)
        }
        Err(reason) => {
            println!("unhealthy: {reason}");
            Ok(ExitCode::FAILURE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn a_damaged_final_chunk_never_publishes_a_partial_attachment() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::open(dir.path(), "synthetic passphrase").unwrap();
        let store = Store::new(dir.path(), "source", &keys);
        let writer = store.begin(OffsetDateTime::now_utc()).unwrap();
        writer
            .write_attachment("file", &vec![0; 160 * 1024])
            .unwrap();
        let id = writer.finish(&serde_json::json!({})).unwrap();
        let path = dir
            .path()
            .join("source")
            .join(&id)
            .join("attachments/file.age");
        let encrypted = fs::OpenOptions::new().write(true).open(path).unwrap();
        encrypted
            .set_len(encrypted.metadata().unwrap().len() - 1)
            .unwrap();
        drop(encrypted);
        let output = tempfile::tempdir().unwrap();
        assert!(export_attachment(&store.snapshot(&id), "file", output.path()).is_err());
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_run_is_stale_after_a_day_or_the_next_one_its_schedule_has_due() {
        let status = app::Status {
            finished_at: "2026-10-14T01:00:30Z".into(),
            ..app::Status::default()
        };
        let hours = |schedule: Option<&str>| {
            let env = schedule
                .into_iter()
                .flat_map(|schedule| [("SCHEDULE", schedule), ("TZ", "Europe/Berlin")])
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            default_max_age(&env, &status).unwrap().as_secs_f64() / 3600.0
        };
        assert_eq!(hours(None), 26.0);
        assert_eq!(hours(Some("0 * * * *")), 26.0);
        assert_eq!(hours(Some("0 3 * * *")), 26.0);
        // That run was on a Wednesday at 03:00 in Berlin.
        let weekly = hours(Some("0 3 * * WED"));
        assert!((169.9..170.0).contains(&weekly), "{weekly}");
    }

    #[test]
    fn help_wraps_to_the_terminal_width() {
        for width in [80, 100] {
            let mut root = Cli::command().term_width(width);
            root.build();
            let commands = std::iter::once(root.clone()).chain(root.get_subcommands().cloned());
            for mut command in commands {
                let help = command.render_long_help().to_string();
                for line in help.lines() {
                    assert!(
                        line.chars().count() <= width,
                        "{} help exceeds {width} columns: {line}",
                        command.get_name()
                    );
                }
            }
        }
    }
}
