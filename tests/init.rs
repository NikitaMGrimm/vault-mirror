//! `vault-mirror init`, answered through a terminal as a person would.
#![cfg(target_os = "linux")]

mod common;

use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use common::{provision::TestAccount, *};
use vault_mirror::vault::Scope;

const ENTER: &str = "\r";
const DOWN: &str = "\x1b[B";

/// `init` in a terminal made by `script`.
struct Setup {
    child: Child,
    input: ChildStdin,
    output: Receiver<Vec<u8>>,
    /// What the terminal showed that no wait has returned yet.
    seen: String,
}

impl Setup {
    fn start(dir: &Path) -> Result<Self> {
        let mut child = Command::new("script")
            .args([
                "-qefc",
                concat!(env!("CARGO_BIN_EXE_vault-mirror"), " init"),
            ])
            .arg("/dev/null")
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TERM", "xterm")
            .env("TZ", "Europe/Berlin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("starting script, from util-linux")?;
        let (send, output) = channel();
        let mut stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = stdout.read(&mut buffer) {
                if send.send(buffer[..read].to_vec()).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            input: child.stdin.take().unwrap(),
            child,
            output,
            seen: String::new(),
        })
    }

    /// Waits until the terminal shows `text`, and returns what it showed up to
    /// there.
    fn wait_for(&mut self, text: &str) -> Result<String> {
        loop {
            if let Some(start) = self.seen.find(text) {
                let rest = self.seen.split_off(start + text.len());
                return Ok(std::mem::replace(&mut self.seen, rest));
            }
            match self.output.recv_timeout(Duration::from_secs(60)) {
                Ok(bytes) => self.seen.push_str(&String::from_utf8_lossy(&bytes)),
                Err(_) => bail!("init never showed {text:?}, but:\n{}", self.seen),
            }
        }
    }

    fn press(&mut self, keys: &str) -> Result<()> {
        // A prompt shows its text just before it starts to read keys, and
        // keys pressed in between can get lost.
        std::thread::sleep(Duration::from_millis(300));
        Ok(self.input.write_all(keys.as_bytes())?)
    }

    fn answer(&mut self, prompt: &str, keys: &str) -> Result<String> {
        let shown = self.wait_for(prompt)?;
        self.press(keys)?;
        Ok(shown)
    }

    fn log_in(&mut self, role: &str, account: &TestAccount) -> Result<()> {
        // The last server choice asks for a URL.
        self.answer(
            &format!("Server of {role}"),
            &format!("{DOWN}{DOWN}{ENTER}"),
        )?;
        self.answer("Server URL", &format!("{}{ENTER}", account.server))?;
        let credentials = &account.credentials;
        self.answer("client_id", &format!("{}{ENTER}", credentials.client_id))?;
        self.answer(
            "client_secret",
            &format!("{}{ENTER}", credentials.client_secret),
        )?;
        self.answer("Master password", &format!("{PASSWORD}{ENTER}"))?;
        Ok(())
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Adds a collection called `team` with three items to the organization.
async fn fill(account: &vault_mirror::vault::Account, org: &str) -> Result<()> {
    let team = account.create_collection(org, "Team", None).await?;
    for sample in fixtures::samples().into_iter().take(3) {
        let draft = vault_mirror::vault::Draft {
            content: sample.content,
            folder_id: None,
            collection_ids: vec![team.id.clone()],
        };
        let scope = Scope::Organization(org.to_string());
        account.create_item(&scope, &draft).await?;
    }
    Ok(())
}

/// The names of the settings in the file and their values.
fn setting<'a>(settings: &'a str, name: &str) -> Option<&'a str> {
    (settings.lines()).find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
}

#[tokio::test(flavor = "multi_thread")]
async fn init_sets_up_the_chosen_organizations() -> Result<()> {
    let Some(sandbox) = sandbox().await else {
        return Ok(());
    };
    let source_owner = sandbox.register(&sandbox.source_url).await?;
    create_organization(&sandbox, &source_owner, "Other").await?;
    let family = create_organization(&sandbox, &source_owner, "Family").await?;
    fill(&sandbox.open(&source_owner).await?, &family).await?;
    let dest_owner = sandbox.register(&sandbox.dest_url).await?;
    let dir = tempfile::tempdir()?;

    let mut setup = Setup::start(dir.path())?;
    setup.log_in("the source", &source_owner)?;
    // The personal vault comes first, then the organizations.
    setup.wait_for("Vault to use as the source")?;
    let above = setup.wait_for("Organization Family")?;
    assert!(above.contains("Personal vault"), "the menu's first entry");
    let family_position = 1 + usize::from(above.contains("Organization Other"));
    setup.press(&format!("{}{ENTER}", DOWN.repeat(family_position)))?;
    // The Enter after `y` belongs to this question, not to the next one.
    setup.answer(
        "Mirror the source into a second account?",
        &format!("y{ENTER}"),
    )?;
    setup.log_in("the destination", &dest_owner)?;

    // The destination has no organization yet. One made now is found.
    setup.wait_for("no other organization to copy into")?;
    setup.wait_for("Look again?")?;
    let copy = create_organization(&sandbox, &dest_owner, "Family copy").await?;
    setup.press(ENTER)?;
    setup.wait_for("Vault to use as the destination")?;
    let menu = setup.answer("Organization Family copy", ENTER)?;
    assert!(
        !menu.contains("Personal vault"),
        "an organization is needed"
    );

    let official = !sandbox
        .open(&dest_owner)
        .await?
        .server_traits()
        .await?
        .organization_updates_safe;
    if official {
        setup.answer("Allow updates that can erase", &format!("y{ENTER}"))?;
    }
    setup.answer("How often should it run?", ENTER)?;
    setup.answer("Time zone", ENTER)?;
    setup.answer("Backups are encrypted", ENTER)?;
    setup.wait_for("create 3 items")?;
    setup.wait_for("docker compose up -d")?;
    assert!(setup.child.wait()?.success());

    let env_file = dir.path().join("vault-mirror.env");
    let settings = fs::read_to_string(&env_file)?;
    let set = |name| setting(&settings, name);
    assert_eq!(set("SOURCE_ORGANIZATION_ID"), Some(family.as_str()));
    assert_eq!(set("DEST_ORGANIZATION_ID"), Some(copy.as_str()));
    let allowed = set("ALLOW_ORGANIZATION_METADATA_LOSS");
    assert_eq!(allowed, official.then_some("true"));

    let ran = Command::new(env!("CARGO_BIN_EXE_vault-mirror"))
        .args(["--env-file", "vault-mirror.env", "run"])
        .current_dir(dir.path())
        .output()?;
    assert!(ran.status.success(), "the first run");
    let scope = Scope::Organization(copy);
    let copied = sandbox.open(&dest_owner).await?.load(&scope).await?;
    assert_eq!(copied.items.len(), 3);
    assert!(copied.collections.iter().any(|c| c.name == "Team"));
    Ok(())
}

/// Someone who has organizations can still mirror the personal vault, and is
/// not asked about the destination's organizations.
#[tokio::test(flavor = "multi_thread")]
async fn init_sets_up_the_personal_vault_beside_an_organization() -> Result<()> {
    let Some(sandbox) = sandbox().await else {
        return Ok(());
    };
    let source_owner = sandbox.register(&sandbox.source_url).await?;
    create_organization(&sandbox, &source_owner, "Family").await?;
    fixtures::seed(&sandbox.open(&source_owner).await?).await?;
    let dest_owner = sandbox.register(&sandbox.dest_url).await?;
    create_organization(&sandbox, &dest_owner, "Unrelated").await?;
    let dir = tempfile::tempdir()?;

    let mut setup = Setup::start(dir.path())?;
    setup.log_in("the source", &source_owner)?;
    setup.answer("Organization Family", ENTER)?;
    setup.answer("Mirror the source into a second account?", ENTER)?;
    setup.log_in("the destination", &dest_owner)?;
    let shown = setup.answer("How often should it run?", ENTER)?;
    assert!(!shown.contains("Unrelated"), "an organization is offered");
    setup.answer("Time zone", ENTER)?;
    setup.answer("Backups are encrypted", ENTER)?;
    setup.wait_for("docker compose")?;

    let settings = fs::read_to_string(dir.path().join("vault-mirror.env"))?;
    assert!(!settings.contains("ORGANIZATION"));
    Ok(())
}
