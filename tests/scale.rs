//! How repeated runs scale with vault size. CI runs a small sample. To time a
//! larger vault with both accounts open and the backup key already loaded:
//!
//! ```sh
//! cargo test --release --test scale -- --ignored --nocapture
//! ```
//!
//! `VAULT_MIRROR_SCALE_ITEMS` sets the number of items (default 2000).
mod common;

use std::time::{Duration, Instant};

use anyhow::Result;
use common::*;
use futures_util::{StreamExt, TryStreamExt, stream};
use vault_mirror::{
    backup::{BackupOptions, BackupReport, backup},
    mirror::MirrorOptions,
    node::Node,
    plan::Summary,
    store::{FolderReceipts, Keys, Store},
    vault::{Draft, Scope},
};

const PERSONAL: Scope = Scope::Personal;

#[tokio::test]
#[ignore = "slow; run on request"]
async fn measure_repeated_runs() -> Result<()> {
    let count: usize = std::env::var("VAULT_MIRROR_SCALE_ITEMS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2000);
    repeated_runs(count).await
}

#[tokio::test]
async fn repeated_runs_reuse_snapshots_and_attachments() -> Result<()> {
    repeated_runs(12).await
}

fn report_backup(role: &str, elapsed: Duration, report: &BackupReport) {
    let snapshot = if report.snapshot.is_some() {
        "written"
    } else {
        "reused"
    };
    eprintln!(
        "  {role} backup {elapsed:.1?}, snapshot {snapshot}, items {}, attachments downloaded {}",
        report.items, report.attachments_downloaded
    );
}

async fn repeated_runs(count: usize) -> Result<()> {
    let Some(sandbox) = sandbox().await else {
        return Ok(());
    };
    let (source, dest) = sandbox.pair().await?;

    let samples = fixtures::samples();
    let started = Instant::now();
    let files = stream::iter(0..count)
        .map(|index| {
            let sample = &samples[index % samples.len()];
            let mut content = sample.content.clone();
            content.insert("name".into(), Node::secret(format!("Item {index:05}")));
            let source = &source;
            async move {
                let draft = Draft {
                    content,
                    folder_id: None,
                    collection_ids: vec![],
                };
                let item = source.create_item(&PERSONAL, &draft).await?;
                for (name, data) in &sample.attachments {
                    source
                        .upload_attachment(&PERSONAL, &item, name, data)
                        .await?;
                }
                anyhow::Ok(sample.attachments.len())
            }
        })
        .buffer_unordered(16)
        .try_fold(0, |total, files| async move { Ok(total + files) })
        .await?;
    eprintln!(
        "seeded {count} items with {files} attachments in {:.1?}",
        started.elapsed()
    );

    let dir = tempfile::tempdir()?;
    let keys = Keys::open(dir.path(), "test backup passphrase")?;
    let source_store = Store::new(dir.path(), "source", &keys);
    let dest_store = Store::new(dir.path(), "dest", &keys);
    let folders = FolderReceipts::new(dir.path());
    let measure = async |label: &str,
                         snapshots: [bool; 2],
                         downloads: [usize; 2],
                         expected: Summary| {
        let options = BackupOptions {
            retention_days: 30,
            now: time::OffsetDateTime::now_utc(),
        };
        let reporter = Capture::default();
        let start = Instant::now();
        let (src, source_read) =
            backup(&source, &PERSONAL, &source_store, &options, &reporter).await?;
        let backed_up_source = Instant::now();
        let (dst, dest_read) = backup(&dest, &PERSONAL, &dest_store, &options, &reporter).await?;
        let backed_up_dest = Instant::now();
        let outcome = run_recorded(
            ((&source, PERSONAL), (&dest, PERSONAL)),
            (&source_read, &dest_read),
            &MirrorOptions::default(),
            &folders,
        )
        .await?;
        let end = Instant::now();
        let summary = outcome.summary;
        eprintln!("{label} ({:.1?})", end - start);
        report_backup("source", backed_up_source - start, &src);
        report_backup("destination", backed_up_dest - backed_up_source, &dst);
        eprintln!(
            "  mirror {:.1?}, items created {}, updated {}, unchanged {}, attachments copied {}",
            end - backed_up_dest,
            summary.items_created,
            summary.items_updated,
            summary.items_unchanged,
            summary.attachments_copied,
        );
        assert_eq!(src.items, count, "{label}");
        assert_eq!(dst.items, count - expected.items_created, "{label}");
        assert_eq!(
            [src.snapshot.is_some(), dst.snapshot.is_some()],
            snapshots,
            "{label}"
        );
        assert_eq!(
            [src.attachments_downloaded, dst.attachments_downloaded],
            downloads,
            "{label}"
        );
        assert_eq!(summary, expected, "{label}");
        assert_eq!(
            outcome.changed,
            expected.items_created + expected.items_updated > 0,
            "{label}"
        );
        anyhow::Ok(())
    };

    let first = Summary {
        items_created: count,
        attachments_copied: files,
        ..Summary::default()
    };
    measure("first run", [true, true], [files, 0], first).await?;

    // The first destination snapshot predates the copies.
    let unchanged = Summary {
        items_unchanged: count,
        ..Summary::default()
    };
    measure(
        "destination catch-up",
        [false, count > 0],
        [0, files],
        unchanged,
    )
    .await?;
    measure("unchanged", [false, false], [0, 0], unchanged).await?;

    // Edit one item in a hundred.
    let mut vault = source.load(&PERSONAL).await?;
    vault.items.sort_by(|a, b| a.name().cmp(b.name()));
    let edits = count.div_ceil(100);
    for item in vault.items.iter().take(edits) {
        let mut content = item.content.clone();
        content.insert("notes".into(), Node::secret("edited"));
        let draft = Draft {
            content,
            folder_id: item.folder_id.clone(),
            collection_ids: vec![],
        };
        source.update_item(&PERSONAL, item, &draft).await?;
    }
    drop(vault);
    let edited = Summary {
        items_updated: edits,
        items_unchanged: count - edits,
        ..Summary::default()
    };
    measure("after edits", [edits > 0, false], [0, 0], edited).await?;
    measure(
        "destination catch-up after edits",
        [false, edits > 0],
        [0, 0],
        unchanged,
    )
    .await
}
