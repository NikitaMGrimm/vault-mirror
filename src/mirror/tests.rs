use super::*;
use crate::vault::{Attachment, Collection, Folder};

fn item(id: &str, folder: Option<&str>, collections: &[&str]) -> Item {
    Item {
        id: id.into(),
        folder_id: folder.map(Into::into),
        collection_ids: collections.iter().map(|c| c.to_string()).collect(),
        revision_date: None,
        creation_date: None,
        in_trash: false,
        archived: false,
        archived_date: None,
        content: std::collections::BTreeMap::new(),
        attachments: vec![],
        wrapped_key: None,
    }
}

fn filter(include: &[&str], exclude: &[&str]) -> Filter {
    let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect();
    Filter {
        include: names(include),
        exclude: names(exclude),
    }
}

fn ids(vault: &Vault) -> Vec<&str> {
    vault.items.iter().map(|i| i.id.as_str()).collect()
}

#[test]
fn two_reads_of_an_item_differ_in_anything_the_server_reports() {
    let mut read = item("i", Some("f"), &["c1", "c2"]);
    read.revision_date = Some("2026-10-16T12:00:00.000Z".into());
    let attachment = |id: &str| Attachment {
        id: id.into(),
        file_name: "scan.pdf".into(),
        size: 1,
        wrapped_key: None,
    };
    read.attachments = vec![attachment("a1"), attachment("a2")];
    let mut reordered = read.clone();
    reordered.collection_ids.reverse();
    reordered.attachments.reverse();
    assert!(same_state(&read, &reordered));

    let changes: [fn(&mut Item); 9] = [
        |item| item.revision_date = Some("2026-10-16T13:00:00.000Z".into()),
        |item| item.in_trash = true,
        |item| item.folder_id = None,
        |item| item.collection_ids.push("c3".into()),
        |item| item.archived_date = Some("2026-10-16T13:00:00.000Z".into()),
        |item| item.wrapped_key = Some("another key".into()),
        |item| item.attachments[0].size = 2,
        |item| item.attachments[1].wrapped_key = Some("another key".into()),
        |item| {
            item.content
                .insert("notes".into(), crate::node::Node::secret("edited"));
        },
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut changed = read.clone();
        change(&mut changed);
        assert!(!same_state(&read, &changed), "change {index}");
    }
}

#[test]
fn copies_of_a_type_the_source_hides_are_not_taken_for_copies_of_deleted_items() {
    let mut copy = item("copy", None, &[]);
    copy.content
        .insert("type".into(), crate::node::Node::Number(8.into()));
    let dest = Vault {
        items: vec![copy],
        ..Vault::default()
    };
    let plan = |reason| Plan {
        deletes: vec![plan::Delete {
            dest: 0,
            reason,
            changed_in_dest: plan::Changes::default(),
        }],
        ..Plan::default()
    };
    let traits = |hidden_item_types| ServerTraits {
        hidden_item_types,
        items_need_collections: false,
        organization_updates_safe: true,
    };
    let refused = check_source_shows(&plan(DeleteReason::Stale), &dest, &traits(vec![6, 7, 8]));
    assert!(format!("{:#}", refused.unwrap_err()).contains("(copy)"));
    assert!(check_source_shows(&plan(DeleteReason::Stale), &dest, &traits(vec![])).is_ok());
    let duplicate = plan(DeleteReason::Duplicate);
    assert!(check_source_shows(&duplicate, &dest, &traits(vec![6, 7, 8])).is_ok());
}

mod visibility {
    use super::*;
    use std::{
        collections::VecDeque,
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, LazyLock, Mutex, atomic::AtomicBool},
        thread,
        time::Duration,
    };

    use crate::{
        api::tests::http_response,
        backup::{BackupOptions, backup},
        crypto::SymKey,
        snapshot,
        store::{Keys, Store},
    };
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    #[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
    enum Failure {
        #[default]
        None,
        Refusal,
        AfterFolder,
        AmbiguousDelete,
        Verification,
        Cleanup,
    }

    #[derive(Default)]
    struct State {
        failure: Failure,
        delete_attempts: usize,
        shown: VecDeque<bool>,
        dest_shown: Option<VecDeque<bool>>,
        source_hidden: bool,
        dest_hidden: bool,
        source: Value,
        dest: Value,
        requests: Vec<String>,
    }

    struct Server {
        url: String,
        state: Arc<Mutex<State>>,
        stopped: Arc<AtomicBool>,
        task: Option<thread::JoinHandle<()>>,
    }

    impl Server {
        fn start(shown: &[bool]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            listener.set_nonblocking(true).unwrap();
            let state = Arc::new(Mutex::new(State {
                shown: shown.iter().copied().collect(),
                ..State::default()
            }));
            let stopped = Arc::new(AtomicBool::new(false));
            let (received, done) = (state.clone(), stopped.clone());
            let task = thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("{error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    let (head, body) = loop {
                        let size = stream.read(&mut buffer).unwrap();
                        assert_ne!(size, 0);
                        request.extend_from_slice(&buffer[..size]);
                        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&request[..end]).into_owned();
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if request.len() >= end + 4 + length {
                                break (head, request[end + 4..].to_vec());
                            }
                        }
                    };
                    let first = head.lines().next().unwrap();
                    let mut words = first.split_whitespace();
                    let method = words.next().unwrap();
                    let path = words.next().unwrap();
                    let mut state = received.lock().unwrap();
                    state.requests.push(format!("{method} {path}"));
                    let mut status = "200 OK";
                    let response = match (method, path) {
                        ("POST", path) if path.ends_with("/identity/connect/token") => {
                            json!({"access_token": "synthetic", "expires_in": 3600})
                        }
                        ("GET", "/source/api/config") => {
                            let shown = if state.shown.len() > 1 {
                                state.shown.pop_front().unwrap()
                            } else {
                                *state.shown.front().unwrap()
                            };
                            state.source_hidden = !shown;
                            json!({"server": null, "featureStates": {
                                "pm-32009-new-item-types": shown
                            }})
                        }
                        ("GET", "/dest/api/config") => {
                            if let Some(shown) = &mut state.dest_shown {
                                let shown = if shown.len() > 1 {
                                    shown.pop_front().unwrap()
                                } else {
                                    *shown.front().unwrap()
                                };
                                state.dest_hidden = !shown;
                                json!({"server": null, "featureStates": {
                                    "pm-32009-new-item-types": shown
                                }})
                            } else {
                                json!({"server": {"name": "Vaultwarden"}})
                            }
                        }
                        ("GET", "/source/api/sync?excludeDomains=true") => {
                            let mut sync = state.source.clone();
                            if state.source_hidden {
                                sync["ciphers"]
                                    .as_array_mut()
                                    .unwrap()
                                    .retain(|item| !matches!(item["type"].as_u64(), Some(6..=8)));
                            }
                            sync
                        }
                        ("GET", "/dest/api/sync?excludeDomains=true") => {
                            if state.failure == Failure::Verification && state.delete_attempts > 0 {
                                status = "400 Bad Request";
                                json!({"message":"synthetic verification failure"})
                            } else {
                                let mut sync = state.dest.clone();
                                if state.dest_hidden {
                                    sync["ciphers"].as_array_mut().unwrap().retain(|item| {
                                        !matches!(item["type"].as_u64(), Some(6..=8))
                                    });
                                }
                                sync
                            }
                        }
                        ("GET", "/dest/api/accounts/profile") => json!({"organizations":[]}),
                        ("POST", "/dest/api/ciphers") => {
                            let mut cipher: Value = serde_json::from_slice(&body).unwrap();
                            cipher["id"] = json!("duplicate-passport");
                            state.dest["ciphers"]
                                .as_array_mut()
                                .unwrap()
                                .push(cipher.clone());
                            cipher
                        }
                        ("POST", "/dest/api/folders") => {
                            let mut folder: Value = serde_json::from_slice(&body).unwrap();
                            folder["id"] = json!("created-folder");
                            state.dest["folders"]
                                .as_array_mut()
                                .unwrap()
                                .push(folder.clone());
                            folder
                        }
                        ("DELETE", "/dest/api/folders/obsolete-folder") => {
                            assert_eq!(state.failure, Failure::Cleanup);
                            state.dest["folders"] = json!([]);
                            continue;
                        }
                        ("PUT", "/dest/api/ciphers/delete") => {
                            state.delete_attempts += 1;
                            if state.failure == Failure::AfterFolder
                                || (state.failure == Failure::AmbiguousDelete
                                    && state.delete_attempts > 1)
                            {
                                status = "400 Bad Request";
                                json!({"message":"synthetic write failure"})
                            } else {
                                let body: Value = serde_json::from_slice(&body).unwrap();
                                assert_eq!(body, json!({"ids": ["copy-passport"]}));
                                state.dest["ciphers"]
                                    .as_array_mut()
                                    .unwrap()
                                    .retain(|item| item["id"] != "copy-passport");
                                if state.failure == Failure::AmbiguousDelete {
                                    continue;
                                }
                                json!({})
                            }
                        }
                        _ => {
                            status = "400 Bad Request";
                            json!({"message": "unexpected request"})
                        }
                    };
                    let response = http_response(
                        status,
                        "Content-Type: application/json\r\n",
                        &response.to_string(),
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                }
            });
            Self {
                url,
                state,
                stopped,
                task: Some(task),
            }
        }

        fn requests(&self) -> Vec<String> {
            self.state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|request| !request.contains("/identity/"))
                .cloned()
                .collect()
        }

        async fn accounts(&self) -> (Account, Account) {
            let source_key = SymKey::generate();
            let dest_key = SymKey::generate();
            let source_folder = source_key.encrypt_str("new folder").unwrap();
            let dest_folder = dest_key.encrypt_str("obsolete folder").unwrap();
            let edited = dest_key.encrypt_str("synthetic changed content").unwrap();
            let source =
                crate::vault::tests::account(&format!("{}/source", self.url), source_key).await;
            let dest = crate::vault::tests::account(&format!("{}/dest", self.url), dest_key).await;
            let pair = plan::pair(&vault_key(&endpoint(&source)), &vault_key(&endpoint(&dest)));
            let mut original = Vault::default();
            for (id, kind) in [("passport", 8), ("kept-1", 2), ("kept-2", 2)] {
                let mut item = item(id, None, &[]);
                item.content = [
                    ("type".into(), Node::Number(kind.into())),
                    ("name".into(), Node::secret("synthetic vault content")),
                ]
                .into();
                original.items.push(item);
            }
            let plan = plan::plan(
                &original,
                &original,
                &Vault::default(),
                Mode::Personal,
                &pair,
                false,
            );
            let mut copies = Vec::new();
            for entry in &plan.entries {
                let draft = entry
                    .draft(
                        &original,
                        &HashMap::new(),
                        &HashMap::new(),
                        false,
                        FileWrite::Kept,
                    )
                    .unwrap();
                let mut copy = original.items[entry.source].clone();
                copy.id = format!("copy-{}", copy.id);
                copy.content = draft.content;
                copies.push(copy);
            }
            let mut state = self.state.lock().unwrap();
            state.source = source.test_sync(&original.items[1..]);
            state.dest = dest.test_sync(&copies);
            match state.failure {
                Failure::Refusal => {
                    state.dest["ciphers"][0]["notes"] = json!(edited);
                }
                Failure::AfterFolder => {
                    state.source["folders"] = json!([{"id":"source-folder", "name":source_folder}]);
                }
                Failure::Cleanup => {
                    state.source = source.test_sync(&original.items);
                    state.dest["folders"] = json!([{"id":"obsolete-folder", "name":dest_folder}]);
                }
                _ => {}
            }
            (source, dest)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            self.task.take().unwrap().join().unwrap();
        }
    }

    struct Quiet;

    impl Reporter for Quiet {
        fn status(&self, _: &str, _: &str) {}
        fn warn(&self, _: &str) {}
    }

    static BACKUPS: LazyLock<(tempfile::TempDir, Keys)> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::open(dir.path(), "synthetic passphrase").unwrap();
        (dir, keys)
    });

    fn backup_options() -> BackupOptions {
        BackupOptions {
            retention_days: 1,
            now: OffsetDateTime::UNIX_EPOCH + time::Duration::days(10),
        }
    }

    fn endpoint(account: &Account) -> Endpoint<'_> {
        Endpoint {
            account,
            scope: Scope::Personal,
        }
    }

    async fn evaluate(
        source: &Account,
        dest: &Account,
        source_read: &Protected<'_>,
        store: &Store<'_>,
        run: bool,
    ) -> Result<Outcome> {
        let options = MirrorOptions::default();
        let folders = FolderReceipts::new(BACKUPS.0.path());
        Ok(if run {
            let (_, dest_read) =
                backup(dest, &Scope::Personal, store, &backup_options(), &Quiet).await?;
            mirror(
                &endpoint(source),
                &endpoint(dest),
                source_read,
                &dest_read,
                &options,
                &folders,
                &Quiet,
            )
            .await?
        } else {
            let dest_read = dest.load_with_traits(&Scope::Personal).await?;
            check(
                &endpoint(source),
                &endpoint(dest),
                &source_read.read,
                &dest_read,
                &options,
                &folders,
                &Quiet,
            )
            .await?
        })
    }

    #[tokio::test]
    async fn failed_executor_reports_plans_and_write_uncertainty() {
        use crate::app::{self, MirrorRecord, Status};
        for (failure, writes, stage) in [
            (Failure::Refusal, DestinationWrites::NotStarted, "planning"),
            (
                Failure::AfterFolder,
                DestinationWrites::Unverified,
                "deleting obsolete items",
            ),
            (
                Failure::AmbiguousDelete,
                DestinationWrites::Unverified,
                "deleting obsolete items",
            ),
            (
                Failure::Verification,
                DestinationWrites::Unverified,
                "verifying the destination",
            ),
        ] {
            let server = Server::start(&[true]);
            server.state.lock().unwrap().failure = failure;
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (_, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            let error = evaluate(&source, &dest, &source_read, &store, true)
                .await
                .unwrap_err()
                .downcast::<MirrorError>()
                .unwrap();
            assert_eq!(error.writes, writes, "{failure:?}");
            assert_eq!(error.stage, stage);
            assert_eq!(error.planned.unwrap().items_deleted, 1);
            if failure == Failure::AfterFolder {
                assert_eq!(
                    server.state.lock().unwrap().dest["folders"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
            }
            if matches!(failure, Failure::AmbiguousDelete | Failure::Verification) {
                let state = server.state.lock().unwrap();
                assert!(state.delete_attempts > 0);
                assert!(
                    !state.dest["ciphers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|item| item["id"] == "copy-passport")
                );
            }
            let status = Status {
                mirror: Some(MirrorRecord::from(&error)),
                ..Status::default()
            };
            let message = app::describe(&status);
            let expected = match writes {
                DestinationWrites::NotStarted => "no destination writes started",
                DestinationWrites::Unverified => "destination may contain partial changes",
            };
            assert!(message.contains(expected));
            assert!(!message.contains("created") && !message.contains("deleted"));
            let json = serde_json::to_value(&status).unwrap();
            assert_eq!(json["mirror"]["state"], "incomplete");
            assert!(json["mirror"].get("changed").is_none());
            assert_eq!(serde_json::from_value::<Status>(json).unwrap(), status);
        }
    }

    #[tokio::test]
    async fn ambiguous_folder_cleanup_stays_successful_without_claiming_unchanged() {
        use crate::app::{self, MirrorRecord, RunResult, Status};
        let server = Server::start(&[true]);
        server.state.lock().unwrap().failure = Failure::Cleanup;
        let (source, dest) = server.accounts().await;
        let (dir, keys) = &*BACKUPS;
        let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
        let (_, source_read) = backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
            .await
            .unwrap();
        let destination = dest.load(&Scope::Personal).await.unwrap();
        let pair = plan::pair(&vault_key(&endpoint(&source)), &vault_key(&endpoint(&dest)));
        FolderReceipts::new(dir.path())
            .of(&plan::owner(&pair, &vault_key(&endpoint(&dest))))
            .record(&Receipt {
                folder_id: "obsolete-folder".into(),
                stamp: destination.folders[0].stamp.clone().unwrap(),
            })
            .unwrap();
        let outcome = evaluate(&source, &dest, &source_read, &store, true)
            .await
            .unwrap();
        assert!(outcome.cleanup_uncertain);
        assert_eq!(outcome.summary.folders_deleted, 0);
        assert!(
            server.state.lock().unwrap().dest["folders"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let status = Status {
            status: RunResult::Success,
            mirror: Some(MirrorRecord::from(outcome)),
            ..Status::default()
        };
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["mirror"]["state"], "complete");
        assert!(json["mirror"]["changed"].is_null());
        assert!(app::describe(&status).contains("folder cleanup may have changed the destination"));
        assert_eq!(serde_json::from_value::<Status>(json).unwrap(), status);
    }

    fn source_order() -> Vec<String> {
        [
            "GET /source/api/config",
            "GET /source/api/sync?excludeDomains=true",
            "GET /source/api/config",
        ]
        .map(str::to_string)
        .into()
    }

    #[tokio::test]
    async fn foreign_links_refuse_check_and_mirror_with_all_overrides() {
        for run in [false, true] {
            let server = Server::start(&[true]);
            let (source, dest) = server.accounts().await;
            let source_read = source.load_with_traits(&Scope::Personal).await.unwrap();
            let foreign_pair = plan::pair("old source endpoint", "destination endpoint");
            let planned = plan::plan(
                source_read.vault(),
                source_read.vault(),
                &Vault::default(),
                Mode::Personal,
                &foreign_pair,
                false,
            );
            let copies: Vec<_> = planned
                .entries
                .iter()
                .map(|entry| {
                    let mut copy = source_read.vault().items[entry.source].clone();
                    copy.id = format!("copy-{}", copy.id);
                    copy.content = entry
                        .draft(
                            source_read.vault(),
                            &HashMap::new(),
                            &HashMap::new(),
                            false,
                            FileWrite::Copied(&[]),
                        )
                        .unwrap()
                        .content;
                    copy
                })
                .collect();
            server.state.lock().unwrap().dest = dest.test_sync(&copies);
            let options = MirrorOptions {
                safety: Safety {
                    allow_mass_delete: true,
                    allow_reverse: true,
                    allow_overwrite: true,
                },
                allow_organization_metadata_loss: true,
                ..MirrorOptions::default()
            };
            let (dir, keys) = &*BACKUPS;
            let folders = FolderReceipts::new(dir.path());
            let result = if run {
                let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
                let (_, protected) =
                    backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                        .await
                        .unwrap();
                let (_, destination) =
                    backup(&dest, &Scope::Personal, &store, &backup_options(), &Quiet)
                        .await
                        .unwrap();
                mirror(
                    &endpoint(&source),
                    &endpoint(&dest),
                    &protected,
                    &destination,
                    &options,
                    &folders,
                    &Quiet,
                )
                .await
            } else {
                let destination = dest.load_with_traits(&Scope::Personal).await.unwrap();
                check(
                    &endpoint(&source),
                    &endpoint(&dest),
                    &source_read,
                    &destination,
                    &options,
                    &folders,
                    &Quiet,
                )
                .await
            };
            assert!(result.is_err(), "foreign links accepted, run={run}");
            let message = format!("{:#}", result.unwrap_err().source);
            assert!(message.contains("another pair of vaults"));
            assert!(
                !server
                    .requests()
                    .iter()
                    .any(|request| request.starts_with("PUT ")
                        || request.starts_with("POST ")
                        || request.starts_with("DELETE "))
            );
        }
    }

    #[tokio::test]
    async fn filtering_out_a_foreign_link_still_allows_an_unrelated_create() {
        let server = Server::start(&[true]);
        let (source, dest) = server.accounts().await;
        let original = source.load_with_traits(&Scope::Personal).await.unwrap();
        let foreign = plan::plan(
            original.vault(),
            original.vault(),
            &Vault::default(),
            Mode::Personal,
            &plan::pair("previous", "pair"),
            false,
        );
        let mut copy = original.vault().items[0].clone();
        copy.id = "foreign-copy".into();
        copy.content = foreign.entries[0]
            .draft(
                original.vault(),
                &HashMap::new(),
                &HashMap::new(),
                false,
                FileWrite::Copied(&[]),
            )
            .unwrap()
            .content;
        {
            let mut state = server.state.lock().unwrap();
            state.dest = dest.test_sync(&[copy]);
            state.source["folders"] =
                json!([{"id":"excluded-folder", "name":state.source["ciphers"][0]["name"]}]);
            state.source["ciphers"][0]["folderId"] = json!("excluded-folder");
        }
        let source_read = source.load_with_traits(&Scope::Personal).await.unwrap();
        let destination = dest.load_with_traits(&Scope::Personal).await.unwrap();
        let options = MirrorOptions {
            filter: Filter {
                include: vec![],
                exclude: vec!["synthetic vault content".into()],
            },
            ..MirrorOptions::default()
        };
        let outcome = check(
            &endpoint(&source),
            &endpoint(&dest),
            &source_read,
            &destination,
            &options,
            &FolderReceipts::new(BACKUPS.0.path()),
            &Quiet,
        )
        .await
        .unwrap();
        assert_eq!(outcome.summary.items_created, 1);
        assert!(
            !server
                .requests()
                .iter()
                .any(|request| request.starts_with("PUT ")
                    || request.starts_with("POST ")
                    || request.starts_with("DELETE "))
        );
    }

    #[tokio::test]
    async fn destination_hidden_read_cannot_create_duplicates_after_enablement() {
        let mut outcomes = Vec::new();
        for run in [false, true] {
            let server = Server::start(&[true]);
            let (source, dest) = server.accounts().await;
            {
                let mut state = server.state.lock().unwrap();
                let mut passport = state.source["ciphers"][0].clone();
                passport["id"] = json!("passport");
                passport["type"] = json!(8);
                state.source["ciphers"]
                    .as_array_mut()
                    .unwrap()
                    .push(passport);
                state.dest_shown = Some([false].into());
            }
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let folders = FolderReceipts::new(dir.path());
            let result = async {
                if run {
                    let (_, source_read) =
                        backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                            .await?;
                    let (_, dest_read) =
                        backup(&dest, &Scope::Personal, &store, &backup_options(), &Quiet).await?;
                    server.state.lock().unwrap().dest_shown = Some([true].into());
                    mirror(
                        &endpoint(&source),
                        &endpoint(&dest),
                        &source_read,
                        &dest_read,
                        &MirrorOptions::default(),
                        &folders,
                        &Quiet,
                    )
                    .await?;
                } else {
                    let source_read = source.load_with_traits(&Scope::Personal).await?;
                    let dest_read = dest.load_with_traits(&Scope::Personal).await?;
                    server.state.lock().unwrap().dest_shown = Some([true].into());
                    check(
                        &endpoint(&source),
                        &endpoint(&dest),
                        &source_read,
                        &dest_read,
                        &MirrorOptions::default(),
                        &folders,
                        &Quiet,
                    )
                    .await?;
                }
                anyhow::Ok(())
            }
            .await;
            outcomes.push((
                run,
                result.is_err(),
                server.state.lock().unwrap().dest["ciphers"]
                    .as_array()
                    .unwrap()
                    .len(),
            ));
        }
        assert_eq!(outcomes, [(false, true, 3), (true, true, 3)]);
    }

    #[tokio::test]
    async fn destination_visibility_restriction_after_read_refuses_before_writes() {
        for run in [false, true] {
            let server = Server::start(&[true]);
            server.state.lock().unwrap().dest_shown = Some([true, true, false].into());
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (_, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            let error = evaluate(&source, &dest, &source_read, &store, run)
                .await
                .unwrap_err()
                .downcast::<MirrorError>()
                .unwrap();
            assert_eq!(error.stage, "planning");
            assert_eq!(error.writes, DestinationWrites::NotStarted);
            assert!(format!("{:#}", error.source).contains("visibility changed"));
            assert_eq!(
                server.state.lock().unwrap().dest["ciphers"]
                    .as_array()
                    .unwrap()
                    .len(),
                3
            );
        }
    }

    #[tokio::test]
    async fn observed_visibility_transitions_refuse_before_snapshot_commit_or_prune() {
        for shown in [[false, true], [true, false]] {
            let server = Server::start(&shown);
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let document = snapshot::build(&Vault::default(), &Scope::Personal).unwrap();
            let oldest = store
                .begin(OffsetDateTime::UNIX_EPOCH)
                .unwrap()
                .finish(&document)
                .unwrap();
            let newest = store
                .begin(OffsetDateTime::UNIX_EPOCH + time::Duration::days(1))
                .unwrap()
                .finish(&document)
                .unwrap();
            let result = async {
                let (_, read) =
                    backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet).await?;
                evaluate(&source, &dest, &read, &store, true).await
            }
            .await;
            let error = match result {
                Ok(_) => panic!("a visibility transition was accepted"),
                Err(error) => error,
            };
            assert!(
                format!("{error:#}").contains("visibility changed"),
                "{error:#}"
            );
            assert_eq!(server.requests(), source_order());
            assert_eq!(store.list().unwrap(), [oldest, newest]);
        }
    }

    #[tokio::test]
    async fn observed_visibility_transitions_also_refuse_checks() {
        for shown in [[false, true], [true, false]] {
            let server = Server::start(&shown);
            let (source, dest) = server.accounts().await;
            let result = async {
                let source_read = source.load_with_traits(&Scope::Personal).await?;
                let dest_read = dest.load_with_traits(&Scope::Personal).await?;
                check(
                    &endpoint(&source),
                    &endpoint(&dest),
                    &source_read,
                    &dest_read,
                    &MirrorOptions::default(),
                    &FolderReceipts::new(BACKUPS.0.path()),
                    &Quiet,
                )
                .await?;
                anyhow::Ok(())
            }
            .await;
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("visibility changed"),
                "{error:#}"
            );
            assert_eq!(server.requests(), source_order());
        }
    }

    #[tokio::test]
    async fn servers_that_hide_item_types_are_backed_up_and_mirrored() {
        for run in [false, true] {
            let server = Server::start(&[false]);
            server.state.lock().unwrap().dest_shown = Some([false].into());
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (report, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            assert_eq!(report.items, 2);
            let outcome = evaluate(&source, &dest, &source_read, &store, run)
                .await
                .unwrap();
            assert_eq!(outcome.summary.items_unchanged, 2);
            assert!(!outcome.changed);
        }
    }

    #[tokio::test]
    async fn a_copy_of_a_type_the_source_hides_is_not_deleted() {
        for run in [false, true] {
            let server = Server::start(&[false]);
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (_, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            let error = evaluate(&source, &dest, &source_read, &store, run)
                .await
                .unwrap_err()
                .downcast::<MirrorError>()
                .unwrap();
            assert_eq!(error.stage, "planning");
            assert_eq!(error.writes, DestinationWrites::NotStarted);
            let message = format!("{:#}", error.source);
            assert!(
                message.contains("may still exist (copy-passport)"),
                "{message}"
            );
            assert!(!message.contains("synthetic vault content"));
            assert_eq!(server.state.lock().unwrap().delete_attempts, 0);
        }
    }

    #[tokio::test]
    async fn a_destination_that_hides_item_types_gets_none_of_them() {
        for run in [false, true] {
            let server = Server::start(&[true]);
            let (source, dest) = server.accounts().await;
            {
                let mut state = server.state.lock().unwrap();
                let mut passport = state.source["ciphers"][0].clone();
                passport["id"] = json!("passport");
                passport["type"] = json!(8);
                state.source["ciphers"]
                    .as_array_mut()
                    .unwrap()
                    .push(passport);
                state.dest_shown = Some([false].into());
            }
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (_, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            let error = evaluate(&source, &dest, &source_read, &store, run)
                .await
                .unwrap_err()
                .downcast::<MirrorError>()
                .unwrap();
            assert_eq!(error.writes, DestinationWrites::NotStarted);
            let message = format!("{:#}", error.source);
            assert!(message.contains("cannot hold 1 item"), "{message}");
            assert!(
                !server
                    .requests()
                    .iter()
                    .any(|request| request.starts_with("POST "))
            );
        }
    }

    #[tokio::test]
    async fn a_late_edit_stops_the_whole_deletion_batch() {
        let server = Server::start(&[true]);
        let (source, dest) = server.accounts().await;
        {
            // Two obsolete copies and two live ones keep the run within the deletion limit.
            let mut state = server.state.lock().unwrap();
            let copies = state.dest["ciphers"].as_array_mut().unwrap();
            let mut second = copies[0].clone();
            second["id"] = json!("second-passport");
            copies.insert(1, second);
        }
        let (dir, keys) = &*BACKUPS;
        let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
        let (_, source_read) = backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
            .await
            .unwrap();
        let (_, dest_read) = backup(&dest, &Scope::Personal, &store, &backup_options(), &Quiet)
            .await
            .unwrap();

        // Only the revision changed, so comparing mirrored content alone would miss it.
        server.state.lock().unwrap().dest["ciphers"][1]["revisionDate"] =
            json!("2026-10-16T13:00:00.000Z");
        let error = mirror(
            &endpoint(&source),
            &endpoint(&dest),
            &source_read,
            &dest_read,
            &MirrorOptions::default(),
            &FolderReceipts::new(dir.path()),
            &Quiet,
        )
        .await
        .unwrap_err();
        assert_eq!(error.planned.unwrap().items_deleted, 2);
        assert_eq!(error.stage, "deleting obsolete items");
        assert!(
            error
                .source
                .to_string()
                .contains("second-passport changed during the run")
        );
        assert_eq!(error.writes, DestinationWrites::NotStarted);
        assert_eq!(server.state.lock().unwrap().delete_attempts, 0);

        // Once the user trashes the edited copy, only the first copy remains to delete.
        server.state.lock().unwrap().dest["ciphers"][1]["deletedDate"] =
            json!("2026-10-16T14:00:00.000Z");
        let next = evaluate(&source, &dest, &source_read, &store, true)
            .await
            .unwrap();
        assert_eq!(next.summary.items_deleted, 1);
        assert!(next.changed);
        let again = evaluate(&source, &dest, &source_read, &store, true)
            .await
            .unwrap();
        assert!(!again.changed);
        assert_eq!(server.state.lock().unwrap().delete_attempts, 1);
    }

    #[tokio::test]
    async fn enabled_read_allows_a_genuine_deletion_for_run_and_check() {
        for run in [false, true] {
            let server = Server::start(&[true, true]);
            let (source, dest) = server.accounts().await;
            let (dir, keys) = &*BACKUPS;
            let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
            let (_, source_read) =
                backup(&source, &Scope::Personal, &store, &backup_options(), &Quiet)
                    .await
                    .unwrap();
            let result = evaluate(&source, &dest, &source_read, &store, run).await;
            let outcome = result.unwrap();
            assert_eq!(outcome.summary.items_deleted, 1);
            assert_eq!(outcome.summary.items_unchanged, 2);
            assert_eq!(outcome.changed, run);
            let mut expected = source_order();
            expected.push("GET /dest/api/config".into());
            expected.push("GET /dest/api/sync?excludeDomains=true".into());
            expected.push("GET /dest/api/config".into());
            expected.push("GET /dest/api/config".into());
            if run {
                expected.extend(
                    [
                        "GET /dest/api/sync?excludeDomains=true",
                        "PUT /dest/api/ciphers/delete",
                        "GET /dest/api/config",
                        "GET /dest/api/sync?excludeDomains=true",
                        "GET /dest/api/config",
                    ]
                    .map(str::to_string),
                );
            }
            assert_eq!(server.requests(), expected);
        }
    }
}

mod executor {
    use super::*;
    use crate::{
        crypto::SymKey,
        snapshot,
        store::{Keys, Store},
    };
    use serde_json::{Value, json};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, LazyLock, Mutex, atomic::AtomicBool},
        thread,
        time::Duration,
    };
    use time::OffsetDateTime;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Change {
        None,
        Add,
        Remove,
        Rename,
        Duplicate,
    }

    struct State {
        source: Value,
        dest: Value,
        blob: Vec<u8>,
        requests: Vec<String>,
        change: Change,
        change_on_marker: bool,
        updates: usize,
        transfer_reads: usize,
        change_on_transfer_read: bool,
        renamed: String,
    }

    impl State {
        fn change_files(&mut self) {
            let files = self.dest["ciphers"][0]["attachments"]
                .as_array_mut()
                .unwrap();
            match self.change {
                Change::None => {}
                Change::Add => {
                    let mut extra = files[0].clone();
                    extra["id"] = json!("concurrent");
                    files.push(extra);
                }
                Change::Remove => {
                    files.clear();
                }
                Change::Rename => {
                    files[0]["fileName"] = json!(self.renamed);
                }
                Change::Duplicate => {
                    files.push(files[0].clone());
                }
            }
        }
    }

    struct Server {
        url: String,
        state: Arc<Mutex<State>>,
        stop: Arc<AtomicBool>,
        task: Option<thread::JoinHandle<()>>,
    }

    impl Server {
        fn start(change: Change, change_on_marker: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let state = Arc::new(Mutex::new(State {
                source: Value::Null,
                dest: Value::Null,
                blob: vec![],
                requests: vec![],
                change,
                change_on_marker,
                updates: 0,
                transfer_reads: 0,
                change_on_transfer_read: false,
                renamed: String::new(),
            }));
            let stop = Arc::new(AtomicBool::new(false));
            let (shared, stopped, origin) = (state.clone(), stop.clone(), url.clone());
            let task = thread::spawn(move || {
                while !stopped.load(Ordering::SeqCst) {
                    let mut socket = match listener.accept() {
                        Ok((socket, _)) => socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(e) => panic!("{e}"),
                    };
                    // Windows inherits the listener's nonblocking mode.
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    let (head, body) = loop {
                        let size = socket.read(&mut buffer).unwrap();
                        assert_ne!(size, 0);
                        request.extend_from_slice(&buffer[..size]);
                        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&request[..end]).into_owned();
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if request.len() >= end + 4 + length {
                                break (head, request[end + 4..].to_vec());
                            }
                        }
                    };
                    let mut words = head.lines().next().unwrap().split_whitespace();
                    let (method, path) = (words.next().unwrap(), words.next().unwrap());
                    let mut state = shared.lock().unwrap();
                    state.requests.push(format!("{method} {path}"));
                    let response = match (method, path) {
                        ("POST", p) if p.ends_with("/identity/connect/token") => {
                            json!({"access_token":"synthetic", "expires_in":3600})
                        }
                        ("GET", p) if p.ends_with("/api/config") => {
                            json!({"server":{"name":"Vaultwarden"}})
                        }
                        ("GET", "/source/api/sync?excludeDomains=true") => state.source.clone(),
                        ("GET", "/dest/api/sync?excludeDomains=true") => state.dest.clone(),
                        ("POST", "/dest/api/ciphers/copy-main/attachment/v2") => {
                            let body: Value = serde_json::from_slice(&body).unwrap();
                            state.dest["ciphers"][0]["attachments"] = json!([{
                                "id":"uploaded", "fileName":body["fileName"], "key":body["key"], "size":4
                            }]);
                            json!({"attachmentId":"uploaded", "fileUploadType":1, "url":format!("{origin}/blob")})
                        }
                        ("PUT", "/blob") => {
                            state.blob = body;
                            json!({})
                        }
                        ("GET", "/blob") => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                state.blob.len()
                            );
                            socket.write_all(header.as_bytes()).unwrap();
                            socket.write_all(&state.blob).unwrap();
                            continue;
                        }
                        ("GET", "/dest/api/ciphers/copy-main/attachment/uploaded") => {
                            json!({"url":format!("{origin}/blob")})
                        }
                        ("GET", "/dest/api/ciphers/copy-main") => {
                            state.transfer_reads += 1;
                            if state.change_on_transfer_read && state.transfer_reads == 2 {
                                state.change_files();
                            }
                            state.dest["ciphers"][0].clone()
                        }
                        ("PUT", "/dest/api/ciphers/copy-main") => {
                            let mut updated: Value = serde_json::from_slice(&body).unwrap();
                            updated["id"] = json!("copy-main");
                            updated["attachments"] =
                                state.dest["ciphers"][0]["attachments"].clone();
                            state.dest["ciphers"][0] = updated;
                            state.updates += 1;
                            if state.change_on_marker && state.updates == 2 {
                                state.change_files();
                            }
                            state.dest["ciphers"][0].clone()
                        }
                        ("PUT", "/dest/api/ciphers/archive") => {
                            state.dest["ciphers"][0]["archivedDate"] =
                                json!("2026-10-20T00:00:00Z");
                            json!({})
                        }
                        ("PUT", "/dest/api/ciphers/delete") => {
                            state.dest["ciphers"]
                                .as_array_mut()
                                .unwrap()
                                .retain(|i| i["id"] != "copy-obsolete");
                            json!({})
                        }
                        _ => panic!("unexpected executor request {method} {path}"),
                    };
                    let body = response.to_string();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(header.as_bytes()).unwrap();
                    socket.write_all(body.as_bytes()).unwrap();
                }
            });
            Self {
                url,
                state,
                stop,
                task: Some(task),
            }
        }

        async fn accounts(&self) -> (Account, Account) {
            let source =
                crate::vault::tests::account(&format!("{}/source", self.url), SymKey::generate())
                    .await;
            let key = SymKey::generate();
            let renamed = key.encrypt_str("renamed.txt").unwrap();
            let dest = crate::vault::tests::account(&format!("{}/dest", self.url), key).await;
            let pair = plan::pair(&vault_key(&endpoint(&source)), &vault_key(&endpoint(&dest)));
            let mut original = Vault::default();
            for id in ["main", "kept-1", "kept-2", "obsolete"] {
                let mut item = item(id, None, &[]);
                item.content = [
                    ("type".into(), Node::Number(2.into())),
                    ("name".into(), Node::secret("synthetic")),
                    (
                        "secureNote".into(),
                        Node::Map([("type".into(), Node::Number(0.into()))].into()),
                    ),
                ]
                .into();
                original.items.push(item);
            }
            let planned = plan::plan(
                &original,
                &original,
                &Vault::default(),
                Mode::Personal,
                &pair,
                false,
            );
            let copies: Vec<_> = planned
                .entries
                .iter()
                .map(|entry| {
                    let mut copy = original.items[entry.source].clone();
                    copy.id = format!("copy-{}", copy.id);
                    copy.content = entry
                        .draft(
                            &original,
                            &HashMap::new(),
                            &HashMap::new(),
                            false,
                            FileWrite::Copied(&[]),
                        )
                        .unwrap()
                        .content;
                    copy
                })
                .collect();
            let mut state = self.state.lock().unwrap();
            state.dest = dest.test_sync(&copies);
            state.dest["ciphers"][0]["attachments"] = json!([]);
            state.source = source.test_sync(&original.items[..3]);
            state.source["ciphers"][0]["archivedDate"] = json!("2026-10-20T00:00:00Z");
            // The source read has a manifest. Transfer bytes come only from its snapshot.
            // Reuse source ciphertext for an attachment name.
            state.source["ciphers"][0]["attachments"] = json!([{"id":"source-file", "fileName":state.source["ciphers"][0]["name"], "size":4}]);
            state.renamed = renamed;
            (source, dest)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            self.task.take().unwrap().join().unwrap();
        }
    }

    impl Reporter for Server {
        fn status(&self, verb: &str, _: &str) {
            if verb == "Copied" {
                let mut state = self.state.lock().unwrap();
                if !state.change_on_marker {
                    state.change_files();
                }
            }
        }
        fn warn(&self, _: &str) {}
    }

    fn endpoint(account: &Account) -> Endpoint<'_> {
        Endpoint {
            account,
            scope: Scope::Personal,
        }
    }

    static BACKUPS: LazyLock<(tempfile::TempDir, Keys)> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::open(dir.path(), "synthetic passphrase").unwrap();
        (dir, keys)
    });

    async fn execute(server: &Server) -> Result<Outcome, MirrorError> {
        let (source, dest) = server.accounts().await;
        let source_read = source.load_with_traits(&Scope::Personal).await.unwrap();
        let dest_read = dest.load_with_traits(&Scope::Personal).await.unwrap();
        let (dir, keys) = &*BACKUPS;
        let store = Store::new(dir.path(), &uuid::Uuid::new_v4().to_string(), keys);
        let writer = store.begin(OffsetDateTime::UNIX_EPOCH).unwrap();
        writer.write_attachment("source-file", b"file").unwrap();
        let id = writer
            .finish(&snapshot::build(source_read.vault(), &Scope::Personal).unwrap())
            .unwrap();
        mirror(
            &endpoint(&source),
            &endpoint(&dest),
            &Protected {
                read: source_read,
                snapshot: store.snapshot(&id),
            },
            &Protected {
                read: dest_read,
                snapshot: store.snapshot(&id),
            },
            &MirrorOptions::default(),
            &FolderReceipts::new(dir.path()),
            server,
        )
        .await
    }

    #[tokio::test]
    async fn archive_finalization_rejects_attachment_changes_before_obsolete_deletion() {
        for change_on_marker in [false, true] {
            for change in [
                Change::Add,
                Change::Remove,
                Change::Rename,
                Change::Duplicate,
            ] {
                let server = Server::start(change, change_on_marker);
                let result = execute(&server).await;
                assert!(
                    result.is_err(),
                    "accepted {change:?}, marker={change_on_marker}"
                );
                let state = server.state.lock().unwrap();
                assert!(
                    !state
                        .requests
                        .iter()
                        .any(|r| r == "PUT /dest/api/ciphers/delete")
                );
                assert!(
                    state.dest["ciphers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|i| i["id"] == "copy-obsolete")
                );
            }
        }
    }

    #[tokio::test]
    async fn transfer_final_reread_checks_names_and_manifest_multiplicity() {
        for change in [
            Change::Add,
            Change::Remove,
            Change::Rename,
            Change::Duplicate,
        ] {
            let server = Server::start(change, false);
            server.state.lock().unwrap().change_on_transfer_read = true;
            let error = execute(&server).await.unwrap_err();
            assert_eq!(error.stage, "copying attachments");
            let state = server.state.lock().unwrap();
            assert!(
                !state
                    .requests
                    .iter()
                    .any(|r| r == "PUT /dest/api/ciphers/delete")
            );
        }
    }

    #[tokio::test]
    async fn archive_finalization_accepts_the_checked_attachment_manifest() {
        let server = Server::start(Change::None, false);
        let outcome = execute(&server).await.unwrap();
        assert_eq!(outcome.summary.attachments_copied, 1);
        assert_eq!(outcome.summary.items_deleted, 1);
    }
}
#[test]
fn plans_are_described_by_what_changes() {
    let summary = Summary {
        items_created: 9,
        items_unchanged: 1,
        folders_created: 1,
        folders_deleted: 2,
        attachments_copied: 4,
        ..Summary::default()
    };
    let changes = "create 9 items, create 1 folder, delete 2 folders, copy 4 attachments; 1 \
                   item unchanged";
    assert_eq!(
        describe_plan(&summary, false),
        ("Planned", format!("to {changes}"))
    );
    assert_eq!(
        describe_plan(&summary, true),
        ("Would", changes.to_string())
    );
    let nothing = Summary {
        items_unchanged: 9,
        ..Summary::default()
    };
    assert_eq!(
        describe_plan(&nothing, false),
        ("Planned", "no changes; 9 items unchanged".to_string())
    );
    assert_eq!(
        describe_plan(&nothing, true),
        ("Would", "change nothing; 9 items unchanged".to_string())
    );
}

#[test]
fn folder_filters_select_folders_with_their_subfolders() {
    let vault = Vault {
        folders: ["Work", "Work/Infra", "Workshop", "Private"]
            .iter()
            .map(|name| Folder {
                id: name.to_string(),
                name: name.to_string(),
                stamp: None,
            })
            .collect(),
        items: vec![
            item("work", Some("Work"), &[]),
            item("infra", Some("Work/Infra"), &[]),
            item("shop", Some("Workshop"), &[]),
            item("private", Some("Private"), &[]),
            item("unfiled", None, &[]),
        ],
        ..Vault::default()
    };
    let run = |filter: Filter| {
        let mut vault = vault.clone();
        filter.apply(&mut vault, Mode::Personal);
        let folders: Vec<String> = vault.folders.iter().map(|f| f.name.clone()).collect();
        (ids(&vault).join(" "), folders.join(" "))
    };
    assert_eq!(
        run(filter(&["Work"], &[])),
        ("work infra".into(), "Work Work/Infra".into())
    );
    assert_eq!(
        run(filter(&["Work"], &["Work/Infra"])),
        ("work".into(), "Work".into())
    );
    assert_eq!(
        run(filter(&[], &["Private"])),
        (
            "work infra shop unfiled".into(),
            "Work Work/Infra Workshop".into()
        )
    );
}

#[test]
fn collection_filters_trim_collections_and_let_exclusion_win() {
    let vault = Vault {
        collections: ["Shared", "Private", "Other"]
            .iter()
            .map(|name| Collection {
                id: name.to_string(),
                name: name.to_string(),
                external_id: None,
            })
            .collect(),
        items: vec![
            item("shared", None, &["Shared", "Other"]),
            item("both", None, &["Shared", "Private"]),
            item("other", None, &["Other"]),
            item("loose", None, &[]),
        ],
        ..Vault::default()
    };
    let mut included = vault.clone();
    filter(&["Shared"], &["Private"]).apply(&mut included, Mode::Organization);
    assert_eq!(ids(&included), ["shared"]);
    assert_eq!(included.items[0].collection_ids, ["Shared"]);
    assert_eq!(included.collections.len(), 1);

    let mut excluded = vault.clone();
    filter(&[], &["Private"]).apply(&mut excluded, Mode::Organization);
    assert_eq!(ids(&excluded), ["shared", "other", "loose"]);
}
