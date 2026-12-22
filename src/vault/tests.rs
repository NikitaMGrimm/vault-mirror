use super::*;

pub(crate) async fn account(url: &str, user: SymKey) -> Account {
    let http = api::build_http_client(&api::ClientOptions::default()).unwrap();
    let session = Session::login(
        http,
        ServerUrls::from_server(url).unwrap(),
        ApiCredentials {
            client_id: "user.synthetic".into(),
            client_secret: "synthetic secret".into(),
            device_id: "synthetic device".into(),
        },
    )
    .await
    .unwrap();
    Account {
        session,
        keys: Keys {
            user,
            organizations: HashMap::new(),
        },
        memberships: Memberships::new(),
        user_id: "synthetic".into(),
        organizations: Vec::new(),
        premium: true,
    }
}

impl Account {
    pub(crate) fn test_sync(&self, items: &[Item]) -> Value {
        let ciphers: Vec<_> = items
            .iter()
            .map(|item| {
                let mut cipher = Node::Map(item.content.clone())
                    .encrypt(&self.keys.user)
                    .unwrap();
                cipher["id"] = json!(item.id);
                cipher
            })
            .collect();
        json!({"ciphers": ciphers, "folders": [], "collections": []})
    }
}

#[tokio::test]
async fn an_attachment_whose_upload_failed_is_deleted_again() {
    use crate::api::tests::{http_response, http_server};

    let (url, requests) = http_server(vec![
        http_response("200 OK", "", r#"{"access_token":"synthetic-token"}"#),
        http_response("200 OK", "", r#"{"attachmentId":"a1","fileUploadType":0}"#),
        http_response("500 Internal Server Error", "", ""),
        http_response("200 OK", "", ""),
    ]);
    let key = SymKey::generate();
    let item = decrypt_item(
        &json!({"id": "i1", "type": 2, "name": key.encrypt_str("synthetic").unwrap()}),
        &key,
    )
    .unwrap();
    let error = account(&url, key)
        .await
        .upload_attachment(&Scope::Personal, &item, "file.txt", b"file")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("500"), "{error:#}");
    let requests = requests.join().unwrap();
    assert!(requests[2].starts_with("POST /api/ciphers/i1/attachment/a1 "));
    assert!(requests[3].starts_with("DELETE /api/ciphers/i1/attachment/a1 "));
}

#[test]
fn a_sync_response_without_a_list_is_an_error_not_an_empty_vault() {
    let sync = json!({ "ciphers": [], "folders": null });
    assert!(sync_list(&sync, "ciphers").unwrap().is_empty());
    assert!(sync_list(&sync, "folders").is_err());
    assert!(sync_list(&sync, "collections").is_err());
}

#[test]
fn an_organization_this_account_cannot_list_fully_is_refused() {
    let synced = [json!({ "id": "c1", "organizationId": "org" })];
    let all = || Ok(json!({ "data": [{ "id": "c1" }] }));
    let check = |collections, items| {
        check_organization_visible("org", collections, items, &synced, &synced)
    };
    assert!(check(all(), all()).is_ok());
    let refused = check(Err(anyhow!("403 Forbidden")), all()).unwrap_err();
    assert!(format!("{refused:#}").contains("owner or admin"));
    assert!(check(all(), Err(anyhow!("404 Not Found"))).is_err());
    assert!(check(all(), Ok(json!({}))).is_err());
    let hidden = check(
        all(),
        Ok(json!({ "data": [{ "id": "c1" }, { "id": "i2" }] })),
    );
    assert!(format!("{:#}", hidden.unwrap_err()).contains("1 item"));
}

#[test]
fn credential_leasing_in_either_collection_response_stops_organization_reads() {
    for (synced_rule, admin_rule) in [(true, false), (false, true), (true, true)] {
        let synced = [json!({
            "id": "c1", "organizationId": "org", "hasEnabledAccessRule": synced_rule,
        })];
        let result = check_organization_visible(
            "org",
            Ok(json!({"data": [{"id": "c1", "hasEnabledAccessRule": admin_rule}]})),
            Ok(json!({"data": [{"id": "visible-item"}]})),
            &synced,
            &[json!({"id": "visible-item", "organizationId": "org"})],
        );
        let message = format!("{:#}", result.unwrap_err());
        assert!(message.contains("credential leasing"), "{message}");
    }
}

#[test]
fn absent_or_disabled_collection_access_rules_allow_organization_reads() {
    for synced_rule in [None, Some(json!(false))] {
        for admin_rule in [None, Some(json!(false))] {
            let mut collection = json!({"id": "c1", "organizationId": "org"});
            let mut admin = json!({"id": "c1"});
            if let Some(rule) = &synced_rule {
                collection["hasEnabledAccessRule"] = rule.clone();
            }
            if let Some(rule) = admin_rule {
                admin["hasEnabledAccessRule"] = rule;
            }
            let unrelated = json!({
                "id": "c2", "organizationId": "other-org", "hasEnabledAccessRule": true,
            });
            assert!(
                check_organization_visible(
                    "org",
                    Ok(json!({"data": [admin]})),
                    Ok(json!({"data": []})),
                    &[collection, unrelated],
                    &[],
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn malformed_collection_access_rules_stop_organization_reads() {
    for rule in [
        Value::Null,
        json!("false"),
        json!(0),
        json!(1),
        json!([]),
        json!({"secret": "synthetic secret"}),
    ] {
        for admin_rule in [false, true] {
            let mut synced = json!({"id": "c1", "organizationId": "org"});
            let mut admin = json!({"id": "c1"});
            if admin_rule {
                admin["hasEnabledAccessRule"] = rule.clone();
            } else {
                synced["hasEnabledAccessRule"] = rule.clone();
            }
            let result = check_organization_visible(
                "org",
                Ok(json!({"data": [admin]})),
                Ok(json!({"data": []})),
                &[synced],
                &[],
            );
            let message = format!("{:#}", result.unwrap_err());
            assert!(
                message.contains("malformed hasEnabledAccessRule"),
                "{message}"
            );
            assert!(!message.contains("synthetic secret"));
        }
    }
}

#[tokio::test]
async fn credential_leasing_stops_backup_before_acceptance_or_pruning() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };

    use crate::{
        api::tests::http_response,
        backup::{BackupOptions, backup},
        mirror::Reporter,
        snapshot,
        store::{Keys, Store},
    };

    struct Quiet;
    impl Reporter for Quiet {
        fn status(&self, _: &str, _: &str) {}
        fn warn(&self, _: &str) {}
    }

    let key = SymKey::generate();
    let collections: Vec<_> = ["leased", "ordinary"]
        .map(|id| {
            json!({
                "id": id, "organizationId": "org", "hasEnabledAccessRule": false,
                "name": key.encrypt_str(id).unwrap(),
            })
        })
        .into();
    let ciphers: Vec<_> = (1..=3)
        .map(|id| {
            json!({
                "id": format!("item-{id}"), "type": 1, "organizationId": "org",
                "collectionIds": [if id == 3 { "leased" } else { "ordinary" }],
                "name": key.encrypt_str("synthetic item").unwrap(),
            })
        })
        .collect();
    let scope = Scope::Organization("org".into());
    let sync = json!({"collections": collections, "ciphers": ciphers, "folders": []});
    let full = read_vault(&sync, &scope, &key).unwrap();
    let document = snapshot::build(&full, &scope).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::open(dir.path(), "synthetic passphrase").unwrap();
    let store = Store::new(dir.path(), "source", &keys);
    let now = time::OffsetDateTime::now_utc();
    let old = store
        .begin(now - time::Duration::days(60))
        .unwrap()
        .finish(&document)
        .unwrap();

    let mut partial = sync.clone();
    partial["collections"][0]["hasEnabledAccessRule"] = json!(true);
    partial["ciphers"].as_array_mut().unwrap().pop();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let requests = thread::spawn(move || {
        let mut paths = Vec::new();
        for _ in 0..6 {
            let deadline = Instant::now() + Duration::from_secs(2);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return paths;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            let path = line.split_whitespace().nth(1).unwrap().to_string();
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap();
                }
            }
            stream.read_exact(&mut vec![0; length]).unwrap();
            let body = match path.as_str() {
                "/identity/connect/token" => json!({"access_token": "synthetic-token"}),
                "/api/config" => {
                    json!({"server": null, "featureStates": {"pm-32009-new-item-types": true}})
                }
                "/api/sync?excludeDomains=true" => partial.clone(),
                "/api/organizations/org/collections" => json!({"data": partial["collections"]}),
                "/api/ciphers/organization-details?organizationId=org&includeMemberItems=true" => {
                    json!({"data": [{"id": "item-1"}, {"id": "item-2"}]})
                }
                _ => panic!("unexpected request {path}"),
            };
            paths.push(path);
            stream
                .get_mut()
                .write_all(http_response("200 OK", "", &body.to_string()).as_bytes())
                .unwrap();
        }
        paths
    });
    let mut account = account(&url, SymKey::generate()).await;
    account.keys.organizations.insert("org".into(), key);
    let result = backup(
        &account,
        &scope,
        &store,
        &BackupOptions {
            retention_days: 1,
            now,
        },
        &Quiet,
    )
    .await;
    let paths = requests.join().unwrap();
    assert_eq!(
        store.list().unwrap().as_slice(),
        std::slice::from_ref(&old),
        "a partial inventory was committed or old snapshots were pruned"
    );
    assert!(result.is_err(), "a backup accepted a lease-filtered vault");
    assert_eq!(store.snapshot(&old).document().unwrap(), document);
    assert!(
        paths
            .iter()
            .any(|path| path == "/api/organizations/org/collections")
    );
    assert!(paths.iter().any(|path| path
        == "/api/ciphers/organization-details?organizationId=org&includeMemberItems=true"));
}

#[test]
fn only_entries_the_read_keeps_count_as_visible() {
    let key = SymKey::generate();
    let org = Scope::Organization("org-1".into());
    let inventory = |id: &str| Ok(json!({ "data": [{ "id": id }] }));
    for owner in [
        None,
        Some(Value::Null),
        Some(json!("org-2")),
        Some(json!("org-1")),
    ] {
        let mut cipher = full_cipher(&key);
        let mut collection = json!({"id": "c1", "name": key.encrypt_str("Shared").unwrap()});
        if let Some(owner) = &owner {
            cipher["organizationId"] = owner.clone();
            collection["organizationId"] = owner.clone();
        }
        let sync = json!({"collections": [collection], "ciphers": [cipher]});
        let (collections, items) = (sync_list(&sync, "collections"), sync_list(&sync, "ciphers"));
        let visible = check_organization_visible(
            "org-1",
            inventory("c1"),
            inventory("item-1"),
            collections.unwrap(),
            items.unwrap(),
        );
        let read = read_vault(&sync, &org, &key).unwrap();
        let kept = (read.collections.len(), read.items.len());
        match visible {
            Ok(()) => assert_eq!(kept, (1, 1), "{owner:?}"),
            Err(error) => {
                assert_eq!(kept, (0, 0), "{owner:?}");
                let message = format!("{error:#}");
                assert!(message.contains("1 collection and 1 item"), "{message}");
            }
        }
    }
}

#[test]
fn an_organization_inventory_row_without_an_id_is_an_error() {
    let synced = [json!({ "id": "c1", "organizationId": "org" })];
    for row in [
        json!({}),
        json!({ "id": null }),
        json!({ "id": 7 }),
        json!("c1"),
    ] {
        let all = || Ok(json!({ "data": [{ "id": "c1" }, row.clone()] }));
        let check = |collections, items| {
            check_organization_visible("org", collections, items, &synced, &synced)
        };
        let ok = || Ok(json!({ "data": [{ "id": "c1" }] }));
        for result in [check(all(), ok()), check(ok(), all())] {
            let message = format!("{:#}", result.unwrap_err());
            assert!(message.contains("malformed"), "{message}");
        }
    }
}

#[test]
fn folders_count_as_empty_only_where_the_read_shows_every_item() {
    let shown = server_traits(&json!({"server": {"name": "Vaultwarden"}}));
    let hidden = server_traits(&json!({"server": null, "featureStates": {}}));
    let profile = |organizations: Option<Value>| match organizations {
        Some(list) => json!({"id": "user", "organizations": list}),
        None => json!({"id": "user"}),
    };
    let sync = |folders: Value, folder_id: Value| json!({"folders": folders, "ciphers": [{"id": "item-1", "folderId": folder_id}]});
    let folders = json!([{"id": "f1", "name": "2.x"}, {"id": "f2", "name": "2.y"}]);
    let complete = sync(folders.clone(), json!("f1"));
    let empty = profile(Some(json!([])));
    assert!(check_folder_contents(&empty, &shown, &complete).is_ok());
    assert!(check_folder_contents(&empty, &shown, &sync(folders.clone(), Value::Null)).is_ok());

    let refused = [
        (
            profile(Some(json!([{"id": "org"}]))),
            &shown,
            complete.clone(),
        ),
        (profile(Some(Value::Null)), &shown, complete.clone()),
        (profile(Some(json!({}))), &shown, complete.clone()),
        (profile(None), &shown, complete.clone()),
        (empty.clone(), &hidden, complete.clone()),
        (empty.clone(), &shown, sync(folders.clone(), json!(7))),
        (empty.clone(), &shown, sync(folders.clone(), json!(""))),
        (empty.clone(), &shown, sync(folders.clone(), json!(["f1"]))),
        (
            empty.clone(),
            &shown,
            sync(json!([{"id": "f1"}, {"id": "f1"}]), Value::Null),
        ),
        (
            empty.clone(),
            &shown,
            json!({"folders": folders, "ciphers": null}),
        ),
    ];
    for (profile, traits, sync) in refused {
        assert!(
            check_folder_contents(&profile, traits, &sync).is_err(),
            "{profile} {sync}"
        );
    }
}

#[test]
fn a_folder_read_is_stamped_with_its_encrypted_name() {
    let key = SymKey::generate();
    let (first, second) = (
        key.encrypt_str("Work").unwrap(),
        key.encrypt_str("Work").unwrap(),
    );
    let sync = json!({
        "folders": [{"id": "f1", "name": first}, {"id": "f2", "name": second}],
        "ciphers": [],
    });
    let vault = read_vault(&sync, &Scope::Personal, &key).unwrap();
    assert_eq!(vault.folders[0].stamp, Some(encrypted_name_hash(&first)));
    assert_ne!(vault.folders[0].stamp, vault.folders[1].stamp);
    assert_eq!(vault.folders[0].name, vault.folders[1].name);
}

#[test]
fn server_traits_tell_bitwarden_from_vaultwarden() {
    let flagged = FLAGGED_ITEM_TYPES.to_vec();
    // Bitwarden's cloud and self-hosted server send no server name.
    let bitwarden = |flags| server_traits(&json!({"server": null, "featureStates": flags}));
    assert_eq!(
        bitwarden(json!({"pm-32009-new-item-types": false})).hidden_item_types,
        flagged
    );
    assert_eq!(bitwarden(json!({})).hidden_item_types, flagged);
    let enabled = bitwarden(json!({"pm-32009-new-item-types": true}));
    assert!(enabled.hidden_item_types.is_empty());
    assert!(enabled.items_need_collections);
    assert!(!enabled.organization_updates_safe);

    let vaultwarden = server_traits(&json!({
        "server": {"name": "Vaultwarden", "url": "https://github.com/dani-garcia/vaultwarden"},
        "featureStates": {}
    }));
    assert!(vaultwarden.hidden_item_types.is_empty());
    assert!(!vaultwarden.items_need_collections);
    assert!(vaultwarden.organization_updates_safe);
}

#[test]
fn items_decrypt_into_content_and_metadata() {
    let key = SymKey::generate();
    let enc = |text: &str| key.encrypt_str(text).unwrap();
    let cipher = json!({
        "object": "cipherDetails",
        "id": "item-1",
        "organizationId": null,
        "folderId": "folder-1",
        "collectionIds": [],
        "type": 1,
        "name": enc("GitHub"),
        "notes": null,
        "favorite": true,
        "reprompt": 0,
        "edit": true,
        "viewPassword": true,
        "permissions": {"delete": true, "restore": true},
        "organizationUseTotp": false,
        "encryptedFor": enc("synthetic per-account marker"),
        "futureServerFlag": true,
        "futurePlainText": "per-account setting",
        "futurePlainNumber": 3,
        "futurePlainList": [true, "per-account setting", 3],
        "revisionDate": "2026-01-02T03:04:05.000000Z",
        "creationDate": "2026-01-01T00:00:00.000000Z",
        "deletedDate": null,
        "archivedDate": "2026-01-03T00:00:00.000000Z",
        "key": null,
        "login": {"username": enc("octocat"), "password": enc("pw"), "totp": null},
        "data": {"username": enc("octocat")},
        "futureItemType": {"number": enc("42")},
        "fields": [{"name": enc("f"), "value": enc("v"), "type": 0, "linkedId": null}],
        "passwordHistory": null,
        "attachments": [{"id": "att-1", "fileName": enc("a.txt"), "size": "12", "key": null}],
    });
    let item = decrypt_item(&cipher, &key).unwrap();

    assert_eq!(item.id, "item-1");
    assert_eq!(item.folder_id.as_deref(), Some("folder-1"));
    assert!(item.archived);
    assert!(!item.in_trash);
    assert_eq!(item.name(), "GitHub");
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].file_name, "a.txt");
    assert_eq!(item.attachments[0].size, 12);
    let mut keys: Vec<&str> = item.content.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "favorite",
            "fields",
            "futureItemType",
            "login",
            "name",
            "notes",
            "passwordHistory",
            "reprompt",
            "type"
        ]
    );
}

#[test]
fn discarded_encrypted_fields_stop_the_vault_read() {
    let key = SymKey::generate();
    let secret = "synthetic future secret";
    let encrypted = key.encrypt_str(secret).unwrap();
    for value in [
        json!(encrypted),
        json!([encrypted]),
        json!([null, {"nested": [false, {"value": encrypted}]}]),
    ] {
        let mut cipher = full_cipher(&key);
        cipher["futureUnknownField"] = value;
        let sync = json!({"ciphers": [cipher], "folders": [], "collections": []});
        let Err(error) = read_vault(&sync, &Scope::Personal, &key) else {
            panic!("a vault read silently discarded encrypted content");
        };
        let message = format!("{error:#}");
        assert!(
            message.contains("not supported"),
            "unsupported content was not identified"
        );
        assert!(
            !message.contains(secret),
            "the error exposed decrypted content"
        );
        assert!(
            !message.contains(&encrypted),
            "the error exposed ciphertext"
        );
        assert!(
            !message.contains("futureUnknownField"),
            "the error exposed an unknown field name"
        );
    }
}

#[tokio::test]
async fn discarded_encrypted_fields_stop_backup_before_acceptance_or_pruning() {
    use crate::{
        api::tests::{http_response, http_server},
        backup::{BackupOptions, backup},
        mirror::Reporter,
        snapshot,
        store::{Keys, Store},
    };

    struct Quiet;
    impl Reporter for Quiet {
        fn status(&self, _: &str, _: &str) {}
        fn warn(&self, _: &str) {}
    }

    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::open(dir.path(), "synthetic passphrase").unwrap();
    let store = Store::new(dir.path(), "source", &keys);
    let now = time::OffsetDateTime::now_utc();
    let document = snapshot::build(&Vault::default(), &Scope::Personal).unwrap();
    let old = store
        .begin(now - time::Duration::days(60))
        .unwrap()
        .finish(&document)
        .unwrap();
    let key = SymKey::generate();
    let cipher = json!({
        "id": "item-1", "type": 1,
        "name": key.encrypt_str("synthetic item").unwrap(),
        "futureUnknownField": key.encrypt_str("synthetic future secret").unwrap(),
    });
    let sync = json!({"ciphers": [cipher], "folders": [], "collections": []});
    let (url, requests) = http_server(vec![
        http_response("200 OK", "", r#"{"access_token":"synthetic-token"}"#),
        http_response("200 OK", "", "{}"),
        http_response("200 OK", "", &sync.to_string()),
        http_response("200 OK", "", "{}"),
    ]);
    let account = account(&url, key).await;
    let result = backup(
        &account,
        &Scope::Personal,
        &store,
        &BackupOptions {
            retention_days: 1,
            now,
        },
        &Quiet,
    )
    .await;
    assert!(
        result.is_err(),
        "a backup accepted a vault with discarded encrypted content"
    );
    assert_eq!(store.list().unwrap(), [old]);
    assert_eq!(requests.join().unwrap().len(), 3);
}

fn full_cipher(key: &SymKey) -> Value {
    let enc = |text: &str| json!(key.encrypt_str(text).unwrap());
    json!({
        "id": "item-1",
        "type": 1,
        "name": enc("2.AAAA"),
        "notes": enc("2.5"),
        "revisionDate": "2026-01-02T03:04:05.000000Z",
        "futureVersion": "2.5",
        "futureItemType": {"version": "2.AAAA", "date": "2026-01-02"},
        "login": {
            "username": enc("u"), "password": enc("p"), "totp": enc("t"),
            "uri": enc("https://x"),
            "passwordRevisionDate": "2026-03-04T05:06:07.000Z",
            "uris": [{"uri": enc("https://x"), "uriChecksum": enc("c"), "match": null}],
            "fido2Credentials": [{
                "credentialId": enc("id"), "keyType": enc("public-key"),
                "keyAlgorithm": enc("ECDSA"), "keyCurve": enc("P-256"),
                "keyValue": enc("k"), "rpId": enc("x"), "rpName": enc("X"),
                "userHandle": enc("h"), "userName": enc("u"),
                "userDisplayName": enc("U"), "counter": enc("0"),
                "discoverable": enc("true"),
                "creationDate": "2026-02-03T04:05:06.000Z",
            }],
        },
        "card": {
            "cardholderName": enc("J"), "brand": enc("Visa"), "number": enc("4111"),
            "expMonth": enc("12"), "expYear": enc("2031"), "code": enc("123"),
        },
        "identity": {"firstName": enc("Jane"), "passportNumber": enc("X1"), "ssn": ""},
        "sshKey": {"privateKey": enc("k"), "publicKey": enc("p"), "keyFingerprint": enc("f")},
        "bankAccount": {"iban": enc("DE02"), "pin": enc("1234"), "swiftCode": null},
        "driversLicense": {"licenseNumber": enc("B07"), "issueDate": enc("2015-03-01")},
        "passport": {"surname": enc("M"), "dateOfBirth": enc("1964-08-12"), "expirationDate": ""},
        "fields": [
            {"name": enc("f"), "value": enc("v"), "type": 0, "linkedId": null},
            {"name": enc("linked"), "value": null, "type": 3, "linkedId": 100},
        ],
        "passwordHistory": [{"password": enc("old"), "lastUsedDate": "2025-01-02T03:04:05.000Z"}],
    })
}

#[test]
fn malformed_optional_metadata_stops_the_vault_read() {
    let key = SymKey::generate();
    for name in [
        "folderId",
        "archivedDate",
        "deletedDate",
        "revisionDate",
        "creationDate",
        "key",
    ] {
        for value in [
            json!(7),
            json!(false),
            json!({"secret": "synthetic-metadata"}),
            json!(["synthetic-metadata"]),
        ] {
            let mut cipher = full_cipher(&key);
            cipher[name] = value;
            let sync = json!({"folders": [], "ciphers": [cipher]});
            let Err(error) = read_vault(&sync, &Scope::Personal, &key) else {
                panic!("malformed {name} was treated as absent");
            };
            let message = format!("{error:#}");
            assert!(
                message.contains(name),
                "the invalid field was not identified"
            );
            assert!(
                !message.contains("synthetic-metadata"),
                "metadata was exposed"
            );
        }
    }
}

#[test]
fn optional_metadata_preserves_supported_absent_forms() {
    let key = SymKey::generate();
    for value in [None, Some(Value::Null), Some(json!(""))] {
        let mut cipher = full_cipher(&key);
        for name in [
            "folderId",
            "archivedDate",
            "deletedDate",
            "revisionDate",
            "creationDate",
            "key",
        ] {
            match &value {
                Some(value) => {
                    cipher[name] = value.clone();
                }
                None => {
                    cipher.as_object_mut().unwrap().remove(name);
                }
            }
        }
        let item = decrypt_item(&cipher, &key).unwrap();
        assert!(item.folder_id.is_none());
        assert!(item.revision_date.is_none());
        assert!(item.creation_date.is_none());
        assert!(item.wrapped_key.is_none());
        assert!(!item.in_trash && !item.archived);
    }
}

#[test]
fn malformed_attachment_and_collection_metadata_is_not_discarded() {
    let key = SymKey::generate();
    let mut cipher = full_cipher(&key);
    cipher["attachments"] = json!([{
        "id": "attachment-1",
        "fileName": key.encrypt_str("synthetic.txt").unwrap(),
        "size": 1,
        "key": {"secret": "synthetic-metadata"},
    }]);
    let personal = json!({"folders": [], "ciphers": [cipher]});
    let organization = json!({"collections": [{
        "id": "collection-1",
        "organizationId": "org-1",
        "name": key.encrypt_str("synthetic collection").unwrap(),
        "externalId": ["synthetic-metadata"],
    }], "ciphers": []});
    for (sync, scope, name) in [
        (personal, Scope::Personal, "key"),
        (
            organization,
            Scope::Organization("org-1".into()),
            "externalId",
        ),
    ] {
        let Err(error) = read_vault(&sync, &scope, &key) else {
            panic!("malformed {name} was discarded");
        };
        let message = format!("{error:#}");
        assert!(
            message.contains(name),
            "the invalid field was not identified"
        );
        assert!(
            !message.contains("synthetic-metadata"),
            "metadata was exposed"
        );
    }
}

#[test]
fn known_encrypted_slots_accept_ciphertext_and_absent_values() {
    let key = SymKey::generate();
    let cipher = full_cipher(&key);
    let item = decrypt_item(&cipher, &key).unwrap();
    assert_eq!(item.name(), "2.AAAA");
    assert_eq!(
        item.revision_date.as_deref(),
        Some("2026-01-02T03:04:05.000000Z")
    );
    assert_eq!(
        item.content["login"].as_map().unwrap()["passwordRevisionDate"],
        Node::Text("2026-03-04T05:06:07.000Z".into())
    );
    assert_eq!(
        item.content["futureItemType"].as_map().unwrap()["version"],
        Node::Text("2.AAAA".into())
    );

    for (pointer, value) in [
        ("/notes", Value::Null),
        ("/login/password", Value::Null),
        ("/login/totp", json!("")),
        ("/login/uris/0/uriChecksum", Value::Null),
        ("/fields/0/value", json!("")),
        ("/passwordHistory/0/password", Value::Null),
        ("/card", Value::Null),
        ("/passwordHistory", Value::Null),
        ("/login/uris", json!([])),
    ] {
        let mut cipher = full_cipher(&key);
        *cipher.pointer_mut(pointer).unwrap() = value;
        decrypt_item(&cipher, &key).unwrap_or_else(|error| panic!("{pointer}: {error:#}"));
    }
    let mut missing = full_cipher(&key);
    let object = missing.as_object_mut().unwrap();
    for name in ["notes", "login", "fields", "passwordHistory"] {
        object.remove(name);
    }
    decrypt_item(&missing, &key).unwrap();
}

#[test]
fn a_known_encrypted_slot_holds_ciphertext_or_is_an_error() {
    let key = SymKey::generate();
    for pointer in [
        "/name",
        "/notes",
        "/login/password",
        "/login/totp",
        "/login/uris/0/uri",
        "/login/fido2Credentials/0/keyValue",
        "/fields/0/name",
        "/fields/1/value",
        "/passwordHistory/0/password",
        "/card/number",
        "/identity/ssn",
        "/sshKey/privateKey",
        "/bankAccount/swiftCode",
        "/driversLicense/licenseNumber",
        "/passport/expirationDate",
    ] {
        for value in [json!("2.AAAA"), json!("hunter2"), json!(42)] {
            let mut cipher = full_cipher(&key);
            *cipher.pointer_mut(pointer).unwrap() = value.clone();
            let Err(error) = decrypt_item(&cipher, &key) else {
                panic!("{pointer} = {value} was read as plain content");
            };
            let message = format!("{error:#}");
            let (field, rest) = pointer[1..].split_once('/').unwrap_or((&pointer[1..], ""));
            assert!(message.contains(&format!("field {field}")), "{message}");
            if !rest.is_empty() {
                assert!(message.contains(&format!(" at /{rest}")), "{message}");
            }
            assert!(message.contains("unsupported format"), "{message}");
            assert!(!message.contains("AAAA") && !message.contains("hunter2"));
        }
    }
}

#[test]
fn an_item_stored_as_an_encrypted_data_blob_is_refused() {
    let key = SymKey::generate();
    let blob = key.encrypt_str(r#"{"name":"GitHub"}"#).unwrap();
    for cipher in [
        json!({"id": "item-1", "type": 1, "data": blob}),
        json!({"id": "item-1", "type": 1, "name": key.encrypt_str("n").unwrap(), "data": blob}),
    ] {
        let Err(error) = decrypt_item(&cipher, &key) else {
            panic!("an encrypted data blob was dropped");
        };
        let message = format!("{error:#}");
        assert!(message.contains("data"), "{message}");
        assert!(message.contains("not supported"), "{message}");
        assert!(!message.contains(&blob[2..12]), "{message}");
    }
}

#[test]
fn the_legacy_data_duplicate_is_read_as_either_server_sends_it() {
    let key = SymKey::generate();
    let name = key.encrypt_str("GitHub").unwrap();
    // Bitwarden's server sends the duplicate as a JSON string.
    let legacy = json!({"Fields": null, "Name": name, "Type": 1});
    for data in [Value::Null, legacy.clone(), json!(legacy.to_string())] {
        let mut cipher = full_cipher(&key);
        cipher["data"] = data;
        assert_eq!(decrypt_item(&cipher, &key).unwrap().name(), "2.AAAA");
    }
}

#[test]
fn an_item_type_block_that_is_not_an_object_is_an_error() {
    let key = SymKey::generate();
    let enc = key.encrypt_str("x").unwrap();
    for block in [
        "login",
        "secureNote",
        "card",
        "identity",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
    ] {
        for value in [
            json!("plain"),
            json!(enc),
            json!([enc]),
            json!(5),
            json!(true),
        ] {
            let mut cipher = full_cipher(&key);
            cipher[block] = value.clone();
            let Err(error) = decrypt_item(&cipher, &key) else {
                panic!("{block} = {value} was left out of the item");
            };
            let message = format!("{error:#}");
            assert!(message.contains(&format!("field {block}")), "{message}");
            assert!(!message.contains("plain") && !message.contains(&enc[2..12]));
        }
        for value in [Value::Null, json!(""), json!([])] {
            let mut cipher = full_cipher(&key);
            cipher[block] = value;
            decrypt_item(&cipher, &key).unwrap_or_else(|error| panic!("{block}: {error:#}"));
        }
    }
}

#[test]
fn item_lists_of_the_wrong_shape_are_errors_not_empty() {
    let key = SymKey::generate();
    let field = json!({"name": "2.AAAA", "value": "sentinel"});
    for (pointer, value) in [
        ("/fields", field.clone()),
        ("/fields", json!("sentinel")),
        ("/fields", json!(["sentinel"])),
        ("/fields", json!([field, 5])),
        ("/passwordHistory", json!({"password": "sentinel"})),
        ("/passwordHistory", json!([["sentinel"]])),
        ("/login/uris", json!({"uri": "sentinel"})),
        ("/login/uris", json!(["sentinel"])),
        ("/login/fido2Credentials", json!("sentinel")),
        ("/login/fido2Credentials", json!([true])),
    ] {
        let mut cipher = full_cipher(&key);
        *cipher.pointer_mut(pointer).unwrap() = value.clone();
        let Err(error) = decrypt_item(&cipher, &key) else {
            panic!("{pointer} = {value} was read as an item list");
        };
        let message = format!("{error:#}");
        assert!(message.contains(&pointer[1..]), "{message}");
        assert!(!message.contains("sentinel") && !message.contains("AAAA"));
    }
    for pointer in [
        "/fields",
        "/passwordHistory",
        "/login/uris",
        "/login/fido2Credentials",
    ] {
        for value in [Value::Null, json!([])] {
            let mut cipher = full_cipher(&key);
            *cipher.pointer_mut(pointer).unwrap() = value;
            decrypt_item(&cipher, &key).unwrap_or_else(|error| panic!("{pointer}: {error:#}"));
        }
    }
}

#[test]
fn malformed_attachment_and_collection_lists_are_errors_not_empty() {
    let key = SymKey::generate();
    for (name, value) in [
        ("attachments", json!({})),
        ("attachments", json!("att-1")),
        ("collectionIds", json!("c1")),
        ("collectionIds", json!([1])),
        ("collectionIds", json!(["c1", null])),
    ] {
        let mut cipher = full_cipher(&key);
        cipher[name] = value.clone();
        let Err(error) = decrypt_item(&cipher, &key) else {
            panic!("{name} = {value} was read as a list");
        };
        assert!(format!("{error:#}").contains(name), "{error:#}");
    }
    for (name, value) in [
        ("attachments", Value::Null),
        ("attachments", json!([])),
        ("collectionIds", Value::Null),
        ("collectionIds", json!(["c1"])),
    ] {
        let mut cipher = full_cipher(&key);
        cipher[name] = value;
        decrypt_item(&cipher, &key).unwrap();
    }
}

#[test]
fn malformed_ownership_is_an_error_not_another_scope() {
    let key = SymKey::generate();
    let org = Scope::Organization("org-1".into());
    let sync = |cipher_owner: Value, collection_owner: Value| {
        let mut cipher = full_cipher(&key);
        cipher["organizationId"] = cipher_owner;
        json!({
            "folders": [],
            "collections": [{
                "id": "c1",
                "organizationId": collection_owner,
                "name": key.encrypt_str("Shared").unwrap(),
            }],
            "ciphers": [cipher],
        })
    };
    let personal = read_vault(&sync(Value::Null, json!("org-1")), &Scope::Personal, &key);
    assert_eq!(personal.unwrap().items.len(), 1);
    let shared = read_vault(&sync(json!("org-1"), json!("org-1")), &org, &key).unwrap();
    assert_eq!((shared.items.len(), shared.collections.len()), (1, 1));
    let other = read_vault(&sync(json!("org-2"), json!("org-2")), &org, &key).unwrap();
    assert_eq!((other.items.len(), other.collections.len()), (0, 0));

    for malformed in [
        json!(7),
        json!({"id": "org-1"}),
        json!(["org-1"]),
        json!(""),
    ] {
        for scope in [&Scope::Personal, &org] {
            let item = read_vault(&sync(malformed.clone(), json!("org-1")), scope, &key);
            assert!(item.is_err(), "item owner {malformed} in {scope:?}");
        }
        let collection = read_vault(&sync(json!("org-1"), malformed.clone()), &org, &key);
        assert!(collection.is_err(), "collection owner {malformed}");
    }
}

#[test]
fn an_item_with_its_own_key_is_decrypted_with_that_key() {
    let user_key = SymKey::generate();
    let item_key = SymKey::generate();
    let cipher = json!({
        "id": "item-1",
        "type": 2,
        "name": item_key.encrypt_str("Note").unwrap(),
        "key": user_key.wrap_key(&item_key).unwrap(),
        "attachments": [{"id": "a", "fileName": item_key.encrypt_str("f").unwrap(), "size": 1}],
    });
    let item = decrypt_item(&cipher, &user_key).unwrap();
    assert_eq!(item.name(), "Note");
    assert_eq!(item.attachments[0].file_name, "f");
    assert!(item.wrapped_key.is_some());
    assert!(decrypt_item(&cipher, &SymKey::generate()).is_err());
}
