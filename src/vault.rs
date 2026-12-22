//! A decrypted view of one account's vault, and the operations that change it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{StreamExt, TryStreamExt, stream};
use reqwest::Method;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    api::{self, ApiCredentials, ServerUrls, Session},
    crypto::{KdfParams, MasterSecret, SymKey},
    node::Node,
    text::count,
};

/// Item fields that identify or describe an item on one particular server.
/// They are tracked as typed fields on [`Item`], never as content.
const META_KEYS: &[&str] = &[
    "id",
    "object",
    "organizationId",
    "folderId",
    "collectionIds",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "archivedDate",
    "key",
    "attachments",
    "attachments2",
    // A legacy duplicate of the content, as an object or as a string that
    // holds one. Any other string is an item this tool cannot read.
    "data",
    "edit",
    "viewPassword",
    "permissions",
    "organizationUseTotp",
    "encryptedFor",
    "lastKnownRevisionDate",
];

/// Scalar content every item type has. Type-specific data lives in objects
/// such as `login` or `card`, which are all treated as content.
const SCALAR_CONTENT_KEYS: &[&str] = &["type", "name", "notes", "favorite", "reprompt"];
const LIST_CONTENT_KEYS: &[&str] = &["fields", "passwordHistory"];

/// Content that is encrypted at rest. A string there is ciphertext or an
/// error, whatever it looks like. `*` stands for any key, or, followed by
/// more parts, any entry of a list of objects. Other content strings are told
/// apart by their shape.
const ENCRYPTED_SLOTS: &[&str] = &[
    "name",
    "notes",
    "login/username",
    "login/password",
    "login/totp",
    "login/uri",
    "login/uris/*/uri",
    "login/uris/*/uriChecksum",
    "login/fido2Credentials/*/credentialId",
    "login/fido2Credentials/*/keyType",
    "login/fido2Credentials/*/keyAlgorithm",
    "login/fido2Credentials/*/keyCurve",
    "login/fido2Credentials/*/keyValue",
    "login/fido2Credentials/*/rpId",
    "login/fido2Credentials/*/rpName",
    "login/fido2Credentials/*/userHandle",
    "login/fido2Credentials/*/userName",
    "login/fido2Credentials/*/userDisplayName",
    "login/fido2Credentials/*/counter",
    "login/fido2Credentials/*/discoverable",
    "fields/*/name",
    "fields/*/value",
    "passwordHistory/*/password",
    // These item types hold nothing but encrypted strings.
    "card/*",
    "identity/*",
    "sshKey/*",
    "bankAccount/*",
    "driversLicense/*",
    "passport/*",
];

/// The largest batch the Bitwarden server accepts for bulk item operations.
const BULK_LIMIT: usize = 500;

/// How many item writes run at once.
pub const WRITES_AT_ONCE: usize = 4;

/// Up to this many new items are created one by one, which avoids the
/// extra sync an import needs.
const SINGLE_CREATE_LIMIT: usize = 10;

/// Bank account, driver's licence and passport.
const FLAGGED_ITEM_TYPES: [u64; 3] = [6, 7, 8];

/// Which part of an account a run works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The individual vault: every item that belongs to no organization.
    Personal,
    /// One organization's vault, as far as this account can see it.
    Organization(String),
}

impl Scope {
    pub fn organization_id(&self) -> Option<&str> {
        match self {
            Self::Personal => None,
            Self::Organization(id) => Some(id),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    pub id: String,
    pub name: String,
    /// SHA-256 of the encrypted server name. Reencrypting a name changes
    /// this value even when its plaintext stays the same.
    pub(crate) stamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Collection {
    pub id: String,
    pub name: String,
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attachment {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    /// The attachment's own key, wrapped with the item's key. Attachments
    /// from very old clients have none and use the item's key directly.
    pub(crate) wrapped_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub in_trash: bool,
    pub archived: bool,
    /// When the item was archived, as the server reports it.
    pub archived_date: Option<String>,
    pub content: BTreeMap<String, Node>,
    pub attachments: Vec<Attachment>,
    /// The item's own key as stored on the server, when it has one.
    pub(crate) wrapped_key: Option<String>,
}

impl Item {
    pub fn item_type(&self) -> Option<u64> {
        match self.content.get("type") {
            Some(Node::Number(number)) => number.as_u64(),
            _ => None,
        }
    }

    pub fn name(&self) -> &str {
        self.content
            .get("name")
            .and_then(Node::as_str)
            .unwrap_or("")
    }

    pub fn fields(&self) -> &[Node] {
        self.content
            .get("fields")
            .and_then(Node::as_list)
            .unwrap_or(&[])
    }
}

/// What to write when creating or replacing an item.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    pub content: BTreeMap<String, Node>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Vault {
    pub folders: Vec<Folder>,
    pub collections: Vec<Collection>,
    pub items: Vec<Item>,
    /// Personal folders that organization items are in. Folders belong to
    /// the account, so a personal run has to see what else uses them.
    pub folders_used_elsewhere: BTreeSet<String>,
}

/// A vault read with matching item visibility observations before and after it.
pub struct VaultRead {
    vault: Vault,
    traits: ServerTraits,
}

impl VaultRead {
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn traits(&self) -> &ServerTraits {
        &self.traits
    }
}

struct Keys {
    user: SymKey,
    organizations: HashMap<String, SymKey>,
}

/// Membership ids by organization id.
type Memberships = HashMap<String, String>;

/// An organization the account is a confirmed member of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    pub id: String,
    pub name: String,
}

/// One unlocked account on one server.
pub struct Account {
    session: Session,
    keys: Keys,
    memberships: Memberships,
    pub user_id: String,
    pub organizations: Vec<Organization>,
    /// Whether the account may upload attachments to its individual vault.
    /// Bitwarden requires a premium subscription; Vaultwarden reports every
    /// account as premium.
    pub premium: bool,
}

impl Account {
    pub async fn open(
        http: reqwest::Client,
        urls: ServerUrls,
        credentials: ApiCredentials,
        master_password: &str,
    ) -> Result<Self> {
        let session = Session::login(http.clone(), urls.clone(), credentials).await?;
        let profile = session.get("/accounts/profile").await?;
        let text = |name: &str| {
            profile
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow!("the account profile has no {name}"))
        };
        let user_id = text("id")?;
        let email = text("email")?;
        let flag = |name: &str| profile.get(name).and_then(Value::as_bool);
        let premium =
            flag("premium").unwrap_or(true) || flag("premiumFromOrganization") == Some(true);

        let kdf = match session.login_kdf {
            Some(kdf) => Some(kdf),
            None => api::prelogin(&http, &urls, &email).await?,
        };
        let (kind, iterations, memory, parallelism) =
            kdf.ok_or_else(|| anyhow!("the server did not report key derivation settings"))?;
        let kdf = KdfParams::from_server(kind, iterations, memory, parallelism)?;

        // Key derivation is deliberately expensive; keep it off the async workers.
        let password = master_password.to_string();
        let salt = email;
        let master =
            tokio::task::spawn_blocking(move || MasterSecret::derive(&password, &salt, &kdf))
                .await
                .context("key derivation task failed")??;
        let user = master.unlock_user_key(&text("key")?)?;

        let mut keys = HashMap::new();
        let mut organizations = Vec::new();
        let mut member_ids = Memberships::new();
        let memberships = profile.get("organizations").and_then(Value::as_array);
        if memberships.is_some_and(|list| !list.is_empty()) {
            let private = user.unwrap_private_key(&text("privateKey")?)?;
            for membership in memberships.into_iter().flatten() {
                let (Some(id), Some(key)) = (
                    membership.get("id").and_then(Value::as_str),
                    membership.get("key").and_then(Value::as_str),
                ) else {
                    continue;
                };
                keys.insert(id.to_string(), private.unwrap_shared_key(key)?);
                let name = membership.get("name").and_then(Value::as_str);
                organizations.push(Organization {
                    id: id.to_string(),
                    name: name.unwrap_or(id).to_string(),
                });
                if let Some(member) = membership.get("organizationUserId").and_then(Value::as_str) {
                    member_ids.insert(id.to_string(), member.to_string());
                }
            }
        }

        Ok(Self {
            session,
            keys: Keys {
                user,
                organizations: keys,
            },
            memberships: member_ids,
            user_id,
            organizations,
            premium,
        })
    }

    pub fn api_url(&self) -> &str {
        self.session.api_url()
    }

    fn scope_key(&self, scope: &Scope) -> Result<&SymKey> {
        match scope {
            Scope::Personal => Ok(&self.keys.user),
            Scope::Organization(id) => self.keys.organizations.get(id).ok_or_else(|| {
                anyhow!("this account is not a confirmed member of organization {id}")
            }),
        }
    }

    /// The key an existing item's content is encrypted with.
    fn item_key(&self, scope: &Scope, item: &Item) -> Result<ItemKey<'_>> {
        let scope_key = self.scope_key(scope)?;
        Ok(match &item.wrapped_key {
            Some(wrapped) => ItemKey::Own(scope_key.unwrap_key(wrapped)?),
            None => ItemKey::Scope(scope_key),
        })
    }

    /// Downloads and decrypts everything in `scope`.
    pub async fn load(&self, scope: &Scope) -> Result<Vault> {
        let sync = self.session.get("/sync?excludeDomains=true").await?;
        let scope_key = self.scope_key(scope)?;
        if let Scope::Organization(org) = scope {
            let list = |name: &str| sync_list(&sync, name);
            self.check_organization_visible(org, list("collections")?, list("ciphers")?)
                .await?;
        }
        read_vault(&sync, scope, scope_key)
    }

    /// Reads a vault for backup or planning, retaining its visibility evidence.
    pub async fn load_with_traits(&self, scope: &Scope) -> Result<VaultRead> {
        let traits = self
            .server_traits()
            .await
            .context("reading the server's settings before the vault")?;
        let vault = self.load(scope).await?;
        let after = self
            .server_traits()
            .await
            .context("reading the server's settings after the vault")?;
        if traits.hidden_item_types != after.hidden_item_types {
            bail!(
                "the server's item visibility changed while reading the vault. Run again \
                 when its settings are stable"
            );
        }
        Ok(VaultRead { vault, traits })
    }

    pub async fn create_folder(&self, name: &str) -> Result<Folder> {
        let body = json!({ "name": self.keys.user.encrypt_str(name)? });
        let created = self
            .session
            .send_once(Method::POST, "/folders", Some(&body))
            .await?;
        Ok(Folder {
            id: required_str(&created, "id", "created folder")?,
            name: name.to_string(),
            stamp: optional_str(&created, "name")?
                .as_deref()
                .map(encrypted_name_hash),
        })
    }

    /// Deletes a folder. Returns false if it was already gone. Not retried
    /// once the request may have arrived: a folder has no revision, so a
    /// repeat could delete one that was meanwhile changed.
    pub async fn delete_folder(&self, id: &str) -> Result<bool> {
        match (self.session)
            .send_once(Method::DELETE, &format!("/folders/{id}"), None)
            .await
        {
            Ok(_) => Ok(true),
            Err(error) if error.status() == Some(reqwest::StatusCode::NOT_FOUND) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Reads the personal vault for folder cleanup. Requires an explicitly empty
    /// organization list, no known hidden item types, unique folder IDs, and
    /// well-formed folder references.
    pub(crate) async fn load_folder_contents(&self) -> Result<Vault> {
        let (profile, config, sync) = tokio::try_join!(
            self.session.get("/accounts/profile"),
            self.session.get("/config"),
            self.session.get("/sync?excludeDomains=true"),
        )?;
        check_folder_contents(&profile, &server_traits(&config), &sync)?;
        read_vault(&sync, &Scope::Personal, &self.keys.user)
    }

    pub async fn create_collection(
        &self,
        org: &str,
        name: &str,
        external_id: Option<&str>,
    ) -> Result<Collection> {
        let key = self.scope_key(&Scope::Organization(org.to_string()))?;
        // Bitwarden's server shows owners only the collections they are
        // assigned to, so the creating account assigns itself, as Bitwarden's
        // clients do. Vaultwarden shows owners every collection either way.
        let users = match self.memberships.get(org) {
            Some(member) => json!([{
                "id": member,
                "readOnly": false,
                "hidePasswords": false,
                "manage": true,
            }]),
            None => json!([]),
        };
        let body = json!({
            "name": key.encrypt_str(name)?,
            "externalId": external_id,
            "groups": [],
            "users": users,
        });
        let path = format!("/organizations/{org}/collections");
        let created = self
            .session
            .send_once(Method::POST, &path, Some(&body))
            .await?;
        Ok(Collection {
            id: required_str(&created, "id", "created collection")?,
            name: name.to_string(),
            external_id: external_id.map(str::to_string),
        })
    }

    pub async fn delete_collection(&self, org: &str, id: &str) -> Result<()> {
        self.delete(&format!("/organizations/{org}/collections/{id}"))
            .await
    }

    pub async fn create_item(&self, scope: &Scope, draft: &Draft) -> Result<Item> {
        let key = self.scope_key(scope)?;
        let cipher = self.cipher_body(scope, draft, key, None)?;
        let created = match scope {
            Scope::Personal => {
                self.session
                    .send_once(Method::POST, "/ciphers", Some(&cipher))
                    .await?
            }
            Scope::Organization(_) => {
                let body = json!({ "cipher": cipher, "collectionIds": draft.collection_ids });
                self.session
                    .send_once(Method::POST, "/ciphers/create", Some(&body))
                    .await?
            }
        };
        let mut item = decrypt_item(&created, key).context("reading the created item")?;
        if item.collection_ids.is_empty() {
            item.collection_ids = draft.collection_ids.clone();
        }
        Ok(item)
    }

    /// Creates items, returned in the order of `drafts`. In an individual
    /// vault, more than a few items are imported in bulk: Bitwarden's cloud
    /// accepts only about 60 single creations a minute. `folder_names` maps
    /// the drafts' folder ids to names, which an import must repeat.
    pub async fn create_items(
        &self,
        scope: &Scope,
        drafts: &[Draft],
        folder_names: &HashMap<String, String>,
        created: &(dyn Fn(usize) + Sync),
    ) -> Result<Vec<Item>> {
        if *scope != Scope::Personal || drafts.len() <= SINGLE_CREATE_LIMIT {
            return stream::iter(drafts.iter().map(|draft| self.create_item(scope, draft)))
                .buffered(WRITES_AT_ONCE)
                .inspect_ok(|_| created(1))
                .try_collect()
                .await;
        }
        let key = &self.keys.user;
        let mut sent_names = Vec::with_capacity(drafts.len());
        for chunk in drafts.chunks(BULK_LIMIT) {
            let mut ciphers = Vec::with_capacity(chunk.len());
            let mut folders: Vec<Value> = Vec::new();
            let mut folder_positions: HashMap<&str, usize> = HashMap::new();
            let mut relationships = Vec::new();
            for (index, draft) in chunk.iter().enumerate() {
                let cipher = self.cipher_body(scope, draft, key, None)?;
                sent_names.push(required_str(&cipher, "name", "item to import")?);
                ciphers.push(cipher);
                let Some(folder) = draft.folder_id.as_deref() else {
                    continue;
                };
                let position = match folder_positions.get(folder) {
                    Some(&position) => position,
                    None => {
                        let name = folder_names
                            .get(folder)
                            .ok_or_else(|| anyhow!("no name for folder {folder}"))?;
                        // An existing folder id is kept; the name is required
                        // all the same.
                        folders.push(json!({ "id": folder, "name": key.encrypt_str(name)? }));
                        folder_positions.insert(folder, folders.len() - 1);
                        folders.len() - 1
                    }
                };
                relationships.push(json!({ "key": index, "value": position }));
            }
            let body = json!({
                "ciphers": ciphers,
                "folders": folders,
                "folderRelationships": relationships,
            });
            self.session
                .send_once(Method::POST, "/ciphers/import", Some(&body))
                .await?;
            created(chunk.len());
        }

        // An import does not report the new ids. Every encryption is
        // randomised and servers store ciphertext as sent, so each new item
        // is found by its encrypted name.
        let sync = self.session.get("/sync?excludeDomains=true").await?;
        let by_name: HashMap<&str, &Value> = sync
            .get("ciphers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|cipher| cipher.get("organizationId").is_none_or(Value::is_null))
            .filter_map(|cipher| Some((cipher.get("name")?.as_str()?, cipher)))
            .collect();
        sent_names
            .iter()
            .map(|name| {
                let cipher = by_name.get(name.as_str()).ok_or_else(|| {
                    anyhow!("an imported item is missing from the vault after the import")
                })?;
                decrypt_item(cipher, key).context("reading an imported item")
            })
            .collect()
    }

    /// Reads one item as the server now holds it. Collections are left
    /// empty: not every server reports them here.
    pub async fn get_item(&self, scope: &Scope, id: &str) -> Result<Item> {
        let scope_key = self.scope_key(scope)?;
        let cipher = self.session.get(&format!("/ciphers/{id}")).await?;
        decrypt_item(&cipher, scope_key).context("reading the item")
    }

    /// Replaces the content of `existing`, sending its last known revision.
    /// The server's revision check does not catch every intervening edit.
    pub async fn update_item(&self, scope: &Scope, existing: &Item, draft: &Draft) -> Result<Item> {
        let scope_key = self.scope_key(scope)?;
        let item_key = self.item_key(scope, existing)?;
        let mut cipher = self.cipher_body(
            scope,
            draft,
            item_key.get(),
            existing.wrapped_key.as_deref(),
        )?;
        cipher["lastKnownRevisionDate"] = json!(existing.revision_date);
        // A replacement that leaves this out un-archives the item.
        cipher["archivedDate"] = json!(existing.archived_date);
        let path = format!("/ciphers/{}", existing.id);
        let updated = self
            .session
            .send_idempotent(Method::PUT, &path, Some(&cipher))
            .await?;
        if scope.organization_id().is_some()
            && sorted(&existing.collection_ids) != sorted(&draft.collection_ids)
        {
            let body = json!({ "collectionIds": draft.collection_ids });
            let path = format!("/ciphers/{}/collections", existing.id);
            self.session
                .send_idempotent(Method::PUT, &path, Some(&body))
                .await?;
        }
        if existing.archived {
            // Bitwarden's server on Postgres, MySQL or SQLite answers with the
            // archive date it was sent but stores the item unarchived. Its
            // archive endpoint rejects items that are still archived, so the
            // stored state is read back first.
            let stored = self.session.get(&path).await?;
            if optional_str(&stored, "archivedDate")?.is_none() {
                self.set_archived(std::slice::from_ref(&existing.id), true)
                    .await?;
            }
        }
        let mut item = decrypt_item(&updated, scope_key).context("reading the updated item")?;
        item.collection_ids = draft.collection_ids.clone();
        Ok(item)
    }

    fn cipher_body(
        &self,
        scope: &Scope,
        draft: &Draft,
        key: &SymKey,
        wrapped_key: Option<&str>,
    ) -> Result<Value> {
        let mut body = Map::new();
        for (name, node) in &draft.content {
            if !is_content_key(name, node) {
                bail!("draft contains a non-content field: {name}");
            }
            body.insert(name.clone(), node.encrypt(key)?);
        }
        body.insert("folderId".into(), json!(draft.folder_id));
        body.insert("organizationId".into(), json!(scope.organization_id()));
        body.insert("key".into(), json!(wrapped_key));
        body.insert("encryptedFor".into(), json!(self.user_id));
        Ok(Value::Object(body))
    }

    /// Permanently deletes items, bypassing the trash.
    pub async fn delete_items(&self, ids: &[String]) -> Result<()> {
        for chunk in ids.chunks(BULK_LIMIT) {
            let body = json!({ "ids": chunk });
            self.session
                .send_idempotent(Method::DELETE, "/ciphers", Some(&body))
                .await?;
        }
        Ok(())
    }

    /// Moves items to the trash, as a user deleting them in a client does.
    pub async fn trash_items(&self, ids: &[String]) -> Result<()> {
        for chunk in ids.chunks(BULK_LIMIT) {
            let body = json!({ "ids": chunk });
            self.session
                .send_idempotent(Method::PUT, "/ciphers/delete", Some(&body))
                .await?;
        }
        Ok(())
    }

    async fn check_organization_visible(
        &self,
        org: &str,
        synced_collections: &[Value],
        synced_items: &[Value],
    ) -> Result<()> {
        let collections_path = format!("/organizations/{org}/collections");
        // Bitwarden otherwise omits items in members' default collections.
        let items_path =
            format!("/ciphers/organization-details?organizationId={org}&includeMemberItems=true");
        let (collections, items) = tokio::join!(
            self.session.get(&collections_path),
            self.session.get(&items_path),
        );
        check_organization_visible(
            org,
            collections.map_err(Into::into),
            items.map_err(Into::into),
            synced_collections,
            synced_items,
        )
    }

    /// What the server accepts and shows, as far as mirroring depends on it.
    pub async fn server_traits(&self) -> Result<ServerTraits> {
        Ok(server_traits(&self.session.get("/config").await?))
    }

    pub async fn set_archived(&self, ids: &[String], archived: bool) -> Result<()> {
        let path = if archived {
            "/ciphers/archive"
        } else {
            "/ciphers/unarchive"
        };
        for chunk in ids.chunks(BULK_LIMIT) {
            let body = json!({ "ids": chunk });
            self.session
                .send_idempotent(Method::PUT, path, Some(&body))
                .await?;
        }
        Ok(())
    }

    pub async fn download_attachment(
        &self,
        scope: &Scope,
        item: &Item,
        attachment: &Attachment,
    ) -> Result<Vec<u8>> {
        let path = format!("/ciphers/{}/attachment/{}", item.id, attachment.id);
        let details = self.session.get(&path).await?;
        let url = required_str(&details, "url", "attachment")?;
        let blob = self.session.download(&url).await?;
        let item_key = self.item_key(scope, item)?;
        let data = match &attachment.wrapped_key {
            Some(wrapped) => item_key.get().unwrap_key(wrapped)?.decrypt_blob(&blob)?,
            None => item_key.get().decrypt_blob(&blob)?,
        };
        Ok(data)
    }

    /// Adds a file to `item` and returns the new attachment's id. When the
    /// upload fails, the attachment the server registered for it is deleted
    /// again: left without a file, it would stop every later backup.
    pub async fn upload_attachment(
        &self,
        scope: &Scope,
        item: &Item,
        file_name: &str,
        data: &[u8],
    ) -> Result<String> {
        let item_key = self.item_key(scope, item)?;
        let attachment_key = SymKey::generate();
        let blob = attachment_key.encrypt_blob(data)?;
        let encrypted_name = item_key.get().encrypt_str(file_name)?;
        let body = json!({
            "key": item_key.get().wrap_key(&attachment_key)?,
            "fileName": encrypted_name,
            "fileSize": blob.len(),
            "adminRequest": false,
        });
        let path = format!("/ciphers/{}/attachment/v2", item.id);
        let slot = self
            .session
            .send_once(Method::POST, &path, Some(&body))
            .await?;
        let attachment_id = required_str(&slot, "attachmentId", "attachment upload")?;
        let uploaded = match slot.get("fileUploadType").and_then(Value::as_u64) {
            Some(1) => {
                let url = required_str(&slot, "url", "attachment upload")?;
                self.session.upload_azure(&url, blob).await
            }
            _ => {
                let path = format!("/ciphers/{}/attachment/{attachment_id}", item.id);
                self.session
                    .upload_direct(&path, &encrypted_name, blob)
                    .await
            }
        };
        if let Err(error) = uploaded {
            let left = match self.delete_attachment(&item.id, &attachment_id).await {
                Ok(()) => "",
                Err(_) => ", which may be left without a file",
            };
            return Err(anyhow::Error::from(error).context(format!(
                "uploading attachment {attachment_id} of item {}{left}",
                item.id
            )));
        }
        Ok(attachment_id)
    }

    pub async fn delete_attachment(&self, item_id: &str, attachment_id: &str) -> Result<()> {
        self.delete(&format!("/ciphers/{item_id}/attachment/{attachment_id}"))
            .await
    }

    /// Deletes one object, treating "already gone" as success so a retried
    /// or repeated delete converges.
    async fn delete(&self, path: &str) -> Result<()> {
        match self
            .session
            .send_idempotent(Method::DELETE, path, None)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if error.status() == Some(reqwest::StatusCode::NOT_FOUND) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

enum ItemKey<'a> {
    Scope(&'a SymKey),
    Own(SymKey),
}

impl ItemKey<'_> {
    fn get(&self) -> &SymKey {
        match self {
            Self::Scope(key) => key,
            Self::Own(key) => key,
        }
    }
}

fn sorted(ids: &[String]) -> Vec<&String> {
    let mut ids: Vec<&String> = ids.iter().collect();
    ids.sort();
    ids
}

/// A list from a sync response. A missing list must not read as an empty
/// vault, which would have every mirrored item deleted.
fn sync_list<'a>(sync: &'a Value, name: &str) -> Result<&'a [Value]> {
    sync.get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| anyhow!("the server's sync response has no {name} list"))
}

/// Rejects known visibility gaps and malformed folder references before
/// parsing. A personal Vault does not preserve malformed references or
/// establish organization visibility.
fn check_folder_contents(profile: &Value, traits: &ServerTraits, sync: &Value) -> Result<()> {
    match profile.get("organizations") {
        Some(Value::Array(list)) if list.is_empty() => {}
        Some(Value::Array(_)) => {
            bail!("the account is in an organization, whose items can be in its folders unseen")
        }
        _ => bail!("the account profile does not list the account's organizations"),
    }
    if !traits.hidden_item_types.is_empty() {
        bail!("the server does not show every item type, so folders may hold items unseen");
    }
    let mut ids = HashSet::new();
    for folder in sync_list(sync, "folders")? {
        let id = required_str(folder, "id", "folder")?;
        if !ids.insert(id.clone()) {
            bail!("the server lists folder {id} more than once");
        }
    }
    for cipher in sync_list(sync, "ciphers")? {
        match cipher.get("folderId") {
            None | Some(Value::Null) => {}
            Some(Value::String(id)) if !id.is_empty() => {}
            Some(_) => bail!("an item has a malformed folderId"),
        }
    }
    Ok(())
}

/// Fails when the organization holds collections or items this account
/// cannot see. Bitwarden's server shows an owner only the collections the
/// owner is assigned to, and no item that is in no collection. Hidden items
/// would look deleted, and their copies would be deleted.
fn check_organization_visible(
    org: &str,
    all_collections: Result<Value>,
    all_items: Result<Value>,
    synced_collections: &[Value],
    synced_items: &[Value],
) -> Result<()> {
    // Only owners and admins may list everything. Without the lists, items
    // hidden from this account could not be told from deleted ones.
    let context = || {
        format!(
            "listing everything in organization {org}; the account must be an owner or admin of it"
        )
    };
    let (all_collections, all_items) = (
        all_collections.with_context(context)?,
        all_items.with_context(context)?,
    );
    // Both inventories can omit lease-gated items, even for an owner or admin.
    let check_access_rule = |collection: &Value| -> Result<()> {
        match collection.get("hasEnabledAccessRule") {
            None | Some(Value::Bool(false)) => Ok(()),
            Some(Value::Bool(true)) => bail!(
                "organization {org} has collection access rules enabled for credential leasing, \
                 so the vault cannot be read completely. Disable those rules before using \
                 this organization"
            ),
            Some(_) => bail!(
                "the server's collection in organization {org} has a malformed hasEnabledAccessRule"
            ),
        }
    };
    let hidden = |name: &str, all: &Value, synced: &[Value]| -> Result<usize> {
        let malformed =
            || anyhow!("the server's list of all {name} in organization {org} is malformed");
        let all = all
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(malformed)?;
        // Only what `read_vault` keeps is visible.
        let mut visible = HashSet::new();
        for entry in synced {
            if organization_of(entry, &format!("an entry of the synced {name}"))? == Some(org) {
                if name == "collections" {
                    check_access_rule(entry)?;
                }
                visible.extend(entry.get("id").and_then(Value::as_str));
            }
        }
        let mut hidden = 0;
        for entry in all {
            if name == "collections" {
                check_access_rule(entry)?;
            }
            let id = (entry.get("id").and_then(Value::as_str))
                .filter(|id| !id.is_empty())
                .ok_or_else(malformed)?;
            hidden += usize::from(!visible.contains(id));
        }
        Ok(hidden)
    };
    let collections = hidden("collections", &all_collections, synced_collections)?;
    let items = hidden("items", &all_items, synced_items)?;
    if collections + items > 0 {
        bail!(
            "organization {org} holds {} and {} this account cannot see; assign the account \
             to every collection with Can manage permission, and put every item in a collection",
            count(collections, "collection"),
            count(items, "item")
        );
    }
    Ok(())
}

/// Decides whether a top-level field of a server item is mirrored content.
///
/// Known scalar and list fields are content. So is every object, because that
/// is where each item type keeps its data, including types that do not exist
/// yet. Unknown scalars are left out: servers add per-account flags there.
pub fn is_content_key(name: &str, node: &Node) -> bool {
    if META_KEYS.contains(&name) {
        return false;
    }
    SCALAR_CONTENT_KEYS.contains(&name)
        || LIST_CONTENT_KEYS.contains(&name)
        || matches!(node, Node::Map(_))
}

fn required_str(value: &Value, name: &str, what: &str) -> Result<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{what} has no {name}"))
}

fn encrypted_name_hash(encrypted: &str) -> String {
    hex::encode(Sha256::digest(encrypted.as_bytes()))
}

fn optional_str(value: &Value, name: &str) -> Result<Option<String>> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => bail!("the server's {name} is not a string"),
    }
}

fn read_vault(sync: &Value, scope: &Scope, scope_key: &SymKey) -> Result<Vault> {
    let list = |name: &str| sync_list(sync, name);
    let mut vault = Vault::default();
    match scope {
        Scope::Personal => {
            for folder in list("folders")? {
                let name = required_str(folder, "name", "folder")?;
                vault.folders.push(Folder {
                    id: required_str(folder, "id", "folder")?,
                    name: (scope_key.decrypt_str(&name)).context("decrypting a folder name")?,
                    stamp: Some(encrypted_name_hash(&name)),
                });
            }
        }
        Scope::Organization(org) => {
            for collection in list("collections")? {
                if organization_of(collection, "a collection")? != Some(org) {
                    continue;
                }
                vault.collections.push(Collection {
                    id: required_str(collection, "id", "collection")?,
                    name: scope_key
                        .decrypt_str(&required_str(collection, "name", "collection")?)
                        .context("decrypting a collection name")?,
                    external_id: optional_str(collection, "externalId")?,
                });
            }
        }
    }
    for cipher in list("ciphers")? {
        let id = required_str(cipher, "id", "item")?;
        if organization_of(cipher, &format!("item {id}"))? != scope.organization_id() {
            if *scope == Scope::Personal {
                vault
                    .folders_used_elsewhere
                    .extend(optional_str(cipher, "folderId")?);
            }
            continue;
        }
        let item =
            decrypt_item(cipher, scope_key).with_context(|| format!("decrypting item {id}"))?;
        vault.items.push(item);
    }
    Ok(vault)
}

/// The organization an item or collection belongs to. Anything but an id or
/// null is an error: read as no organization, it would move the object to the
/// personal vault or out of its organization.
fn organization_of<'a>(value: &'a Value, what: &str) -> Result<Option<&'a str>> {
    match value.get("organizationId") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) if !id.is_empty() => Ok(Some(id)),
        Some(_) => bail!("{what} has a malformed organizationId"),
    }
}

fn is_encrypted_slot(field: &str, pointer: &str) -> bool {
    let at: Vec<&str> = std::iter::once(field)
        .chain(pointer.split('/').skip(1))
        .collect();
    ENCRYPTED_SLOTS.iter().any(|slot| {
        slot.split('/').count() == at.len()
            && slot
                .split('/')
                .zip(&at)
                .all(|(part, segment)| part == "*" || part == *segment)
    })
}

/// The object an item type keeps its data in, such as `login` or `card`.
/// Anything else there that holds content would be left out of the item.
fn is_type_block(name: &str) -> bool {
    // A secure note's block holds only its subtype, which is not encrypted.
    name == "secureNote"
        || ENCRYPTED_SLOTS.iter().any(|slot| {
            slot.split_once('/')
                .is_some_and(|(root, _)| root == name && !LIST_CONTENT_KEYS.contains(&root))
        })
}

/// A list at `name`, a path within an item, that may be missing or null, but
/// nothing else.
fn optional_list<'a>(cipher: &'a Value, name: &str) -> Result<&'a [Value]> {
    match cipher.pointer(&format!("/{name}")) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(list)) => Ok(list),
        Some(_) => bail!("the item's {name} is not a list"),
    }
}

fn decrypt_item(cipher: &Value, scope_key: &SymKey) -> Result<Item> {
    fn contains_secret(node: &Node) -> bool {
        match node {
            Node::Secret(_) => true,
            Node::List(nodes) => nodes.iter().any(contains_secret),
            Node::Map(nodes) => nodes.values().any(contains_secret),
            _ => false,
        }
    }

    let object = cipher
        .as_object()
        .ok_or_else(|| anyhow!("item is not an object"))?;
    // Bitwarden's server sends the legacy duplicate as a string of JSON. It can
    // also store a whole item as one encrypted string in `data`, without the
    // other content fields. Skipping that would read the item as empty.
    if let Some(Value::String(data)) = object.get("data")
        && serde_json::from_str::<Map<String, Value>>(data).is_err()
    {
        bail!("the item is stored as an encrypted data blob, a format that is not supported yet");
    }
    // Content in a list of another shape would be left out of the copy, or
    // skip the checks of its encrypted slots.
    for list in ENCRYPTED_SLOTS
        .iter()
        .filter_map(|slot| slot.split_once("/*/").map(|(list, _)| list))
    {
        if !optional_list(cipher, list)?
            .iter()
            .all(|entry| entry.is_object() || entry.is_null())
        {
            bail!("the item's {list} holds an entry that is not an object");
        }
    }
    let wrapped_key = optional_str(cipher, "key")?;
    let own_key = wrapped_key
        .as_deref()
        .map(|wrapped| scope_key.unwrap_key(wrapped))
        .transpose()
        .context("unwrapping the item key")?;
    let key = own_key.as_ref().unwrap_or(scope_key);

    let mut content = BTreeMap::new();
    for (name, value) in object {
        if META_KEYS.contains(&name.as_str()) {
            continue;
        }
        let node = Node::decrypt(value, key, &|pointer| is_encrypted_slot(name, pointer))
            .with_context(|| format!("field {name}"))?;
        if is_content_key(name, &node) {
            content.insert(name.clone(), node);
        } else if is_type_block(name) && node.normalized().is_some() {
            bail!("field {name} is not an object");
        } else if contains_secret(&node) {
            bail!("the item has encrypted content in a format that is not supported yet");
        }
    }

    let mut attachments = Vec::new();
    for attachment in optional_list(cipher, "attachments")? {
        let size = match attachment.get("size") {
            Some(Value::String(text)) => text.parse().ok(),
            Some(Value::Number(number)) => number.as_u64(),
            _ => None,
        };
        attachments.push(Attachment {
            id: required_str(attachment, "id", "attachment")?,
            file_name: key
                .decrypt_str(&required_str(attachment, "fileName", "attachment")?)
                .context("decrypting an attachment name")?,
            size: size.ok_or_else(|| anyhow!("attachment has no valid size"))?,
            wrapped_key: optional_str(attachment, "key")?,
        });
    }

    let collection_ids = optional_list(cipher, "collectionIds")?
        .iter()
        .map(|id| {
            id.as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("the item's collectionIds hold a value that is not an id"))
        })
        .collect::<Result<_>>()?;

    let archived_date = optional_str(cipher, "archivedDate")?;
    Ok(Item {
        id: required_str(cipher, "id", "item")?,
        folder_id: optional_str(cipher, "folderId")?,
        collection_ids,
        revision_date: optional_str(cipher, "revisionDate")?,
        creation_date: optional_str(cipher, "creationDate")?,
        in_trash: optional_str(cipher, "deletedDate")?.is_some(),
        archived: archived_date.is_some(),
        archived_date,
        content,
        attachments,
        wrapped_key,
    })
}

pub struct ServerTraits {
    /// Item types the server accepts but leaves out of syncs. Copies of such
    /// items would never be seen and would be created again every run.
    pub hidden_item_types: Vec<u64>,
    /// Whether an organization item must be in at least one collection.
    pub items_need_collections: bool,
    /// Whether updates preserve organization members' private metadata.
    pub organization_updates_safe: bool,
}

impl ServerTraits {
    pub fn hides(&self, item: &Item) -> bool {
        item.item_type()
            .is_some_and(|kind| self.hidden_item_types.contains(&kind))
    }
}

fn server_traits(config: &Value) -> ServerTraits {
    let vaultwarden = config.pointer("/server/name").and_then(Value::as_str) == Some("Vaultwarden");
    // Bitwarden's own server shows bank accounts, driver's licences and
    // passports only where a feature flag is on. Vaultwarden always does.
    let flagged_types_shown = config
        .pointer("/featureStates/pm-32009-new-item-types")
        .and_then(Value::as_bool)
        == Some(true);
    ServerTraits {
        hidden_item_types: if vaultwarden || flagged_types_shown {
            Vec::new()
        } else {
            FLAGGED_ITEM_TYPES.to_vec()
        },
        items_need_collections: !vaultwarden,
        organization_updates_safe: vaultwarden,
    }
}

#[cfg(test)]
pub(crate) mod tests;
