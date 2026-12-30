//! Passkeys in a Bitwarden or Vaultwarden vault, opened by `rbw`.
//!
//! rbw's own database leaves passkeys out, so the vault is read from the server's `/sync` with rbw's
//! access token. `rbw-agent` has the vault key: it decrypts and encrypts each field, and `rbw unlock`
//! asks for the master password if the vault is locked. The passkeys are kept in memory, and in
//! [`CACHE_FILE`] for when the server is down, as the server sent them: encrypted.
//!
//! The format is the one of the Bitwarden clients (`login.fido2Credentials`), so a passkey made here
//! works there and the other way round. Hence [`CredentialStorage::synced_by_vault`]: they sign with a
//! counter of 0, say that the passkey is backed up, and keep P-256 keys only, without extensions.
//!
//! A new passkey becomes a new login item, or goes into one that the user chose ([`Login`]), of which
//! nothing else is changed. Items are never deleted, or a CTAP reset would empty the vault.

use crate::storage::{CANNOT_OPEN, CredentialFilter, CredentialStorage, Entry};
use crate::util::{atomic_write_in_dir, create_secure_dir_all};

use passless_core::Error;
use soft_fido2::{CredentialBackupState, CredentialKey, CredentialRef, Extensions};
use soft_fido2_ctap::SecBytes;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use log::{debug, error, info, warn};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const CACHE_FILE: &str = "passkeys.json";
/// How long the passkeys are used before the server is asked again.
const FRESH: Duration = Duration::from_secs(10 * 60);
/// The same, for a passkey that is not among them: it may be new.
const FRESH_IF_MISSING: Duration = Duration::from_secs(30);
/// The agent does not sync for each value that stays unknown to it.
const RESYNC: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// What rbw sends. A server leaves out what it thinks an older client does not know.
const CLIENT_VERSION: &str = "2024.12.0";
const ES256: i32 = -7;

type Result<T> = std::result::Result<T, String>;

/// A passkey as the server has it, with what its fields are encrypted with.
#[derive(Clone, Serialize, Deserialize)]
struct Encrypted {
    fields: Value,
    /// The key of the item, itself encrypted. Without it, the key of the vault is used.
    item_key: Option<String>,
    organization: Option<String>,
}

/// A login item that can take a passkey, as the server has it.
struct Login {
    id: String,
    key: Value,
    name: Value,
    username: Value,
    uris: Vec<Value>,
}

struct Passkey {
    id: Vec<u8>,
    rp_id: String,
    encrypted: Encrypted,
}

pub struct RbwStorage {
    rbw: Rbw,
    dir: PathBuf,
    passkeys: Vec<Passkey>,
    /// Empty if the server did not answer: nothing could be saved.
    logins: Vec<Login>,
    /// When the passkeys were read, and whether the server answered.
    read: Option<(Instant, bool)>,
    /// The passkeys of the current iteration that are still to come.
    matches: std::vec::IntoIter<Vec<u8>>,
}

impl RbwStorage {
    /// `profile`: the `RBW_PROFILE`, empty for the one of the environment. `dir`: for the cache.
    pub fn new(profile: &str, dir: PathBuf) -> passless_core::Result<Self> {
        let rbw = Rbw::new(profile).map_err(Error::Config)?;
        info!("Using the vault of rbw, {}", rbw.config_file.display());
        create_secure_dir_all(&dir)?;
        Ok(Self {
            rbw,
            dir,
            passkeys: Vec::new(),
            logins: Vec::new(),
            read: None,
            matches: Vec::new().into_iter(),
        })
    }

    fn refresh(&mut self) -> Result<()> {
        self.rbw.unlock()?;
        let cache = self.dir.join(CACHE_FILE);
        self.logins.clear();
        let (encrypted, answered) = match self.rbw.call("GET", "/sync?excludeDomains=true", None) {
            Ok(vault) => {
                let ciphers = vault["ciphers"].as_array();
                let ciphers = ciphers.ok_or("the server sent no items")?;
                let encrypted: Vec<_> = ciphers.iter().flat_map(passkeys_of).collect();
                self.logins = ciphers.iter().filter_map(login_of).collect();
                self.save_cache(&encrypted);
                (encrypted, true)
            }
            Err(e) => {
                warn!("Using the passkeys of the last sync: {e}");
                let saved = fs::read(&cache).map_err(|_| format!("no passkeys yet: {e}"))?;
                let saved = serde_json::from_slice(&saved);
                (
                    saved.map_err(|e| format!("{}: {e}", cache.display()))?,
                    false,
                )
            }
        };
        self.passkeys = self.rbw.identify(encrypted)?;
        self.read = Some((Instant::now(), answered));
        info!("{} passkeys in the vault", self.passkeys.len());
        info!("{} other logins can take one", self.logins.len());
        Ok(())
    }

    fn save_cache(&self, encrypted: &[Encrypted]) {
        let saved = serde_json::to_vec(encrypted)
            .map_err(std::io::Error::from)
            .and_then(|bytes| atomic_write_in_dir(&self.dir, CACHE_FILE, &bytes));
        if let Err(e) = saved {
            warn!("Cannot save the passkeys for when the server is down: {e}");
        }
    }

    /// The IDs of the passkeys that `wanted` accepts, after a refresh if it is time for one.
    fn find(&mut self, wanted: impl Fn(&Passkey) -> bool) -> soft_fido2::Result<Vec<Vec<u8>>> {
        for is_missing in [false, true] {
            let due = match self.read {
                None => true,
                Some((at, _)) if !is_missing => at.elapsed() > FRESH,
                Some((at, answered)) => answered && at.elapsed() > FRESH_IF_MISSING,
            };
            if due {
                self.refresh().map_err(|e| {
                    error!("Cannot read the vault: {e}");
                    soft_fido2::Error::Other
                })?;
            }
            let found = self.passkeys.iter().filter(|passkey| wanted(passkey));
            let found: Vec<_> = found.map(|passkey| passkey.id.clone()).collect();
            if !found.is_empty() {
                return Ok(found);
            }
        }
        Ok(Vec::new())
    }

    fn open(&self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        let passkey = self.passkeys.iter().find(|passkey| passkey.id == id);
        let passkey = passkey.ok_or(soft_fido2::Error::DoesNotExist)?;
        self.rbw
            .unlock()
            .and_then(|()| self.rbw.open(passkey))
            .map_err(|e| {
                error!("Cannot open a passkey of {}: {e}", passkey.rp_id);
                CANNOT_OPEN
            })
    }

    /// Save `new` in the item `entry`, or in a new one.
    fn save(&mut self, new: &CredentialRef, entry: Option<&str>) -> Result<()> {
        if self.passkeys.iter().any(|passkey| passkey.id == new.id) {
            return Err("change it in a Bitwarden client".to_string());
        }
        if *new.alg != ES256 {
            return Err(format!(
                "a vault has no place for a key of algorithm {}",
                new.alg
            ));
        }
        self.rbw.unlock()?;
        let (sent, saved) = match entry {
            None => {
                let item = self.rbw.new_item(new)?;
                let saved = self.rbw.call("POST", "/ciphers", Some(&item))?;
                (item, saved)
            }
            Some(id) => {
                if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                    return Err("the ID of the item is no UUID".to_string());
                }
                let path = format!("/ciphers/{id}");
                let item = self.rbw.call("GET", &path, None)?;
                let item = self.rbw.with_passkey(item, new)?;
                let saved = self.rbw.call("PUT", &path, Some(&item))?;
                (item, saved)
            }
        };
        // The site waits, and the whole vault can take seconds: the answer says enough.
        let id = &sent["login"]["fido2Credentials"][0]["credentialId"];
        let mut kept = passkeys_of(&saved).into_iter();
        let kept = kept.find(|passkey| passkey.fields["credentialId"] == *id);
        if let (Some(_), Some(encrypted)) = (self.read, kept) {
            self.passkeys.push(Passkey {
                id: new.id.to_vec(),
                rp_id: new.rp_id.to_string(),
                encrypted,
            });
            self.logins.retain(|login| Some(&*login.id) != entry);
            let all: Vec<_> = self
                .passkeys
                .iter()
                .map(|it| it.encrypted.clone())
                .collect();
            self.save_cache(&all);
            self.rbw.sync_later();
            return Ok(());
        }
        self.refresh()?;
        if !self.passkeys.iter().any(|passkey| passkey.id == new.id) {
            return Err("the server did not keep the passkey".to_string());
        }
        Ok(())
    }
}

impl CredentialStorage for RbwStorage {
    fn read_first(
        &mut self,
        filter: CredentialFilter,
    ) -> soft_fido2::Result<soft_fido2::Credential> {
        self.matches = self
            .find(|passkey| match &filter {
                CredentialFilter::None => true,
                CredentialFilter::ById(id) => passkey.id == *id,
                CredentialFilter::ByRp(rp_id) => passkey.rp_id == *rp_id,
                CredentialFilter::ByHash(hash) => {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(passkey.rp_id.as_bytes()).as_slice() == hash
                }
            })?
            .into_iter();
        self.read_next()
    }

    fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
        let id = self.matches.next().ok_or(soft_fido2::Error::DoesNotExist)?;
        self.open(&id)
    }

    fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        self.find(|passkey| passkey.id == id)?;
        self.open(id)
    }

    fn write(&mut self, credential: CredentialRef) -> soft_fido2::Result<()> {
        self.write_to(credential, None)
    }

    fn entries(&mut self, rp_id: &str) -> soft_fido2::Result<Vec<Entry>> {
        // Also reads the vault if it is time for that.
        self.find(|passkey| passkey.rp_id == rp_id)?;
        self.rbw.entries_of(&self.logins, rp_id).map_err(|e| {
            error!("Cannot read the items for {rp_id}: {e}");
            soft_fido2::Error::Other
        })
    }

    fn write_to(
        &mut self,
        credential: CredentialRef,
        entry: Option<&str>,
    ) -> soft_fido2::Result<()> {
        self.save(&credential, entry).map_err(|e| {
            error!("Cannot save the passkey of {}: {e}", credential.rp_id);
            soft_fido2::Error::Other
        })
    }

    fn delete(&mut self, _id: &[u8]) -> soft_fido2::Result<()> {
        error!("Passkeys in a vault are only deleted by a Bitwarden client");
        Err(soft_fido2::Error::Other)
    }

    fn count_credentials(&self) -> usize {
        self.passkeys.len()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.read?;
        Some(self.passkeys.iter().filter(|p| p.rp_id == rp_id).count())
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        let passkeys = self.passkeys.iter();
        Some(passkeys.map(|p| (p.rp_id.clone(), p.id.clone())).collect())
    }

    fn opens_unasked(&self) -> bool {
        self.rbw.run("unlocked").is_ok()
    }

    fn synced_by_vault(&self) -> bool {
        true
    }
}

/// The passkeys of an item. An item that asks for the master password again has none for us: we cannot
/// ask for it.
fn passkeys_of(cipher: &Value) -> Vec<Encrypted> {
    let passkeys = cipher["login"]["fido2Credentials"].as_array();
    if !cipher["deletedDate"].is_null() || cipher["reprompt"].as_i64().unwrap_or(0) != 0 {
        return Vec::new();
    }
    let text = |name: &str| cipher[name].as_str().map(str::to_owned);
    let encrypted = |fields: &Value| Encrypted {
        fields: fields.clone(),
        item_key: text("key"),
        organization: text("organizationId"),
    };
    passkeys.into_iter().flatten().map(encrypted).collect()
}

/// What a changed item is sent back with. The server clears what is left out.
const SENT: &[&str] = &[
    "type",
    "folderId",
    "favorite",
    "reprompt",
    "archivedDate",
    "key",
    "name",
    "notes",
    "fields",
    "passwordHistory",
    "login",
];
/// What only the server sets, or keeps by itself, as the attachments.
const NOT_SENT: &[&str] = &[
    "object",
    "id",
    "data",
    "attachments",
    "creationDate",
    "revisionDate",
    "organizationUseTotp",
    "collectionIds",
    "edit",
    "viewPassword",
    "permissions",
];

/// `cipher`, if it can take a passkey: an own login without one, that is not in the trash and does not ask for
/// the master password again. One with a field that is not known here would lose it.
fn login_of(cipher: &Value) -> Option<Login> {
    let is_empty = |value: &Value| match value {
        Value::Null => true,
        Value::Array(values) => values.is_empty(),
        _ => false,
    };
    let is_plain = cipher["type"] == 1
        && cipher["name"].is_string()
        && cipher["reprompt"].as_i64().unwrap_or(0) == 0
        && cipher["edit"] != false
        && is_empty(&cipher["organizationId"])
        && is_empty(&cipher["deletedDate"])
        && is_empty(&cipher["login"]["fido2Credentials"]);
    if !is_plain {
        return None;
    }
    let is_known = |name: &str| SENT.contains(&name) || NOT_SENT.contains(&name);
    let mut fields = cipher.as_object()?.iter();
    if let Some((name, _)) = fields.find(|(name, value)| !is_known(name) && !is_empty(value)) {
        debug!("An item cannot take a passkey: its field '{name}' is not known");
        return None;
    }
    let login = &cipher["login"];
    let uris = login["uris"].as_array().into_iter().flatten();
    Some(Login {
        id: cipher["id"].as_str()?.to_owned(),
        key: cipher["key"].clone(),
        name: cipher["name"].clone(),
        username: login["username"].clone(),
        uris: uris.map(|uri| uri["uri"].clone()).collect(),
    })
}

/// Whether an item with this address is for the site `rp_id`: the same host, or one of the two is a part of
/// the other's domain.
fn is_for(uri: &str, rp_id: &str) -> bool {
    let address = uri.split_once("://").map_or(uri, |(_, address)| address);
    let host = address.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let (host, site) = (host.to_ascii_lowercase(), rp_id.to_ascii_lowercase());
    let is_in = |name: &str, domain: &str| {
        let sub = name.strip_suffix(domain);
        domain.contains('.') && sub.is_some_and(|sub| sub.ends_with('.'))
    };
    host == site || is_in(&host, &site) || is_in(&site, &host)
}

/// Whether an item with this name is for the site `rp_id`: it has the name of the site, as `Example (work)` for
/// `login.example.com`.
fn is_named_for(item: &str, rp_id: &str) -> bool {
    let site = rp_id.to_ascii_lowercase();
    let mut labels = site.rsplit('.').skip(1);
    // Not the `co` of `example.co.uk`.
    let label = labels.find(|label| !["ac", "co", "com", "gov", "net", "org"].contains(label));
    let is_letter = |c: char| c.is_alphanumeric();
    let item = item.to_lowercase();
    label.is_some_and(|label| {
        item.split(|c| !is_letter(c)).any(|word| word == label)
            || label.len() > 3 && item.replace(|c| !is_letter(c), "").contains(label)
    })
}

/// The files of an rbw profile, and its agent.
struct Rbw {
    profile: Option<String>,
    config_file: PathBuf,
    cache_dir: PathBuf,
    socket: PathBuf,
    http: ureq::Agent,
    /// When the agent last had to sync.
    synced: Mutex<Option<Instant>>,
}

impl Rbw {
    fn new(profile: &str) -> Result<Self> {
        let profile = Some(profile.to_owned())
            .filter(|profile| !profile.is_empty())
            .or_else(|| std::env::var("RBW_PROFILE").ok())
            .filter(|profile| !profile.is_empty());
        let folder = profile
            .as_ref()
            .map_or("rbw".into(), |p| format!("rbw-{p}"));
        let dir = |dir: Option<PathBuf>, name| match dir {
            Some(dir) => Ok(dir.join(&folder)),
            None => Err(format!("no {name}")),
        };
        let http = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            // A redirect would carry the token to another host.
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Ok(Self {
            config_file: dir(dirs::config_dir(), "configuration directory")?.join("config.json"),
            cache_dir: dir(dirs::cache_dir(), "cache directory")?,
            socket: dir(dirs::runtime_dir(), "XDG_RUNTIME_DIR")?.join("socket"),
            profile,
            http: http.into(),
            synced: Mutex::default(),
        })
    }

    /// `rbw unlock` starts the agent if needed, and asks for the master password only if it has to.
    fn unlock(&self) -> Result<()> {
        self.run("unlock")
    }

    fn command(&self, command: &str) -> Command {
        let mut rbw = Command::new("rbw");
        match &self.profile {
            Some(profile) => rbw.env("RBW_PROFILE", profile),
            None => rbw.env_remove("RBW_PROFILE"),
        };
        rbw.arg(command).stdin(Stdio::null());
        rbw
    }

    /// The agent decrypts only what it has seen in a sync, but nobody has to wait for that.
    fn sync_later(&self) {
        let mut rbw = self.command("sync");
        std::thread::spawn(move || {
            if let Err(e) = rbw.output() {
                warn!("cannot run rbw: {e}");
            }
        });
    }

    fn run(&self, command: &str) -> Result<()> {
        let output = self.command(command).output();
        let output = output.map_err(|e| format!("cannot run rbw: {e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(format!("rbw {command}: {}", reason.trim()))
    }

    /// The address of the API, and the file with the access token.
    fn server(&self) -> Result<(String, PathBuf)> {
        let config = read_json(&self.config_file)?;
        let email = config["email"].as_str().ok_or("rbw has no email")?;
        let base_url = config["base_url"].as_str();
        let api = match base_url.map(|url| url.trim_end_matches('/')) {
            None => "https://api.bitwarden.com".to_string(),
            Some(url @ ("https://api.bitwarden.com" | "https://api.bitwarden.eu")) => url.into(),
            Some(url) => format!("{url}/api"),
        };
        // As in rbw's `dirs::db_file`.
        let server = base_url.unwrap_or("default");
        let server = server
            .replace('%', "%25")
            .replace('/', "%2F")
            .replace(':', "%3A");
        Ok((api, self.cache_dir.join(format!("{server}:{email}.json"))))
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let (api, database) = self.server()?;
        let body = body.map(Value::to_string).unwrap_or_default();
        for is_retry in [false, true] {
            let token = read_json(&database)?["access_token"].take();
            let token = token.as_str().ok_or("rbw is not logged in")?;
            let request = ureq::http::Request::builder()
                .method(method)
                .uri(format!("{api}{path}"))
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .header("Bitwarden-Client-Name", "cli")
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header("Device-Type", "8")
                .body(body.as_str())
                .map_err(|e| e.to_string())?;
            let failed = |e: ureq::Error| format!("{api}: {e}");
            let mut response = self.http.run(request).map_err(failed)?;
            match response.status().as_u16() {
                200..=299 => {
                    let body = response.body_mut().with_config().limit(256 << 20);
                    let body = body.read_to_string().map_err(failed)?;
                    return serde_json::from_str(&body).map_err(|e| format!("{api}: {e}"));
                }
                // rbw gets a new token when it syncs.
                401 if !is_retry => self.run("sync")?,
                status => return Err(format!("{api}: status {status}")),
            }
        }
        Err(format!("{api}: the token is refused"))
    }

    fn ask(&self, action: Value) -> Result<Answer> {
        let failed = |e: std::io::Error| format!("rbw-agent: {e}");
        let request = json!({ "tty": null, "environment": null, "action": action });
        let request = Zeroizing::new(format!("{request}\n"));
        let mut socket = UnixStream::connect(&self.socket).map_err(failed)?;
        let limit = Some(REQUEST_TIMEOUT);
        socket.set_read_timeout(limit).map_err(failed)?;
        socket.write_all(request.as_bytes()).map_err(failed)?;
        let mut answer = Zeroizing::new(String::new());
        BufReader::new(socket)
            .read_line(&mut answer)
            .map_err(failed)?;
        match serde_json::from_str(&answer) {
            Ok(Answer::Error { error }) => Err(format!("rbw-agent: {error}")),
            Ok(answer) => Ok(answer),
            Err(_) => Err("rbw-agent: unknown answer; is this rbw-ng 1.20 or later?".to_string()),
        }
    }

    /// The named fields of a passkey. An absent one is `None`.
    fn decrypt<const N: usize>(
        &self,
        passkey: &Encrypted,
        names: [&str; N],
    ) -> Result<[Option<Zeroizing<String>>; N]> {
        let present = |name: &&str| passkey.fields[*name].is_string();
        let items = names.iter().filter(|name| present(name)).map(|name| {
            json!({
                "cipherstring": passkey.fields[*name],
                "entry_key": passkey.item_key,
                "org_id": passkey.organization,
            })
        });
        let mut plaintexts = self.decrypt_many(items.collect())?.into_iter();
        let mut fields = [const { None }; N];
        for (field, name) in fields.iter_mut().zip(&names) {
            if present(name) {
                let text = plaintexts.next().expect("one for each item");
                *field = Some(text.map_err(|e| format!("{name}: {e}"))?);
            }
        }
        Ok(fields)
    }

    /// One result for each of `items`.
    fn decrypt_many(&self, items: Vec<Value>) -> Result<Vec<Result<Zeroizing<String>>>> {
        let count = items.len();
        let action = json!({ "type": "DecryptMany", "items": items });
        let ask = || match self.ask(action.clone())? {
            Answer::DecryptMany { plaintexts } if plaintexts.len() == count => Ok(plaintexts),
            _ => Err("rbw-agent: not the answer to this question".to_string()),
        };
        let mut plaintexts = ask()?;
        // Since 1.21, the agent decrypts only what it has seen in a sync of its own.
        let is_stale =
            |it: &Plaintext| matches!(it, Plaintext::Err(e) if e.code["code"] == "stale_value");
        let mut synced = self.synced.lock().unwrap_or_else(PoisonError::into_inner);
        let is_due = synced.is_none_or(|at| at.elapsed() > RESYNC);
        if is_due && plaintexts.iter().any(is_stale) {
            self.run("sync")?;
            *synced = Some(Instant::now());
            plaintexts = ask()?;
        }
        let text = |plaintext| match plaintext {
            Plaintext::Ok(text) => Ok(Zeroizing::new(text)),
            Plaintext::Err(e) => Err(e.error),
        };
        Ok(plaintexts.into_iter().map(text).collect())
    }

    /// Those of `logins` that are for the site `rp_id`, first those with its address.
    fn entries_of(&self, logins: &[Login], rp_id: &str) -> Result<Vec<Entry>> {
        let field = |login: &Login, text: &Value| json!({ "cipherstring": text, "entry_key": login.key, "org_id": null });
        let uris = logins
            .iter()
            .flat_map(|login| login.uris.iter().map(move |uri| (login, uri)));
        let uris: Vec<_> = uris.filter(|(_, uri)| uri.is_string()).collect();
        let items = uris.iter().map(|(login, uri)| field(login, uri));
        let texts = self.decrypt_many(items.collect())?;
        let mut found: Vec<&Login> = Vec::new();
        for ((login, _), uri) in uris.iter().zip(texts) {
            let is_new = found.last().is_none_or(|last| last.id != login.id);
            if is_new && uri.is_ok_and(|uri| is_for(&uri, rp_id)) {
                found.push(login);
            }
        }
        let with_address = found.len();
        let names = logins.iter().map(|login| field(login, &login.name));
        for (login, name) in logins.iter().zip(self.decrypt_many(names.collect())?) {
            let is_new = found[..with_address].iter().all(|it| it.id != login.id);
            if is_new && name.is_ok_and(|name| is_named_for(&name, rp_id)) {
                found.push(login);
            }
        }
        let mut entries = Vec::new();
        for login in found {
            let texts = [&login.name, &login.username].into_iter();
            let texts = texts.filter(|text| text.is_string());
            let texts = self.decrypt_many(texts.map(|text| field(login, text)).collect())?;
            let mut texts = texts.into_iter().map(|text| text.unwrap_or_default());
            let mut next = || texts.next().map_or(String::new(), |text| text.to_string());
            entries.push(Entry {
                id: login.id.clone(),
                name: next(),
                user: next(),
            });
        }
        let (with_address, others) = entries.split_at_mut(with_address);
        for part in [with_address, others] {
            part.sort_by(|a, b| (&a.name, &a.user).cmp(&(&b.name, &b.user)));
        }
        Ok(entries)
    }

    /// `key` is that of an item, itself encrypted, or null.
    fn encrypt(&self, plaintext: &str, key: &Value) -> Result<Value> {
        let action = json!({
            "type": "Encrypt", "plaintext": plaintext, "entry_key": key, "org_id": null,
        });
        match self.ask(action)? {
            Answer::Encrypt { cipherstring } => Ok(cipherstring.into()),
            _ => Err("rbw-agent: not the answer to this question".to_string()),
        }
    }

    /// Decrypt what a passkey is looked up by. One that cannot be read does not hide the others.
    fn identify(&self, encrypted: Vec<Encrypted>) -> Result<Vec<Passkey>> {
        let mut passkeys = Vec::new();
        let count = encrypted.len();
        for encrypted in encrypted {
            let found = self.decrypt(&encrypted, ["credentialId", "rpId"]);
            let found = found.and_then(|[id, rp_id]| {
                let id = parse_id(&id.ok_or("no credentialId")?)?;
                Ok((id, rp_id.ok_or("no rpId")?.to_string()))
            });
            match found {
                Ok((id, rp_id)) => passkeys.push(Passkey {
                    id,
                    rp_id,
                    encrypted,
                }),
                Err(e) => warn!("Passing over a passkey: {e}"),
            }
        }
        if passkeys.is_empty() && count > 0 {
            return Err(format!("none of the {count} passkeys can be read"));
        }
        Ok(passkeys)
    }

    fn open(&self, passkey: &Passkey) -> Result<soft_fido2::Credential> {
        debug!("Opening a passkey");
        let [algorithm, curve, key, counter] = self.decrypt(
            &passkey.encrypted,
            ["keyAlgorithm", "keyCurve", "keyValue", "counter"],
        )?;
        let [rp_name, user_id, user_name, user_display_name] = self.decrypt(
            &passkey.encrypted,
            ["rpName", "userHandle", "userName", "userDisplayName"],
        )?;
        let is =
            |field: &Option<Zeroizing<String>>, text| field.as_ref().is_some_and(|f| **f == text);
        if !is(&algorithm, "ECDSA") || !is(&curve, "P-256") {
            return Err("not a P-256 key".to_string());
        }
        if !is(&counter, "0") {
            warn!(
                "{} may refuse this passkey, which counted elsewhere",
                passkey.rp_id
            );
        }
        let key = Zeroizing::new(decode(&key.ok_or("no keyValue")?)?);
        let key = p256::SecretKey::from_pkcs8_der(&key).map_err(|e| format!("the key: {e}"))?;
        let text = |field: Option<Zeroizing<String>>| field.map(|text| text.to_string());
        let created = passkey.encrypted.fields["creationDate"].as_str();
        Ok(soft_fido2::Credential {
            id: passkey.id.clone(),
            rp: soft_fido2::RelyingParty {
                id: passkey.rp_id.clone(),
                name: text(rp_name),
            },
            user: soft_fido2::User {
                id: user_id.map_or(Ok(Vec::new()), |id| decode(&id))?,
                name: text(user_name),
                display_name: text(user_display_name),
            },
            sign_count: 0,
            alg: ES256,
            key: CredentialKey::software(SecBytes::from_slice(&key.to_bytes())),
            created: created.and_then(parse_date).unwrap_or(0),
            // Even if the vault says no, as for one made as a second factor: with `false`, the answer
            // would lack the user, whom the vault knows and a sign-in without a name needs.
            discoverable: true,
            backup_state: CredentialBackupState::BackedUp,
            // As soft-fido2 makes them after a verification: not listed without one.
            extensions: Extensions {
                cred_protect: Some(2),
                ..Extensions::default()
            },
        })
    }

    /// The passkey as the clients have it, for an item with this key.
    fn seal(&self, new: &CredentialRef, item_key: &Value) -> Result<Value> {
        let key = new.key.material.to_vec();
        let key = p256::SecretKey::from_slice(&Zeroizing::new(key)).map_err(|e| e.to_string())?;
        let key = key.to_pkcs8_der().map_err(|e| e.to_string())?;
        let key = Zeroizing::new(URL_SAFE_NO_PAD.encode(key.as_bytes()));
        let encrypt = |text: &str| self.encrypt(text, item_key);
        let optional = |text: Option<&str>| text.map_or(Ok(Value::Null), encrypt);
        Ok(json!({
            "credentialId": encrypt(&format!("b64.{}", URL_SAFE_NO_PAD.encode(new.id)))?,
            "keyType": encrypt("public-key")?,
            "keyAlgorithm": encrypt("ECDSA")?,
            "keyCurve": encrypt("P-256")?,
            "keyValue": encrypt(&key)?,
            "rpId": encrypt(new.rp_id)?,
            "rpName": optional(new.rp_name)?,
            "userHandle": encrypt(&URL_SAFE_NO_PAD.encode(new.user_id))?,
            "userName": optional(new.user_name)?,
            "userDisplayName": optional(new.user_display_name)?,
            "counter": encrypt("0")?,
            "discoverable": encrypt(&new.discoverable.to_string())?,
            "creationDate": format_date(crate::storage::unix_seconds() as i64),
        }))
    }

    /// A login item with this passkey, for `POST /ciphers`.
    fn new_item(&self, new: &CredentialRef) -> Result<Value> {
        let encrypt = |text: &str| self.encrypt(text, &Value::Null);
        let name = new.rp_name.filter(|name| !name.is_empty());
        Ok(json!({
            "type": 1,
            "name": encrypt(name.unwrap_or(new.rp_id))?,
            "login": {
                "username": new.user_name.map_or(Ok(Value::Null), encrypt)?,
                "uris": [{ "uri": encrypt(&format!("https://{}", new.rp_id))? }],
                "fido2Credentials": [self.seal(new, &Value::Null)?],
            },
        }))
    }

    /// `item` as the server has it, with this passkey added, for `PUT /ciphers/ID`. The server refuses it if
    /// the item was changed since.
    fn with_passkey(&self, mut item: Value, new: &CredentialRef) -> Result<Value> {
        if login_of(&item).is_none() {
            return Err("the item cannot take a passkey any more".to_string());
        }
        let revision = item["revisionDate"].take();
        if !revision.is_string() {
            return Err("the item has no date".to_string());
        }
        let passkey = self.seal(new, &item["key"])?;
        let fields = item.as_object_mut().ok_or("not an item")?;
        fields.retain(|name, _| SENT.contains(&name.as_str()));
        fields.insert("lastKnownRevisionDate".to_string(), revision);
        let login = item["login"].as_object_mut().ok_or("not a login")?;
        // The first of `uris` again. A server would add it to them.
        if login.get("uris").is_some_and(Value::is_array) {
            login.remove("uri");
        }
        login.insert("fido2Credentials".to_string(), json!([passkey]));
        Ok(item)
    }
}

/// What `rbw-agent` answers (`protocol.rs` of rbw-ng).
#[derive(Deserialize)]
#[serde(tag = "type")]
enum Answer {
    Error { error: String },
    DecryptMany { plaintexts: Vec<Plaintext> },
    Encrypt { cipherstring: String },
}

#[derive(Deserialize)]
enum Plaintext {
    Ok(String),
    Err(DecryptError),
}

#[derive(Deserialize)]
struct DecryptError {
    error: String,
    #[serde(default)]
    code: Value,
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read(path).map(Zeroizing::new);
    let text = text.map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The clients leave the padding out, but accept it.
fn decode(text: &str) -> Result<Vec<u8>> {
    let config =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let engine = GeneralPurpose::new(&URL_SAFE, config);
    engine.decode(text).map_err(|e| format!("base64: {e}"))
}

/// A credential ID is a UUID if a Bitwarden client made it, else `b64.` and base64url.
fn parse_id(text: &str) -> Result<Vec<u8>> {
    match text.strip_prefix("b64.") {
        Some(id) => decode(id),
        None => {
            let id = hex::decode(text.replace('-', "")).map_err(|e| format!("the ID: {e}"))?;
            let is_uuid = id.len() == 16;
            is_uuid.then_some(id).ok_or("the ID is no UUID".to_string())
        }
    }
}

/// `2026-12-29T01:02:03.000Z`, from Unix seconds.
fn format_date(seconds: i64) -> String {
    let (days, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Howard Hinnant's `civil_from_days`: years that begin in March, in eras of 400 years.
    let days = days + 719_468;
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (time / 3_600, time / 60 % 60, time % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

/// The Unix seconds of such a date, which the server may give with other fractions.
fn parse_date(text: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let time = number(11..13)? * 3_600 + number(14..16)? * 60 + number(17..19)?;
    let year = if month <= 2 { year - 1 } else { year };
    let month = (month + 9) % 12;
    let days = 365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    Some((days + (153 * month + 2) / 5 + day - 1 - 719_468) * 86_400 + time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_login_takes_a_passkey() {
        let login = json!({
            "id": "0a-1", "type": 1, "name": "2.name", "key": null, "reprompt": 0, "organizationId": null,
            "deletedDate": null, "attachments": null, "card": null,
            "login": { "username": null, "uris": [{ "uri": "2.uri" }], "fido2Credentials": [] },
        });
        assert_eq!(login_of(&login).unwrap().uris, [json!("2.uri")]);
        for (field, value) in [
            ("type", json!(2)),
            ("name", json!(null)),
            ("reprompt", json!(1)),
            ("organizationId", json!("1")),
            ("deletedDate", json!("2026-01-01T00:00:00Z")),
            ("edit", json!(false)),
            ("login", json!({ "fido2Credentials": [{}] })),
            ("somethingNew", json!("it would be lost")),
        ] {
            let mut other = login.clone();
            other[field] = value;
            assert!(login_of(&other).is_none(), "{field}");
        }
    }

    #[test]
    fn an_item_is_for_its_domain() {
        for uri in [
            "https://example.com",
            "EXAMPLE.com",
            "http://me:pw@login.example.com:8443/path?x=@other.org#y",
        ] {
            assert!(is_for(uri, "example.com"), "{uri}");
        }
        assert!(is_for("https://example.com/", "login.example.com"));
        for uri in [
            "https://badexample.com",
            "https://example.com.evil.org",
            "https://evil.org/example.com",
            "https://com",
            "androidapp://com.example",
            "",
        ] {
            assert!(!is_for(uri, "example.com"), "{uri}");
        }
    }

    #[test]
    fn an_item_can_have_the_name_of_a_site() {
        for (name, site) in [
            ("Example", "example.com"),
            ("my example.com (work)", "login.example.com"),
            ("The Example Shop", "example.co.uk"),
            ("Big-Example 2", "bigexample.org"),
            ("X", "x.com"),
        ] {
            assert!(is_named_for(name, site), "{name}, {site}");
        }
        for (name, site) in [
            ("Xbox", "x.com"),
            ("Company", "example.com"),
            ("com", "example.com"),
            ("", "example.com"),
            ("localhost", "localhost"),
        ] {
            assert!(!is_named_for(name, site), "{name}, {site}");
        }
    }

    #[test]
    fn dates_are_those_of_the_clients() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400, "2000-02-29T00:00:00.000Z"),
            (1_798_761_599, "2026-12-31T23:59:59.000Z"),
            (4_107_542_400, "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(format_date(seconds), text);
            assert_eq!(parse_date(text), Some(seconds));
        }
        assert_eq!(
            parse_date("2000-02-29T00:00:00.1234567Z"),
            Some(951_782_400)
        );
        assert_eq!(parse_date("yesterday"), None);
    }

    #[test]
    fn an_id_is_a_uuid_or_base64() {
        let id: Vec<u8> = (0..16).collect();
        assert_eq!(parse_id("00010203-0405-0607-0809-0a0b0c0d0e0f"), Ok(id));
        assert_eq!(parse_id("b64.-_8"), Ok(vec![0xfb, 0xff]));
        assert_eq!(parse_id("b64.-_8="), Ok(vec![0xfb, 0xff]));
        assert!(parse_id("0001").is_err());
        assert!(parse_id("").is_err());
    }

    #[test]
    fn deleted_and_protected_items_have_no_passkeys() {
        let item = |name: &str, value: Value| {
            let mut item = json!({
                "deletedDate": null,
                "reprompt": 0,
                "key": "k",
                "login": { "fido2Credentials": [{ "rpId": "a" }, { "rpId": "b" }] },
            });
            item[name] = value;
            passkeys_of(&item)
        };
        assert_eq!(item("reprompt", 0.into()).len(), 2);
        assert_eq!(
            item("reprompt", Value::Null)[0].item_key.as_deref(),
            Some("k")
        );
        assert!(item("reprompt", 1.into()).is_empty());
        assert!(item("deletedDate", "2026-12-29T00:00:00Z".into()).is_empty());
        assert!(item("login", Value::Null).is_empty());
    }
}
