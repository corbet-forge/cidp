//! The sweep of leftover runner rows: a forge keeps the row of an ephemeral runner that registered and never took a
//! job, for good. A row is removed when it is ephemeral, offline, and has been seen offline by every sweep for a while:
//! the forge does not say which runner holds a job, but it fails a job whose runner stops reporting within hours, so a
//! runner offline that long holds none. Without `--remove` nothing is removed and the rows that would be are printed.

use crate::obj;
use crate::plan::{all_pages, Failure};
use crate::report::Report;
use cidf::http::{Http, Method, Request, Response};
use cidf::{Admin, Token};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// The file in the state directory: when each offline ephemeral row was first seen offline (seconds since the epoch).
const SEEN: &str = "offline-runners.json";
/// Rows of one page of the listing (the forge's largest).
const PAGE: usize = 50;
/// The pause between removals: at most five writes a second.
pub(crate) const PAUSE: Duration = Duration::from_millis(200);

#[derive(Debug, Deserialize)]
struct Runner {
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    ephemeral: bool,
}

impl Runner {
    fn leftover(&self) -> bool {
        self.ephemeral && self.status == "offline"
    }
}

pub(crate) struct Sweep<'a> {
    pub(crate) http: Arc<dyn Http>,
    /// The forge's address, without a trailing slash.
    pub(crate) base: String,
    pub(crate) token: Token,
    pub(crate) state_dir: &'a Path,
    pub(crate) now: f64,
    /// How long a row must have been seen offline.
    pub(crate) offline_for: f64,
    pub(crate) remove: bool,
    pub(crate) pause: Duration,
}

impl Sweep<'_> {
    fn send(&self, method: Method, path: &str) -> Result<Response, Failure> {
        let request = Request {
            method,
            url: format!("{}/api/v1{path}", self.base),
            headers: vec![(
                "Authorization".to_owned(),
                format!("token {}", self.token.expose()),
            )],
            body: None,
        };
        Ok(self.http.send(&request)?)
    }

    fn read<T: serde::de::DeserializeOwned>(path: &str, answer: &Response) -> Result<T, Failure> {
        if answer.status != 200 {
            return Err(Failure(format!(
                "the forge answered {} for {path}",
                answer.status
            )));
        }
        serde_json::from_slice(&answer.body)
            .map_err(|e| Failure(format!("the forge's answer for {path} cannot be read: {e}")))
    }

    /// Every runner row of one scope.
    fn rows(&self, scope: &str) -> Result<Vec<Runner>, Failure> {
        let mut rows: Vec<Runner> = Vec::new();
        for page in 1.. {
            let path = format!("{scope}/actions/runners?page={page}&limit={PAGE}");
            let got: Vec<Runner> = Self::read(&path, &self.send(Method::Get, &path)?)?;
            // A forge that serves smaller pages than asked for ends only at an empty one.
            if got.is_empty() {
                break;
            }
            if page > 10_000 {
                return Err(Failure(format!("the listing of {scope} does not end")));
            }
            rows.extend(got);
        }
        Ok(rows)
    }

    /// Removes one row that is still a leftover; `false` when it is not one any more (gone, or back at work).
    fn delete(&self, scope: &str, id: i64) -> Result<bool, Failure> {
        let path = format!("{scope}/actions/runners/{id}");
        let answer = self.send(Method::Get, &path)?;
        if answer.status == 404 || !Self::read::<Runner>(&path, &answer)?.leftover() {
            return Ok(false);
        }
        let answer = self.send(Method::Delete, &path)?;
        match answer.status {
            200 | 204 => Ok(true),
            404 => Ok(false),
            status => Err(Failure(format!(
                "the forge answered {status} to the removal of {path}"
            ))),
        }
    }

    fn load_seen(&self) -> Result<BTreeMap<i64, f64>, Failure> {
        let path = self.state_dir.join(SEEN);
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| Failure(format!("{} cannot be read: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(Failure(format!("{}: {e}", path.display()))),
        }
    }

    fn save_seen(&self, seen: &BTreeMap<i64, f64>) -> Result<(), Failure> {
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(self.state_dir)?;
            let temporary = self.state_dir.join(format!(".{SEEN}.tmp"));
            std::fs::write(&temporary, serde_json::to_string(seen)?)?;
            std::fs::rename(&temporary, self.state_dir.join(SEEN))
        };
        write().map_err(|e| Failure(format!("{SEEN} could not be saved: {e}")))
    }

    /// The scopes: every organization the token sees, and the token's own user.
    fn scopes(admin: &Admin) -> Result<Vec<(String, String)>, Failure> {
        let mut scopes: Vec<(String, String)> = all_pages(|page| admin.organizations(page))?
            .into_iter()
            .map(|o| (o.name.clone(), format!("/orgs/{}", o.name)))
            .collect();
        scopes.sort();
        scopes.push(("user".to_owned(), "/user".to_owned()));
        Ok(scopes)
    }

    pub(crate) fn run(&self, admin: &Admin, report: &mut Report) -> Result<(), Failure> {
        let before = self.load_seen()?;
        let mut seen = BTreeMap::new();
        let mut due = Vec::new();
        for (scope, path) in Self::scopes(admin)? {
            for runner in self.rows(&path)?.into_iter().filter(Runner::leftover) {
                let first = before.get(&runner.id).copied().unwrap_or(self.now);
                seen.insert(runner.id, first);
                if self.now - first >= self.offline_for {
                    due.push((scope.clone(), path.clone(), runner));
                }
            }
        }
        // Before any removal: a run that stops half way has lost no sighting.
        self.save_seen(&seen)?;
        let mut removed = 0u32;
        for (scope, path, runner) in &due {
            if self.remove {
                std::thread::sleep(self.pause);
                if !self.delete(path, runner.id)? {
                    continue;
                }
                removed += 1;
            }
            let action = if self.remove {
                "removed"
            } else {
                "would-remove"
            };
            report.line(
                &obj! {"runner" => runner.id, "scope" => scope, "name" => runner.name, "action" => action},
            );
        }
        report.line(&obj! {
            "offline_ephemeral" => seen.len(), "due" => due.len(),
            "waiting" => seen.len() - due.len(), "removed" => removed, "remove" => self.remove
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Buf;
    use cidf::testing::FakeForgejo;
    use cidf::{administer, Forge, Kind};
    use serde_json::{json, Value};
    use std::sync::Mutex;

    /// A forge whose organizations come from `FakeForgejo` and whose runner rows are held here, served two a page.
    struct Runners {
        forge: Arc<FakeForgejo>,
        rows: Mutex<Vec<(&'static str, Value)>>,
        deleted: Mutex<Vec<String>>,
        /// A row that goes back to work between the listing and its removal.
        wakes: Option<i64>,
    }

    impl Http for Runners {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            let Some((head, tail)) = request.url.split_once("/actions/runners") else {
                return self.forge.send(request);
            };
            let scope = head.split_once("/api/v1").map_or("", |(_, s)| s).to_owned();
            let mut rows = self.rows.lock().unwrap();
            let answer = |status: u16, body: Value| Response {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
                url: request.url.clone(),
            };
            if let Some(query) = tail.strip_prefix("?page=") {
                let page: usize = query.split('&').next().unwrap().parse().unwrap();
                let here: Vec<Value> = rows
                    .iter()
                    .filter(|(s, _)| *s == scope)
                    .map(|(_, row)| row.clone())
                    .skip((page - 1) * 2)
                    .take(2)
                    .collect();
                return Ok(answer(200, json!(here)));
            }
            let id: i64 = tail.trim_start_matches('/').parse().unwrap();
            let Some(at) = rows.iter().position(|(s, r)| *s == scope && r["id"] == id) else {
                return Ok(answer(404, json!({})));
            };
            if request.method == Method::Delete {
                rows.remove(at);
                self.deleted.lock().unwrap().push(format!("{scope}/{id}"));
                return Ok(answer(204, json!({})));
            }
            let mut row = rows[at].1.clone();
            if self.wakes == Some(id) {
                row["status"] = json!("active");
            }
            Ok(answer(200, row))
        }
    }

    fn row(id: i64, status: &str, ephemeral: bool) -> Value {
        json!({"id": id, "name": format!("slot-{id}"), "status": status, "ephemeral": ephemeral})
    }

    fn runners(wakes: Option<i64>) -> Arc<Runners> {
        let forge = Arc::new(FakeForgejo::new());
        forge.org("team", 7, "public");
        Arc::new(Runners {
            forge,
            rows: Mutex::new(vec![
                ("/orgs/team", row(1, "offline", true)),
                ("/orgs/team", row(2, "idle", true)),
                ("/orgs/team", row(3, "active", true)),
                ("/orgs/team", row(4, "offline", false)),
                ("/orgs/team", row(5, "offline", true)),
                ("/user", row(6, "offline", true)),
            ]),
            deleted: Mutex::new(Vec::new()),
            wakes,
        })
    }

    fn sweep(fake: &Arc<Runners>, state: &Path, now: f64, remove: bool) -> Vec<Value> {
        let http: Arc<dyn Http> = fake.clone();
        let admin = administer(
            Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
            http.clone(),
            None,
        );
        let out = Buf::default();
        Sweep {
            http,
            base: FakeForgejo::BASE.to_owned(),
            token: Token::new("t"),
            state_dir: state,
            now,
            offline_for: 100.0,
            remove,
            pause: Duration::ZERO,
        }
        .run(&admin, &mut Report::new(out.clone()))
        .unwrap();
        out.lines()
    }

    fn named(lines: &[Value]) -> Vec<i64> {
        lines.iter().filter_map(|l| l["runner"].as_i64()).collect()
    }

    #[test]
    fn only_long_offline_ephemeral_rows_are_named_and_a_dry_run_removes_none() {
        let state = tempfile::tempdir().unwrap();
        let fake = runners(None);
        // First sighting: nothing is old enough, not even with --remove.
        assert!(named(&sweep(&fake, state.path(), 1000.0, true)).is_empty());
        let lines = sweep(&fake, state.path(), 1100.0, false);
        assert_eq!(named(&lines), [1, 5, 6]);
        assert_eq!(lines[0]["action"], "would-remove");
        assert_eq!(lines[3]["removed"], 0);
        assert!(fake.deleted.lock().unwrap().is_empty());
    }

    #[test]
    fn a_removal_takes_the_leftovers_and_spares_a_row_back_at_work() {
        let state = tempfile::tempdir().unwrap();
        let fake = runners(Some(5));
        sweep(&fake, state.path(), 1000.0, false);
        let lines = sweep(&fake, state.path(), 1100.0, true);
        assert_eq!(named(&lines), [1, 6]);
        assert_eq!(*fake.deleted.lock().unwrap(), ["/orgs/team/1", "/user/6"]);
    }

    #[test]
    fn a_row_seen_at_work_starts_over() {
        let state = tempfile::tempdir().unwrap();
        let fake = runners(None);
        sweep(&fake, state.path(), 1000.0, false);
        fake.rows.lock().unwrap()[0].1["status"] = json!("idle");
        sweep(&fake, state.path(), 1050.0, false);
        fake.rows.lock().unwrap()[0].1["status"] = json!("offline");
        assert_eq!(named(&sweep(&fake, state.path(), 1100.0, false)), [5, 6]);
    }
}
