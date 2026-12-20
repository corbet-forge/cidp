//! The shadow comparison (`cidp shadow`): before cidp replaces
//! `scripts/forge-state.py` in the watcher pod, a shadow process compares,
//! on the live forge, what the script's `plan` says with what `cidp plan`
//! says. Neither side writes to the forge, and the shadow never changes
//! the exit status of the unit that calls it: a sample is recorded and one
//! JSON line of it is printed, and the subcommand exits 0 whatever the
//! samples say (a usage error exits 2).
//!
//! The cidp side is this very executable run as a child (`plan`, the
//! caller's `--cidp-arg` values in order, then `--full`), which keeps the
//! shadow independent of the planner internals. For tests only, the
//! environment variable `CIDP_SHADOW_CIDP`, when set, replaces
//! `current_exe()` as that child program, so the tests can use a fake cidp
//! (a small shell script); production never sets it.
//!
//! One sample is: script plan (S1, E1), cidp plan (C, EC), script plan
//! again (S2, E2), never in parallel, the whole sample sharing one
//! `--limit-seconds` deadline. When S1 != S2 or E1 != E2 the forge moved
//! between the two script reads and the sample is `"unstable"` (not counted
//! either way); otherwise it is `same` true exactly when C equals S1 byte
//! for byte and EC equals E1. With `--digests FILE` the cidp child is run
//! twice more with `--digests FILE` instead of `--full` (the first call
//! fills the file) before the second script read, so that the forge cannot
//! change during the walk unseen; its second output is compared with C
//! (`walk_same`). A command line containing the word `apply` (the script's or
//! cidp's) is refused with exit 2: a shadow never writes.
//!
//! A child that cannot be started or that outlives the deadline makes the
//! sample `"error"` with a short generic text (no child output in it); it
//! never makes the shadow fail. Nothing of a child's stderr, token or
//! secret path is printed or stored: only the first differing pair of
//! lines (report lines carry repository names, as the script's own log
//! does).
use serde_json::{Map, Number, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Test-only override of the cidp child program (see the module docs).
pub const CIDP_PROGRAM_ENV: &str = "CIDP_SHADOW_CIDP";
/// Samples kept in the record file.
const MAX_SAMPLES: usize = 50;
/// Stable samples the exit rule looks at.
const LAST_STABLE: usize = 10;
/// The default deadline of a whole sample, in seconds (`--limit-seconds`).
pub const DEFAULT_LIMIT_SECONDS: u64 = 600;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The options of one shadow run (the `--status` form uses only `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub record: Option<PathBuf>,
    pub status: Option<PathBuf>,
    pub revision: Option<String>,
    pub after_changes: bool,
    pub limit_seconds: u64,
    pub digests: Option<PathBuf>,
    pub cidp_args: Vec<String>,
    /// The script command line: program then its arguments.
    pub script: Vec<String>,
}

/// The child program of the cidp side: `CIDP_SHADOW_CIDP` when set (test
/// only), else this executable.
pub fn cidp_program() -> PathBuf {
    if let Ok(program) = std::env::var(CIDP_PROGRAM_ENV) {
        if !program.is_empty() {
            return PathBuf::from(program);
        }
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("cidp"))
}

/// The subcommand: a sample (`--record`, `-- SCRIPT...`) or the exit rule
/// (`--status`). Prints exactly one JSON line to stdout and nothing else
/// there; exits 0 in every case but a usage error (2).
pub fn run(options: &Options) -> ExitCode {
    run_with_program(options, &cidp_program())
}

/// [`run`] with the cidp child program given (the tests' entry point, so
/// they need not share the environment variable).
pub fn run_with_program(options: &Options, program: &Path) -> ExitCode {
    if let Some(path) = &options.status {
        if options.record.is_some() || !options.script.is_empty() {
            eprintln!("cidp shadow: --status FILE takes no --record and no SCRIPT");
            return ExitCode::from(2);
        }
        println!("{}", crate::report::dumps(&status_for(path)));
        return ExitCode::SUCCESS;
    }
    let Some(record) = &options.record else {
        eprintln!("cidp shadow: --record FILE is required (or --status FILE)");
        return ExitCode::from(2);
    };
    if options.script.first().is_none_or(|s| s.is_empty()) {
        eprintln!("cidp shadow: a SCRIPT command is required after --");
        return ExitCode::from(2);
    }
    // A shadow must never be able to write: a command line naming `apply` (the script's or cidp's) is refused.
    if options
        .script
        .iter()
        .chain(options.cidp_args.iter())
        .any(|word| word == "apply")
    {
        eprintln!(
            "cidp shadow: a command line containing `apply` is refused: a shadow never writes"
        );
        return ExitCode::from(2);
    }
    let sample = run_sample(options, program);
    // A record that cannot be written loses the sample but must never fail
    // the calling unit.
    let _ = append_record(record, &sample);
    println!("{}", crate::report::dumps(&sample));
    ExitCode::SUCCESS
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Same {
    Yes,
    No,
    Unstable,
    Error,
}

impl Same {
    fn value(self) -> Value {
        match self {
            Same::Yes => Value::Bool(true),
            Same::No => Value::Bool(false),
            Same::Unstable => Value::String("unstable".into()),
            Same::Error => Value::String("error".into()),
        }
    }
}

struct ChildRun {
    stdout: Vec<u8>,
    exit: i32,
}

struct SampleInput<'a> {
    at: i64,
    revision: Option<&'a str>,
    same: Same,
    script_exit: Option<i32>,
    cidp_exit: Option<i32>,
    after_changes: bool,
    walk_same: Option<bool>,
    first_difference: Option<Value>,
    start: Instant,
    error: Option<String>,
}

fn sample_value(input: SampleInput<'_>) -> Value {
    let exit = |e: Option<i32>| e.map_or(Value::Null, Value::from);
    let mut map = Map::new();
    map.insert("at".into(), Value::from(input.at));
    map.insert(
        "revision".into(),
        input
            .revision
            .map_or(Value::Null, |r| Value::String(r.to_owned())),
    );
    map.insert("same".into(), input.same.value());
    map.insert("script_exit".into(), exit(input.script_exit));
    map.insert("cidp_exit".into(), exit(input.cidp_exit));
    map.insert("after_changes".into(), Value::Bool(input.after_changes));
    if let Some(walk) = input.walk_same {
        map.insert("walk_same".into(), Value::Bool(walk));
    }
    if let Some(diff) = input.first_difference {
        map.insert("first_difference".into(), diff);
    }
    let seconds = Number::from_f64(input.start.elapsed().as_secs_f64()).unwrap_or_else(|| 0.into());
    map.insert("seconds".into(), Value::Number(seconds));
    if let Some(error) = input.error {
        map.insert("error".into(), Value::String(error));
    }
    Value::Object(map)
}

/// The lines of an output: a trailing newline ends the last line, it does
/// not add an empty one after it (so `"one\n"` is the one line `one`).
fn output_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if bytes.last() == Some(&b'\n') {
        lines.pop();
    }
    lines
}

/// The first differing line (1-based; a missing line counts), or the null
/// line when the text is equal and only the exit status differs.
fn first_difference(script: &[u8], cidp: &[u8]) -> Value {
    let null_line = |map: &mut Map<String, Value>| {
        map.insert("line".into(), Value::Null);
        map.insert("script".into(), Value::Null);
        map.insert("cidp".into(), Value::Null);
    };
    let mut map = Map::new();
    if script == cidp {
        null_line(&mut map);
        return Value::Object(map);
    }
    let script_lines = output_lines(script);
    let cidp_lines = output_lines(cidp);
    let widest = script_lines.len().max(cidp_lines.len());
    for index in 0..widest {
        let script_line = script_lines.get(index);
        let cidp_line = cidp_lines.get(index);
        if script_line != cidp_line {
            map.insert("line".into(), Value::from(index as i64 + 1));
            map.insert(
                "script".into(),
                script_line.map_or(Value::Null, |line| {
                    Value::String(String::from_utf8_lossy(line).into_owned())
                }),
            );
            map.insert(
                "cidp".into(),
                cidp_line.map_or(Value::Null, |line| {
                    Value::String(String::from_utf8_lossy(line).into_owned())
                }),
            );
            return Value::Object(map);
        }
    }
    // Unreachable for unequal byte strings (the segments rebuild them),
    // but the record stays well-formed whatever the children printed.
    null_line(&mut map);
    Value::Object(map)
}

/// Run one sample with the given cidp child program and return its record
/// object (the caller appends it to the record file).
pub fn run_sample(options: &Options, program: &Path) -> Value {
    let start = Instant::now();
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let deadline = start + Duration::from_secs(options.limit_seconds);
    let revision = options.revision.as_deref();
    let error_sample = |script_exit, cidp_exit, error: String| {
        sample_value(SampleInput {
            at,
            revision,
            same: Same::Error,
            script_exit,
            cidp_exit,
            after_changes: options.after_changes,
            walk_same: None,
            first_difference: None,
            start,
            error: Some(error),
        })
    };
    let Some(script_program) = options.script.first() else {
        return error_sample(None, None, "script failed to start".into());
    };
    let script_program = PathBuf::from(script_program);
    let script_args = &options.script[1..];

    let first = match run_child(&script_program, script_args, deadline, "script") {
        Ok(run) => run,
        Err(error) => return error_sample(None, None, error),
    };
    let mut cidp_args: Vec<String> = vec!["plan".into()];
    cidp_args.extend(options.cidp_args.iter().cloned());
    cidp_args.push("--full".into());
    let full = match run_child(program, &cidp_args, deadline, "cidp") {
        Ok(run) => run,
        Err(error) => return error_sample(Some(first.exit), None, error),
    };
    // The walk runs between the two script reads as well, so that a forge change during it makes the sample
    // unstable and never a false `walk_same: false`.
    let mut second_walk_stdout: Option<Vec<u8>> = None;
    if let Some(digests) = &options.digests {
        let mut walk_args: Vec<String> = vec!["plan".into()];
        walk_args.extend(options.cidp_args.iter().cloned());
        walk_args.push("--digests".into());
        walk_args.push(digests.to_string_lossy().into_owned());
        // The first call fills the digests file; the second is the cheap
        // one whose output must equal the full run's.
        if let Err(error) = run_child(program, &walk_args, deadline, "cidp") {
            return error_sample(Some(first.exit), Some(full.exit), error);
        }
        match run_child(program, &walk_args, deadline, "cidp") {
            Ok(second_walk) => second_walk_stdout = Some(second_walk.stdout),
            Err(error) => return error_sample(Some(first.exit), Some(full.exit), error),
        }
    }
    let second = match run_child(&script_program, script_args, deadline, "script") {
        Ok(run) => run,
        Err(error) => return error_sample(Some(first.exit), Some(full.exit), error),
    };

    if first.stdout != second.stdout || first.exit != second.exit {
        // The forge moved between the two script reads: not counted either
        // way, and the cidp output is not compared (nor is the walk).
        return sample_value(SampleInput {
            at,
            revision,
            same: Same::Unstable,
            script_exit: Some(first.exit),
            cidp_exit: Some(full.exit),
            after_changes: options.after_changes,
            walk_same: None,
            first_difference: None,
            start,
            error: None,
        });
    }
    let same = full.stdout == first.stdout && full.exit == first.exit;
    let difference = if same {
        None
    } else {
        Some(first_difference(&first.stdout, &full.stdout))
    };

    let walk_same = second_walk_stdout.map(|walk| walk == full.stdout);
    sample_value(SampleInput {
        at,
        revision,
        same: if same { Same::Yes } else { Same::No },
        script_exit: Some(first.exit),
        cidp_exit: Some(full.exit),
        after_changes: options.after_changes,
        walk_same,
        first_difference: difference,
        start,
        error: None,
    })
}

/// A temporary file for one child's stdout (the child's stderr is never
/// captured at all). Reading a file instead of a pipe keeps a killed
/// child's grandchildren from holding the run open.
fn temp_output() -> std::io::Result<(PathBuf, std::fs::File)> {
    let directory = std::env::temp_dir();
    for _ in 0..100 {
        let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = directory.join(format!(
            "cidp-shadow-{}-{count}-{nanos}.out",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no fresh temporary file",
    ))
}

/// Kill a timed-out child (its whole process group when the platform lets
/// us start it in its own, so a shell's `sleep` goes with it), then reap it.
fn kill_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{}", child.id())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `program args` with stdout captured and stderr discarded, killing
/// it at the deadline. The error text is short and generic (`{label} failed
/// to start`, `{label} timed out`): no program path and no child output.
fn run_child(
    program: &Path,
    args: &[String],
    deadline: Instant,
    label: &str,
) -> Result<ChildRun, String> {
    let start_error = format!("{label} failed to start");
    let (path, file) = temp_output().map_err(|_| start_error.clone())?;
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::from(file));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // A program that another thread of this process is still writing is briefly "text file busy" (a fork of that
    // thread holds the write handle until its exec): wait a moment and try again, a few times.
    let mut attempts = 0;
    let mut child = match loop {
        match command.spawn() {
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 20 =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(25));
            }
            other => break other,
        }
    } {
        Ok(child) => child,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return Err(start_error);
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = std::fs::read(&path).unwrap_or_default();
                let _ = std::fs::remove_file(&path);
                return match status.code() {
                    Some(exit) => Ok(ChildRun { stdout, exit }),
                    None => Err(format!("{label} terminated by a signal")),
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child(&mut child);
                    let _ = std::fs::remove_file(&path);
                    return Err(format!("{label} timed out"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                kill_child(&mut child);
                let _ = std::fs::remove_file(&path);
                return Err(start_error);
            }
        }
    }
}

/// The samples of a record file: an unreadable file, or one that is not
/// this format (`{"format": 1, ..., "samples": [...]}`), starts a fresh
/// list -- never an error.
pub fn load_samples(path: &Path) -> Vec<Value> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    if value.get("format").and_then(Value::as_i64) != Some(1) {
        return Vec::new();
    }
    let Some(samples) = value.get("samples").and_then(Value::as_array) else {
        return Vec::new();
    };
    samples
        .iter()
        .filter(|sample| sample.is_object())
        .cloned()
        .collect()
}

/// Append one sample to the record (keeping the last [`MAX_SAMPLES`],
/// newest last), written atomically through a temp file in the same
/// directory then a rename.
pub fn append_record(path: &Path, sample: &Value) -> std::io::Result<()> {
    let mut samples = load_samples(path);
    samples.push(sample.clone());
    if samples.len() > MAX_SAMPLES {
        samples.drain(..samples.len() - MAX_SAMPLES);
    }
    let mut root = Map::new();
    root.insert("format".into(), Value::from(1));
    root.insert("latest".into(), sample.clone());
    root.insert("samples".into(), Value::Array(samples));
    let text = crate::report::dumps(&Value::Object(root));

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("shadow.json");
    let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = match parent {
        Some(parent) => parent.join(format!(".{file_name}.tmp{}-{count}", std::process::id())),
        None => PathBuf::from(format!(".{file_name}.tmp{}-{count}", std::process::id())),
    };
    let write = (|| -> std::io::Result<()> {
        std::fs::write(&temporary, format!("{text}\n"))?;
        std::fs::rename(&temporary, path)
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write
}

fn flag(sample: &Value, key: &str) -> Option<bool> {
    sample.get(key).and_then(Value::as_bool)
}

/// The exit rule (B5) over a record's samples: see [`status_value`].
pub fn status_for(path: &Path) -> Value {
    status_value(&load_samples(path))
}

/// `{"clean", "stable_samples", "last_ten_same", "after_changes_seen",
/// "walk_exercised", "reasons"}`: clean when the last 10 stable samples
/// ("unstable" and "error" samples are skipped, not counted) are all
/// `same: true`, at least one of them has `after_changes: true`, and at
/// least one sample of the record has `walk_same: true` while none of the
/// last ten has `walk_same: false`. `reasons` lists in words what is
/// missing when not clean.
pub fn status_value(samples: &[Value]) -> Value {
    let stable: Vec<&Value> = samples
        .iter()
        .filter(|sample| sample.get("same").is_some_and(Value::is_boolean))
        .collect();
    let last_ten: &[&Value] = if stable.len() > LAST_STABLE {
        &stable[stable.len() - LAST_STABLE..]
    } else {
        &stable[..]
    };
    let last_ten_same = stable.len() >= LAST_STABLE
        && last_ten
            .iter()
            .all(|sample| flag(sample, "same") == Some(true));
    let after_changes_seen = last_ten
        .iter()
        .any(|sample| flag(sample, "after_changes") == Some(true));
    let walk_exercised = samples
        .iter()
        .any(|sample| flag(sample, "walk_same") == Some(true));
    let walk_failed = last_ten
        .iter()
        .any(|sample| flag(sample, "walk_same") == Some(false));

    let mut reasons: Vec<Value> = Vec::new();
    let mut reason = |text: &str| reasons.push(Value::String(text.into()));
    if stable.len() < LAST_STABLE {
        reason("fewer than 10 stable samples");
    } else if !last_ten_same {
        reason("the last 10 stable samples are not all the same");
    }
    if !after_changes_seen {
        reason("no sample among the last 10 stable samples has after_changes");
    }
    if walk_failed {
        reason("a sample among the last 10 stable samples has walk_same false");
    }
    if !walk_exercised {
        reason("no sample has walk_same true (the walk was not exercised)");
    }

    let mut map = Map::new();
    map.insert("clean".into(), Value::Bool(reasons.is_empty()));
    map.insert("stable_samples".into(), Value::from(stable.len() as i64));
    map.insert("last_ten_same".into(), Value::Bool(last_ten_same));
    map.insert("after_changes_seen".into(), Value::Bool(after_changes_seen));
    map.insert("walk_exercised".into(), Value::Bool(walk_exercised));
    map.insert("reasons".into(), Value::Array(reasons));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write as _;

    fn write_exe(directory: &Path, name: &str, body: &str) -> PathBuf {
        let path = directory.join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        writeln!(file, "{body}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn options(directory: &Path, script: &Path) -> Options {
        Options {
            record: Some(directory.join("shadow.json")),
            status: None,
            revision: Some("rev1".into()),
            after_changes: false,
            limit_seconds: 30,
            digests: None,
            cidp_args: Vec::new(),
            script: vec![script.to_string_lossy().into_owned()],
        }
    }

    fn sample_record(same: Value, after_changes: bool, walk: Option<bool>) -> Value {
        let mut sample = json!({
            "at": 1, "revision": null, "same": same, "script_exit": 0,
            "cidp_exit": 0, "after_changes": after_changes, "seconds": 0.0,
        });
        if let Some(walk) = walk {
            sample["walk_same"] = json!(walk);
        }
        sample
    }

    #[test]
    fn equal_outputs_are_the_same() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'one\\ntwo\\n'\nexit 3\n",
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\nprintf 'one\\ntwo\\n'\nexit 3\n",
        );
        let sample = run_sample(&options(directory.path(), &script), &cidp);
        assert_eq!(sample["same"], json!(true), "{sample}");
        assert_eq!(sample["script_exit"], json!(3));
        assert_eq!(sample["cidp_exit"], json!(3));
        assert_eq!(sample["revision"], json!("rev1"));
        assert!(sample.get("first_difference").is_none(), "{sample}");
        assert!(sample.get("walk_same").is_none(), "{sample}");
        assert!(sample["seconds"].as_f64().unwrap() >= 0.0);
    }

    #[test]
    fn a_different_line_is_false_with_the_first_difference() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'one\\ntwo\\nthree\\n'\n",
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\nprintf 'one\\nTWO\\nthree\\n'\n",
        );
        let sample = run_sample(&options(directory.path(), &script), &cidp);
        assert_eq!(sample["same"], json!(false), "{sample}");
        assert_eq!(
            sample["first_difference"],
            json!({"line": 2, "script": "two", "cidp": "TWO"})
        );
    }

    #[test]
    fn a_missing_line_at_the_end_is_false_with_a_null_side() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'one\\ntwo\\n'\n",
        );
        let cidp = write_exe(directory.path(), "cidp.sh", "#!/bin/sh\nprintf 'one\\n'\n");
        let sample = run_sample(&options(directory.path(), &script), &cidp);
        assert_eq!(sample["same"], json!(false), "{sample}");
        assert_eq!(
            sample["first_difference"],
            json!({"line": 2, "script": "two", "cidp": null})
        );

        let cidp_long = write_exe(
            directory.path(),
            "cidp-long.sh",
            "#!/bin/sh\nprintf 'one\\ntwo\\nextra\\n'\n",
        );
        let sample = run_sample(&options(directory.path(), &script), &cidp_long);
        assert_eq!(
            sample["first_difference"],
            json!({"line": 3, "script": null, "cidp": "extra"}),
            "{sample}"
        );
    }

    #[test]
    fn an_exit_difference_only_is_false_with_a_null_line() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'one\\n'\nexit 3\n",
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\nprintf 'one\\n'\nexit 0\n",
        );
        let sample = run_sample(&options(directory.path(), &script), &cidp);
        assert_eq!(sample["same"], json!(false), "{sample}");
        assert_eq!(
            sample["first_difference"],
            json!({"line": null, "script": null, "cidp": null})
        );
    }

    #[test]
    fn a_moving_forge_is_unstable_and_the_cidp_output_is_not_compared() {
        let directory = tempfile::tempdir().unwrap();
        let counter = directory.path().join("script-count");
        let script = write_exe(
            directory.path(),
            "script.sh",
            &format!(
                "#!/bin/sh\ncount=$(cat '{}' 2>/dev/null || echo 0)\ncount=$((count + 1))\nprintf %s \"$count\" > '{}'\nprintf 'read%s\\n' \"$count\"\n",
                counter.display(),
                counter.display()
            ),
        );
        let cidp_counter = directory.path().join("cidp-count");
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            &format!(
                "#!/bin/sh\ncount=$(cat '{}' 2>/dev/null || echo 0)\ncount=$((count + 1))\nprintf %s \"$count\" > '{}'\nprintf 'unrelated\\n'\n",
                cidp_counter.display(),
                cidp_counter.display()
            ),
        );
        let sample = run_sample(&options(directory.path(), &script), &cidp);
        assert_eq!(sample["same"], json!("unstable"), "{sample}");
        assert!(sample.get("first_difference").is_none(), "{sample}");
        // The cidp side ran between the script reads, as specified.
        assert_eq!(std::fs::read_to_string(&cidp_counter).unwrap(), "1");
    }

    #[test]
    fn a_command_line_naming_apply_is_refused_and_nothing_runs() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("ran");
        let script = write_exe(
            directory.path(),
            "script.sh",
            &format!("#!/bin/sh\ntouch '{}'\necho plan\n", marker.display()),
        );
        let mut refused = options(directory.path(), &script);
        refused.script.push("apply".into());
        let program = write_exe(directory.path(), "cidp.sh", "#!/bin/sh\necho plan\n");
        assert_eq!(
            format!("{:?}", run_with_program(&refused, &program)),
            format!("{:?}", ExitCode::from(2))
        );
        let mut refused = options(directory.path(), &script);
        refused.cidp_args.push("apply".into());
        assert_eq!(
            format!("{:?}", run_with_program(&refused, &program)),
            format!("{:?}", ExitCode::from(2))
        );
        assert!(!marker.exists());
        assert!(!refused.record.as_ref().unwrap().exists());
    }

    #[test]
    fn a_forge_change_during_the_walk_makes_the_sample_unstable_not_walk_false() {
        let directory = tempfile::tempdir().unwrap();
        // The script answers differently on its second read; the walk (cidp with --digests) ran before it.
        let counter = directory.path().join("script-count");
        let script = write_exe(
            directory.path(),
            "script.sh",
            &format!(
                "#!/bin/sh\ncount=$(cat '{}' 2>/dev/null || echo 0)\ncount=$((count + 1))\nprintf %s \"$count\" > '{}'\nprintf 'read%s\\n' \"$count\"\n",
                counter.display(),
                counter.display()
            ),
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\ncase \" $* \" in *--digests*) printf 'walk\\n' ;; *) printf 'read1\\n' ;; esac\n",
        );
        let mut with_walk = options(directory.path(), &script);
        with_walk.digests = Some(directory.path().join("digests.json"));
        let sample = run_sample(&with_walk, &cidp);
        assert_eq!(sample["same"], json!("unstable"), "{sample}");
        assert!(sample.get("walk_same").is_none(), "{sample}");
    }

    #[test]
    fn a_child_that_does_not_exist_is_an_error_without_its_output() {
        let directory = tempfile::tempdir().unwrap();
        let cidp = write_exe(directory.path(), "cidp.sh", "#!/bin/sh\necho cidp\n");
        let missing = directory.path().join("no-such-script");
        let sample = run_sample(&options(directory.path(), &missing), &cidp);
        assert_eq!(sample["same"], json!("error"), "{sample}");
        assert_eq!(sample["error"], json!("script failed to start"));
        assert_eq!(sample["script_exit"], Value::Null);
        assert_eq!(sample["cidp_exit"], Value::Null);

        let script = write_exe(directory.path(), "script.sh", "#!/bin/sh\necho s\n");
        let sample = run_sample(
            &options(directory.path(), &script),
            &directory.path().join("no-such-cidp"),
        );
        assert_eq!(sample["same"], json!("error"), "{sample}");
        assert_eq!(sample["error"], json!("cidp failed to start"));
        assert_eq!(sample["script_exit"], json!(0));
        assert_eq!(sample["cidp_exit"], Value::Null);
    }

    #[test]
    fn a_child_sleeping_beyond_the_limit_is_an_error_and_is_gone() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("sleeper.pid");
        let script = write_exe(
            directory.path(),
            "script.sh",
            &format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 5\n",
                pid_file.display()
            ),
        );
        let cidp = write_exe(directory.path(), "cidp.sh", "#!/bin/sh\necho c\n");
        let mut opts = options(directory.path(), &script);
        opts.limit_seconds = 1;
        let started = Instant::now();
        let sample = run_sample(&opts, &cidp);
        assert_eq!(sample["same"], json!("error"), "{sample}");
        assert_eq!(sample["error"], json!("script timed out"));
        assert!(started.elapsed() < Duration::from_secs(4), "{sample}");
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the timed-out child {pid} is still there"
        );
    }

    #[test]
    fn the_record_keeps_50_samples_written_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join("shadow.json");
        let seed: Vec<Value> = (0..50).map(|i| json!({"at": i, "same": true})).collect();
        std::fs::write(
            &record,
            json!({"format": 1, "latest": seed[49], "samples": seed}).to_string(),
        )
        .unwrap();
        let newest = json!({"at": 99, "same": false});
        append_record(&record, &newest).unwrap();

        let text = std::fs::read_to_string(&record).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["format"], json!(1));
        assert_eq!(value["latest"], newest);
        let samples = value["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 50);
        assert_eq!(samples[0]["at"], json!(1), "the oldest sample was dropped");
        assert_eq!(samples[49], newest, "newest last");
        // No temp file is left behind by the atomic write.
        let leftovers: Vec<String> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn an_unreadable_record_starts_a_fresh_list() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join("shadow.json");
        for broken in ["not json at all", r#"{"format": 2, "samples": []}"#, "{}"] {
            std::fs::write(&record, broken).unwrap();
            let sample = json!({"at": 7, "same": true});
            append_record(&record, &sample).unwrap();
            let samples = load_samples(&record);
            assert_eq!(samples, vec![sample.clone()], "record {broken:?}");
        }
        assert!(load_samples(&directory.path().join("missing.json")).is_empty());
    }

    #[test]
    fn the_record_holds_no_child_stderr_and_the_line_is_one_line() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\necho child-secret-stderr >&2\nprintf 'one\\n'\n",
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\necho cidp-secret-stderr >&2\nprintf 'one\\n'\n",
        );
        let opts = options(directory.path(), &script);
        let sample = run_sample(&opts, &cidp);
        assert_eq!(sample["same"], json!(true), "{sample}");
        let line = crate::report::dumps(&sample);
        assert!(!line.contains('\n'), "the stdout line split: {line}");
        assert!(!line.contains("stderr"), "{line}");
        let record = opts.record.unwrap();
        append_record(&record, &sample).unwrap();
        let text = std::fs::read_to_string(&record).unwrap();
        assert!(!text.contains("child-secret-stderr"), "{text}");
        assert!(!text.contains("cidp-secret-stderr"), "{text}");
    }

    #[test]
    fn digests_runs_cidp_twice_and_compares_the_second() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'plan\\n'\n",
        );
        let log = directory.path().join("cidp-args.log");
        let counter = directory.path().join("walk-count");
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \" $* \" in\n*--digests*)\ncount=$(cat '{}' 2>/dev/null || echo 0)\ncount=$((count + 1))\nprintf %s \"$count\" > '{}'\nif [ \"$count\" = 1 ]; then printf 'first-walk\\n'; else printf 'plan\\n'; fi\n;;\n*) printf 'plan\\n' ;;\nesac\n",
                log.display(),
                counter.display(),
                counter.display()
            ),
        );
        let mut opts = options(directory.path(), &script);
        opts.digests = Some(directory.path().join("shadow-digests.json"));
        opts.cidp_args = vec!["--token-dir".into(), "/tokens".into()];
        let sample = run_sample(&opts, &cidp);
        assert_eq!(sample["same"], json!(true), "{sample}");
        assert_eq!(sample["walk_same"], json!(true), "{sample}");

        let calls = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines.len(), 3, "{calls}");
        assert!(lines[0].contains("--full"), "{calls}");
        assert!(lines[0].contains("--token-dir /tokens"), "{calls}");
        for walk in &lines[1..] {
            assert!(walk.contains("--digests"), "{calls}");
            assert!(walk.contains("shadow-digests.json"), "{calls}");
            assert!(!walk.contains("--full"), "{calls}");
        }
    }

    #[test]
    fn digests_second_output_differing_is_walk_same_false() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(
            directory.path(),
            "script.sh",
            "#!/bin/sh\nprintf 'plan\\n'\n",
        );
        let cidp = write_exe(
            directory.path(),
            "cidp.sh",
            "#!/bin/sh\ncase \" $* \" in\n*--digests*) printf 'walk\\n' ;;\n*) printf 'plan\\n' ;;\nesac\n",
        );
        let mut opts = options(directory.path(), &script);
        opts.digests = Some(directory.path().join("shadow-digests.json"));
        let sample = run_sample(&opts, &cidp);
        assert_eq!(sample["same"], json!(true), "{sample}");
        assert_eq!(sample["walk_same"], json!(false), "{sample}");
    }

    fn ten_stable(after_index: Option<usize>, walk_index: Option<usize>) -> Vec<Value> {
        (0..10)
            .map(|i| {
                sample_record(
                    json!(true),
                    Some(i) == after_index,
                    if Some(i) == walk_index {
                        Some(true)
                    } else {
                        None
                    },
                )
            })
            .collect()
    }

    #[test]
    fn status_reports_each_missing_piece() {
        // Fewer than 10 stable samples.
        let samples: Vec<Value> = (0..3)
            .map(|i| sample_record(json!(true), i == 0, Some(true)))
            .collect();
        let status = status_value(&samples);
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["stable_samples"], json!(3));
        assert_eq!(status["last_ten_same"], json!(false));
        assert!(
            status["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("fewer than 10")),
            "{status}"
        );

        // Ten stable, but not all the same.
        let mut samples = ten_stable(Some(0), Some(1));
        samples[4]["same"] = json!(false);
        let status = status_value(&samples);
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["last_ten_same"], json!(false));
        assert!(
            status["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("not all the same")),
            "{status}"
        );

        // Ten same, but no after_changes among them.
        let status = status_value(&ten_stable(None, Some(1)));
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["last_ten_same"], json!(true));
        assert_eq!(status["after_changes_seen"], json!(false));
        assert!(
            status["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("after_changes")),
            "{status}"
        );

        // Ten same with after_changes, but the walk never proved true.
        let status = status_value(&ten_stable(Some(0), None));
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["walk_exercised"], json!(false));
        assert!(
            status["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("walk_same true")),
            "{status}"
        );

        // The walk disagreeing inside the last ten is its own reason.
        let mut samples = ten_stable(Some(0), Some(1));
        samples[9]["walk_same"] = json!(false);
        let status = status_value(&samples);
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["walk_exercised"], json!(true));
        assert!(
            status["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("walk_same false")),
            "{status}"
        );
    }

    #[test]
    fn status_clean_case_skips_unstable_and_error() {
        let mut samples = vec![sample_record(json!(false), false, None)];
        samples.extend(ten_stable(Some(3), Some(5)));
        samples.push(sample_record(json!("unstable"), false, None));
        samples.push(sample_record(json!("error"), false, None));
        let status = status_value(&samples);
        assert_eq!(status["stable_samples"], json!(11), "{status}");
        assert_eq!(status["clean"], json!(true), "{status}");
        assert_eq!(status["last_ten_same"], json!(true));
        assert_eq!(status["after_changes_seen"], json!(true));
        assert_eq!(status["walk_exercised"], json!(true));
        assert_eq!(status["reasons"], json!([]));
    }

    #[test]
    fn status_of_a_missing_record_is_not_clean_but_never_fails() {
        let directory = tempfile::tempdir().unwrap();
        let status = status_for(&directory.path().join("missing.json"));
        assert_eq!(status["clean"], json!(false), "{status}");
        assert_eq!(status["stable_samples"], json!(0));
        assert!(!status["reasons"].as_array().unwrap().is_empty());
    }

    #[test]
    fn usage_errors_exit_2() {
        let directory = tempfile::tempdir().unwrap();
        let script = write_exe(directory.path(), "script.sh", "#!/bin/sh\ntrue\n");
        let mut opts = options(directory.path(), &script);
        opts.record = None;
        assert_eq!(run_with_program(&opts, &script), ExitCode::from(2));

        let mut opts = options(directory.path(), &script);
        opts.script = Vec::new();
        assert_eq!(run_with_program(&opts, &script), ExitCode::from(2));

        let mut opts = options(directory.path(), &script);
        opts.status = Some(directory.path().join("shadow.json"));
        assert_eq!(run_with_program(&opts, &script), ExitCode::from(2));
    }

    #[test]
    fn the_env_override_replaces_the_cidp_program_for_tests() {
        std::env::set_var(CIDP_PROGRAM_ENV, "/tmp/fake-cidp-for-shadow-test");
        let program = cidp_program();
        std::env::remove_var(CIDP_PROGRAM_ENV);
        assert_eq!(program, PathBuf::from("/tmp/fake-cidp-for-shadow-test"));
    }
}
