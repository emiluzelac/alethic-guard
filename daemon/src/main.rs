use alethic_guardd::{
    GuardResult,
    auth::peer_credentials,
    broker,
    collector::{BROKER_GROUP, Collector, CollectorConfig, GuestRequest, RELEASE_EVIDENCE_PATH},
    digest_file,
    effect::{Action, Outcome},
    emergency::{self, Fences},
    evidence,
    lifecycle::{Enrolled, LaunchDisks, Lifecycle, Mode, Registry, Workload},
    protocol::{configure, read_frame, write_frame},
    vm::{Libvirt, create_overlay, validate_base_image},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Create {
        profile: String,
        image: String,
        input: Option<String>,
    },
    Start {
        id: Uuid,
    },
    Status {
        id: Uuid,
    },
    Verify {
        id: Uuid,
    },
    Pause {
        id: Uuid,
    },
    Resume {
        id: Uuid,
    },
    Contain {
        id: Uuid,
    },
    Terminate {
        id: Uuid,
    },
    Release {
        id: Uuid,
    },
    Remove {
        id: Uuid,
    },
    BrokerPrepare {
        request: GuestRequest,
    },
    BrokerRedeem {
        nonce: Uuid,
        action: Action,
    },
    BrokerDenial {
        reason: BrokerDenial,
    },
    BrokerCheck {
        nonce: Uuid,
    },
    BrokerFinish {
        nonce: Uuid,
        outcome: Outcome,
    },
    ReapGateway {
        id: Uuid,
        generation: u64,
        pid: u32,
        start_time: u64,
    },
    EffectStatus {
        id: Uuid,
        request: Uuid,
    },
    ReconcileReceipt {
        id: Uuid,
        request: Uuid,
        key: Uuid,
        payload_sha256: String,
    },
    EvidencePage {
        id: Uuid,
        after: u64,
    },
    EvidencePurge {
        id: Uuid,
        sequence: u64,
        event_hash: String,
        #[serde(default)]
        first_sequence: Option<u64>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum BrokerDenial {
    InvalidSchema,
    UnapprovedFixture,
}

struct Config {
    data: PathBuf,
    policies: PathBuf,
    socket: PathBuf,
    collector: Option<CollectorConfig>,
    emulator_uid: u32,
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn secure_directory(dir: &Path) -> GuardResult<()> {
    if !dir.is_absolute() || fs::canonicalize(dir)? != dir {
        return Err("expected an absolute canonical directory".into());
    }
    for ancestor in dir.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!("expected a root-owned directory: {}", ancestor.display()).into());
        }
    }
    Ok(())
}

fn approved_file(dir: &Path, name: &str) -> GuardResult<PathBuf> {
    if !safe_name(name) {
        return Err("expected an approved filename, without a path".into());
    }
    secure_directory(dir)?;
    let path = dir.join(name);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o222 != 0 || meta.nlink() != 1 {
        return Err("approved artifacts must be immutable regular files owned by root".into());
    }
    Ok(path)
}

impl Config {
    fn policy(&self, profile: &str) -> GuardResult<(String, bool, bool)> {
        use alethic_guardd::policy::{MAX_POLICY_BYTES, validate_compiled};

        let path = approved_file(&self.policies, &format!("{profile}.json"))?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o222 != 0 || meta.nlink() != 1 {
            return Err("installed policy must be an immutable regular file owned by root".into());
        }
        let mut document = Vec::new();
        file.take((MAX_POLICY_BYTES + 1) as u64)
            .read_to_end(&mut document)?;
        let policy = validate_compiled(&document, profile)?;
        if let Some(target) = &policy.collector_target {
            let config = self
                .collector
                .as_ref()
                .ok_or("mediated API is disabled on host")?;
            if target != &config.target {
                return Err("collector policy differs from host target".into());
            }
        }
        Ok((
            policy.digest,
            policy.has_input,
            policy.collector_target.is_some(),
        ))
    }

    fn validate_enrolled(&self, row: &Workload) -> GuardResult<()> {
        self.validate_installed(row)?;
        self.validate_contents(row)
    }

    /// The quick half of `validate_enrolled`: the installed policy and where
    /// the approved files are. It reads no image.
    fn validate_installed(&self, row: &Workload) -> GuardResult<()> {
        let a = &row.enrollment;
        let (actual_policy, has_input, broker) = self.policy(&a.profile)?;
        let images = self.data.join("images");
        let name = |path: &Path| -> GuardResult<String> {
            Ok(path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or("invalid approved image name")?
                .to_owned())
        };
        if actual_policy != a.policy_digest
            || broker != a.broker
            || has_input != a.input.is_some()
            || approved_file(&images, &name(&a.image)?)? != a.image
        {
            return Err("policy or base image changed since enrollment".into());
        }
        if let Some(input) = &a.input {
            if approved_file(&images, &name(input)?)? != *input {
                return Err("input image changed since enrollment".into());
            }
        }
        Ok(())
    }

    /// The slow half: it reads every byte of the enrolled images, which takes
    /// seconds per gigabyte. It uses no daemon state, so a request does it
    /// before taking the registry lock (see `prepare`).
    fn validate_contents(&self, row: &Workload) -> GuardResult<()> {
        let a = &row.enrollment;
        if digest_file(&a.image)? != a.image_digest {
            return Err("policy or base image changed since enrollment".into());
        }
        if let Some(input) = &a.input {
            if Some(digest_file(input)?) != a.input_digest {
                return Err("input image changed since enrollment".into());
            }
        }
        validate_base_image(&a.image)
    }

    fn overlay(&self, row: &Workload) -> GuardResult<LaunchDisks> {
        let staged = self.stage(row)?;
        self.overlay_from(row, staged)
    }

    /// Verify the enrolled images and publish verified, read-only copies for
    /// the emulator. The copies are named by digest, so this can be repeated
    /// and can run for several workloads at once. Like `validate_contents` it
    /// reads whole images and uses no daemon state.
    fn stage(&self, row: &Workload) -> GuardResult<Staged> {
        use alethic_guardd::artifact::pin_file;

        self.validate_enrolled(row)?;
        let artifacts = self.data.join("run").join("artifacts");
        secure_directory(&artifacts)?;
        let stage = |source: &Path, digest: &str, extension: &str| -> GuardResult<PathBuf> {
            let key = digest
                .strip_prefix("sha256:")
                .ok_or("invalid registered image digest")?;
            if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("invalid registered image digest".into());
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(source)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o222 != 0 {
                return Err("launch source is no longer an approved artifact".into());
            }
            let destination = artifacts.join(format!("{key}.{extension}"));
            pin_file(file, &destination, digest)?;
            alethic_guardd::artifact::restrict_to_emulator(&destination, self.emulator_uid)?;
            Ok(destination)
        };
        let base = stage(&row.enrollment.image, &row.enrollment.image_digest, "qcow2")?;
        validate_base_image(&base)?;
        let input = match (&row.enrollment.input, &row.enrollment.input_digest) {
            (None, None) => None,
            (Some(source), Some(digest)) => Some(stage(source, digest, "raw")?),
            _ => return Err("incomplete input provenance".into()),
        };
        Ok(Staged { base, input })
    }

    /// Create this launch's private overlay on copies `stage` has verified.
    fn overlay_from(&self, row: &Workload, staged: Staged) -> GuardResult<LaunchDisks> {
        self.validate_installed(row)?;
        let run = self.data.join("run");
        let overlay = run.join(format!("{}-{}.qcow2", row.enrollment.id, row.generation));
        create_overlay(&overlay, &staged.base)?;
        Ok(LaunchDisks {
            overlay,
            base: staged.base,
            input: staged.input,
        })
    }
}

/// Verified launch copies of a workload's images.
struct Staged {
    base: PathBuf,
    input: Option<PathBuf>,
}

/// The part of a request that reads whole image files, done before the
/// registry lock is taken so that it holds up nobody else. A gigabyte takes
/// seconds to hash, and a gateway waits eight seconds for the daemon.
///
/// Each result names the enrollment it was computed for. The locked step uses
/// it only if the workload's enrollment is still that one, and otherwise does
/// the work itself. A failure is carried along instead of returned, so that it
/// has the same consequence (for example an automatic containment) as before.
enum Prepared {
    Nothing,
    Enrollment(Box<Enrolled>),
    Launch(Enrolled, Result<Staged, String>),
    Artifacts(Enrolled, Result<Identity, String>),
}

/// Which files were read when a workload's images were verified. A file that
/// is replaced or written afterwards differs in one of these.
type Identity = Vec<(u64, u64, u64, i64, i64, i64, i64)>;

fn identity(row: &Workload) -> GuardResult<Identity> {
    let a = &row.enrollment;
    std::iter::once(&a.image)
        .chain(&a.input)
        .map(|path| {
            let meta = fs::symlink_metadata(path)?;
            Ok((
                meta.dev(),
                meta.ino(),
                meta.size(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            ))
        })
        .collect()
}

/// Verify a workload's images and say which files that was true of.
fn verified(config: &Config, row: &Workload) -> GuardResult<Identity> {
    let before = identity(row)?;
    config.validate_enrolled(row)?;
    if identity(row)? != before {
        return Err("policy or base image changed since enrollment".into());
    }
    Ok(before)
}

fn prepare(
    req: &Request,
    registry: &Mutex<Registry>,
    config: &Config,
    uid: u32,
) -> GuardResult<Prepared> {
    if uid != 0 {
        return Ok(Prepared::Nothing);
    }
    let enrolled = |id: Uuid| lock(registry).get(id);
    let text = |error: Box<dyn std::error::Error>| error.to_string();
    Ok(match req {
        Request::Create {
            profile,
            image,
            input,
        } => {
            let (policy_digest, has_input, broker) = config.policy(profile)?;
            if has_input != input.is_some() {
                return Err(
                    "the installed policy determines whether an input volume is required".into(),
                );
            }
            let images = config.data.join("images");
            let image = approved_file(&images, image)?;
            validate_base_image(&image)?;
            let input = input
                .as_deref()
                .map(|name| approved_file(&images, name))
                .transpose()?;
            Prepared::Enrollment(Box::new(Enrolled {
                id: Uuid::new_v4(),
                profile: profile.clone(),
                policy_digest,
                image_digest: digest_file(&image)?,
                image,
                input_digest: input.as_deref().map(digest_file).transpose()?,
                input,
                broker,
            }))
        }
        Request::Start { id } => match enrolled(*id)? {
            Some(row) if row.mode == Mode::Ready => {
                let staged = config.stage(&row).map_err(text);
                Prepared::Launch(row.enrollment, staged)
            }
            _ => Prepared::Nothing,
        },
        Request::Resume { id } => match enrolled(*id)? {
            Some(row) if row.mode == Mode::Paused => {
                let checked = verified(config, &row).map_err(text);
                Prepared::Artifacts(row.enrollment, checked)
            }
            _ => Prepared::Nothing,
        },
        Request::Release { id } => match enrolled(*id)? {
            Some(row) if matches!(row.mode, Mode::Contained | Mode::Terminated) => {
                let checked = verified(config, &row).map_err(text);
                Prepared::Artifacts(row.enrollment, checked)
            }
            _ => Prepared::Nothing,
        },
        _ => Prepared::Nothing,
    })
}

impl Prepared {
    /// Check a workload's artifacts under the lock, reading the images again
    /// only if `prepare` did not already do it for this enrollment.
    fn validate(&self, config: &Config, row: &Workload) -> GuardResult<()> {
        match self {
            Prepared::Artifacts(enrollment, checked) if *enrollment == row.enrollment => {
                config.validate_installed(row)?;
                // The contents were read before this request's turn came.
                // They still count only for the very files that were read.
                if identity(row)? != checked.clone()? {
                    return Err("policy or base image changed since enrollment".into());
                }
                Ok(())
            }
            _ => config.validate_enrolled(row),
        }
    }
}

fn lock(registry: &Mutex<Registry>) -> MutexGuard<'_, Registry> {
    registry.lock().unwrap_or_else(|_| {
        // A request panicked while it held the registry. Ending the daemon is
        // the fail-closed answer: the next start stops every enrolled VM.
        eprintln!("alethic-guardd: registry lock poisoned");
        std::process::abort()
    })
}

/// Delete the private overlay disks left by every launch of one workload.
/// Nothing else removes them: each start creates a new one and a release
/// only forgets its path.
fn remove_overlays(run: &Path, id: Uuid) -> GuardResult<usize> {
    secure_directory(run)?;
    let prefix = format!("{id}-");
    let mut removed = 0;
    for entry in fs::read_dir(run)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(generation) = name
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .and_then(|rest| rest.strip_suffix(".qcow2"))
        else {
            continue;
        };
        if generation.is_empty()
            || !generation.bytes().all(|byte| byte.is_ascii_digit())
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        fs::remove_file(entry.path())?;
        removed += 1;
    }
    if removed > 0 {
        fs::File::open(run)?.sync_all()?;
    }
    Ok(removed)
}

fn broker_request(
    req: Request,
    registry: &mut Registry,
    config: &Config,
    uid: u32,
    fences: &Fences,
) -> GuardResult<Value> {
    let collector = config
        .collector
        .as_ref()
        .ok_or("gateway service disabled")?;
    let binding = registry.gateway_by_uid(uid)?;
    let item = registry.get(binding.id)?.ok_or("unmanaged gateway")?;
    let (digest, _, mediated) = config.policy(&item.enrollment.profile)?;
    if !mediated || digest != item.enrollment.policy_digest {
        return Err("the installed policy changed".into());
    }
    if matches!(
        req,
        Request::BrokerPrepare { .. } | Request::BrokerRedeem { .. } | Request::BrokerCheck { .. }
    ) {
        fences.with_open(binding.id, || Ok(()))?;
        Lifecycle::new(registry, &Libvirt).require_running_boundary(binding.id)?;
    }
    match req {
        Request::BrokerPrepare { request } => Ok(json!(broker::prepare(
            registry, collector, uid, request, fences
        )?)),
        Request::BrokerRedeem { nonce, action } => {
            let session = broker::controller_session(collector)?;
            registry.authenticate_controller_session(nonce, session)?;
            fences.with_open(binding.id, || {
                registry.redeem_grant(nonce, &action, uid, evidence::monotonic_ns()?)
            })?;
            Ok(json!({}))
        }
        Request::BrokerDenial { reason } => {
            let result = match reason {
                BrokerDenial::InvalidSchema => "INVALID_SCHEMA",
                BrokerDenial::UnapprovedFixture => "UNAPPROVED_FIXTURE",
            };
            registry.record_gateway_denial(binding.id, result)?;
            Ok(json!({}))
        }
        Request::BrokerCheck { nonce } => {
            let session = broker::controller_session(collector)?;
            registry.authenticate_controller_session(nonce, session)?;
            fences.with_open(binding.id, || {
                registry.check_dispatch(nonce, uid, evidence::monotonic_ns()?)
            })?;
            Ok(json!({}))
        }
        Request::BrokerFinish { nonce, outcome } => {
            registry.finish(nonce, uid, outcome)?;
            Ok(json!({}))
        }
        _ => Err("host root is required for operator operations".into()),
    }
}

fn attach_gateway(
    registry: &mut Registry,
    config: &Config,
    item: &Workload,
    fences: &Fences,
) -> GuardResult<()> {
    if let Err(error) = fences.with_open(item.enrollment.id, || Ok(())) {
        let _ =
            Lifecycle::new(registry, &Libvirt).contain_because(item.enrollment.id, "FENCE_CLOSED");
        return Err(error);
    }
    if !item.enrollment.broker {
        return Ok(());
    }
    let collector = config.collector.as_ref().ok_or("gateway disabled")?;
    match broker::start(registry, item, collector, &config.socket, fences) {
        Ok(mut child) => {
            let start_time = match registry.bind_gateway_process(item, child.id()) {
                Ok(start_time) => start_time,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = Lifecycle::new(registry, &Libvirt)
                        .contain_because(item.enrollment.id, "GATEWAY_BIND_FAILED");
                    return Err(error);
                }
            };
            let socket = config.socket.clone();
            let id = item.enrollment.id;
            let generation = item.generation;
            let pid = child.id();
            thread::spawn(move || match child.wait() {
                Ok(_) => {
                    let notify = (|| -> GuardResult<()> {
                        let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
                        configure(&stream)?;
                        write_frame(
                            &mut stream,
                            &json!({"command":"reap_gateway","id":id,"generation":generation,
                                    "pid":pid,"start_time":start_time}),
                        )?;
                        Ok(())
                    })();
                    if let Err(error) = notify {
                        eprintln!("gateway exit notification failed: {error}");
                    }
                }
                Err(error) => eprintln!("gateway wait failed: {error}"),
            });
            Ok(())
        }
        Err(error) => {
            let _ = Lifecycle::new(registry, &Libvirt)
                .contain_because(item.enrollment.id, "GATEWAY_START_FAILED");
            Err(error)
        }
    }
}

fn handle(
    req: Request,
    prepared: Prepared,
    registry: &mut Registry,
    config: &Config,
    uid: u32,
    fences: &Fences,
) -> GuardResult<Value> {
    if uid != 0 {
        return broker_request(req, registry, config, uid, fences);
    }
    let vm = Libvirt;
    let mut lifecycle = Lifecycle::new(registry, &vm).with_fences(fences);
    let (result, event) = match req {
        Request::Create { .. } => {
            let Prepared::Enrollment(enrolled) = prepared else {
                return Err("enrollment was not prepared".into());
            };
            let row = registry.enroll(&enrolled)?;
            fences.register(row.enrollment.id)?;
            (
                json!(row),
                Some((row.enrollment.id, "WORKLOAD_ENROLLED", "VERIFIED")),
            )
        }
        Request::Start { id } => {
            lifecycle.status(id)?.ok_or("unmanaged workload")?;
            fences.with_open(id, || Ok(()))?;
            let row = lifecycle.start_guarded(
                id,
                |row| match prepared {
                    Prepared::Launch(enrollment, staged) if enrollment == row.enrollment => {
                        config.overlay_from(row, staged?)
                    }
                    _ => config.overlay(row),
                },
                || fences.with_open(id, || Ok(())),
            )?;
            attach_gateway(registry, config, &row, fences)?;
            (json!(row), Some((id, "WORKLOAD_STARTED", "VERIFIED")))
        }
        Request::Status { id } => (
            lifecycle
                .status(id)?
                .map_or(json!({"mode":"UNMANAGED"}), |row| json!(row)),
            None,
        ),
        Request::Verify { id } => {
            let status = lifecycle.verify(id)?;
            (
                json!({"id": id, "guest_network": status}),
                Some((id, "HOST_NETWORK_OBSERVED", status.as_str())),
            )
        }
        Request::Pause { id } => {
            let row = lifecycle.pause(id)?;
            if let Err(error) = broker::stop(registry, Some(id)) {
                let _ = Lifecycle::new(registry, &vm).contain_because(id, "GATEWAY_STOP_FAILED");
                return Err(error);
            }
            registry.recover_workload_effects(Some(id))?;
            (json!(row), Some((id, "WORKLOAD_PAUSED", "VERIFIED")))
        }
        Request::Resume { id } => {
            lifecycle.status(id)?.ok_or("unmanaged workload")?;
            fences.with_open(id, || Ok(()))?;
            let row = lifecycle.resume_guarded(id, |row| prepared.validate(config, row))?;
            attach_gateway(registry, config, &row, fences)?;
            (json!(row), Some((id, "WORKLOAD_RESUMED", "VERIFIED")))
        }
        Request::Contain { id } | Request::Terminate { id } => {
            let terminate = matches!(req, Request::Terminate { .. });
            lifecycle.status(id)?.ok_or("unmanaged workload")?;
            let latched = fences.cutoff(id, |sandbox| {
                sandbox.map_or(Ok(()), alethic_guardd::network::Sandbox::seal)
            });
            let report = lifecycle.contain(id, terminate)?;
            latched?;
            let mode = if terminate {
                report.shutdown
            } else {
                report.guest_network
            };
            let result = if report.broker_cutoff == alethic_guardd::lifecycle::Observation::Verified
            {
                mode.as_str()
            } else {
                "UNKNOWN"
            };
            (
                json!(report),
                Some((
                    id,
                    if terminate {
                        "WORKLOAD_TERMINATED"
                    } else {
                        "CONTAINMENT_OBSERVED"
                    },
                    result,
                )),
            )
        }
        Request::Release { id } => {
            let verified = fences.release(id, || {
                let row = lifecycle.verify_releasable(id)?;
                prepared.validate(config, &row)?;
                Ok(row)
            })?;
            (
                json!(lifecycle.complete_release(verified)?),
                Some((id, "WORKLOAD_RELEASED", "VERIFIED")),
            )
        }
        Request::Remove { id } => {
            lifecycle.verify_removable(id)?;
            fences.with_open(id, || Ok(()))?;
            if !registry.bindings(Some(id))?.is_empty() {
                return Err("workload still has a gateway binding".into());
            }
            // Disks first: if this stops part way the workload is still
            // enrolled and the request can be repeated.
            let overlays = remove_overlays(&config.data.join("run"), id)?;
            registry.remove(id)?;
            fences.forget(id)?;
            return Ok(json!({"id": id, "mode": "REMOVED", "overlays_removed": overlays}));
        }
        Request::ReapGateway {
            id,
            generation,
            pid,
            start_time,
        } => {
            if registry.has_active_gateway_process(id, generation, pid, start_time)? {
                let report = Lifecycle::new(registry, &vm).contain(id, false)?;
                let status = report.broker_cutoff.as_str();
                (json!(report), Some((id, "GATEWAY_EXIT_OBSERVED", status)))
            } else {
                (json!({}), None)
            }
        }
        Request::EffectStatus { id, request } => (registry.effect_status(id, request)?, None),
        Request::ReconcileReceipt {
            id,
            request,
            key,
            payload_sha256,
        } => {
            registry.reconcile_receipt(id, request, key, &payload_sha256)?;
            (registry.effect_status(id, request)?, None)
        }
        Request::EvidencePage { id, after } => {
            // A removed workload keeps its journal, so it is found by its
            // events once its enrollment is gone.
            let events = registry.observation_page(id, after)?;
            if events.is_empty() && after == 0 && registry.get(id)?.is_none() {
                return Err("unmanaged workload".into());
            }
            (json!({"events": events}), None)
        }
        Request::EvidencePurge {
            id,
            sequence,
            event_hash,
            first_sequence,
        } => {
            let enrolled = registry.get(id)?.is_some();
            let purged = registry.purge_journal(id, sequence, &event_hash, first_sequence)?;
            let removed = purged.events;
            if enrolled {
                eprintln!(
                    "journal of enrolled workload {id} purged before event {sequence} \
                     ({event_hash}): {removed} events"
                );
                // The controller keeps a decision only as a record; nothing
                // reads it again once the daemon holds the permit. Those the
                // deleted events referred to go with them. Any left behind by
                // a failure here go when the workload is removed and purged.
                let controller = config.collector.as_ref().and_then(|collector| {
                    broker::controller_purge_decisions(collector, id, &purged.decisions)
                        .map_err(|error| eprintln!("controller purge for {id}: {error}"))
                        .ok()
                });
                return Ok(
                    json!({"id": id, "events_removed": removed, "kept_from": sequence,
                           "controller_records_removed": controller}),
                );
            }
            eprintln!(
                "journal of removed workload {id} purged: {removed} events, head {event_hash}"
            );
            // The journal is gone either way; the controller's copy of the
            // decisions is reported as unknown if it could not be reached.
            let controller = config.collector.as_ref().and_then(|collector| {
                broker::controller_purge(collector, id)
                    .map_err(|error| eprintln!("controller purge for {id}: {error}"))
                    .ok()
            });
            (
                json!({"id": id, "events_removed": removed,
                       "controller_records_removed": controller}),
                None,
            )
        }
        _ => return Err("broker operations require a bound gateway identity".into()),
    };
    if let Some((id, event_type, status)) = event {
        if let Err(error) = registry.record_host_observation(id, event_type, status) {
            if matches!(event_type, "WORKLOAD_STARTED" | "WORKLOAD_RESUMED") {
                let _ = fences.cutoff(id, |sandbox| {
                    sandbox.map_or(Ok(()), alethic_guardd::network::Sandbox::seal)
                });
                let _ = Lifecycle::new(registry, &vm).contain_because(id, "RECORD_FAILED");
            }
            return Err(error);
        }
    }
    Ok(result)
}

fn load_collector(path: &Path) -> GuardResult<CollectorConfig> {
    let dir = path.parent().ok_or("missing collector config parent")?;
    let file = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid config filename")?;
    let path = approved_file(dir, file)?;
    let metadata = path.metadata()?;
    if metadata.len() > 4096 {
        return Err("collector configuration exceeds maximum size".into());
    }
    let mut config: CollectorConfig = serde_json::from_slice(&fs::read(path)?)?;
    if config.gateway.as_os_str().is_empty() {
        config.gateway = std::env::current_exe()?.with_file_name("alethic-guard-gateway");
    }
    let binary = &config.gateway;
    secure_directory(
        binary
            .parent()
            .ok_or("gateway executable requires a protected parent")?,
    )?;
    let meta = fs::symlink_metadata(binary)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("gateway executable must be trusted host software".into());
    }
    if !config.controller_socket.is_absolute()
        || config
            .ca_file
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
    {
        return Err("expected absolute controller socket and CA paths".into());
    }
    if let Some(ca) = &config.ca_file {
        let file = ca
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid CA filename")?;
        approved_file(ca.parent().ok_or("missing CA file parent")?, file)?;
    }
    let collector = Collector::parse_url(&config.target)?;
    if let Some(delivery) = &config.release_evidence {
        if metadata.mode() & 0o077 != 0 || collector.path != RELEASE_EVIDENCE_PATH {
            return Err(
                "release evidence requires a root-only configuration and release endpoint".into(),
            );
        }
        delivery.body()?;
    }
    collector.resolve(&config.addresses)?;
    Ok(config)
}

fn bind_socket(path: &Path) -> GuardResult<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == 0 => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err("another process owns the configured socket".into());
            }
            fs::remove_file(path)?;
        }
        Ok(_) => return Err("refusing to replace an unexpected socket path".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(UnixListener::bind(path)?)
}

fn require_root() -> GuardResult<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("guardd must run as host root".into());
    }
    Ok(())
}

fn acquire_daemon_lock(state: &Path) -> GuardResult<fs::File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(state.join("guardd.lock"))?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err("expected a private root-owned daemon lock file".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err("Guard state is locked by a running daemon or another recovery".into());
        }
        return Err(error.into());
    }
    Ok(lock)
}

fn fence_directory(state: &Path) -> GuardResult<PathBuf> {
    let path = state.join("emergency");
    match fs::create_dir(&path) {
        Ok(()) => fs::File::open(state)?.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    secure_directory(&path)?;
    Ok(path)
}

fn secure_database(metadata: &fs::Metadata) -> GuardResult<()> {
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err("expected a private root-owned enrollment database".into());
    }
    Ok(())
}

fn recover(id: Uuid, data: &Path) -> GuardResult<()> {
    require_root()?;
    let state = data.join("state");
    secure_directory(&state)?;
    let _lock = acquire_daemon_lock(&state)?;
    let database = state.join("guard.sqlite3");
    secure_database(&fs::symlink_metadata(&database)?)?;
    let mut registry = Registry::open_for_recovery(&database)?;
    let report = registry.recover_host(
        id,
        |id| Fences::new(fence_directory(&state)?).cutoff(id, |_| Ok(())),
        Libvirt::emergency_shutdown,
    )?;
    println!("{}", serde_json::to_string(&report)?);
    if !report.verified() {
        return Err("host recovery was incomplete; inspect the individual observations".into());
    }
    Ok(())
}

fn serve(mut config: Config, collector_path: Option<(&Path, bool)>) -> GuardResult<()> {
    require_root()?;
    let state = config.data.join("state");
    secure_directory(&state)?;
    let _lock = acquire_daemon_lock(&state)?;
    let database = state.join("guard.sqlite3");
    match fs::symlink_metadata(&database) {
        Ok(metadata) => {
            secure_database(&metadata)?;
            let existing = Registry::open_for_recovery(&database)?;
            // Stop VMs left by an earlier daemon before validating anything
            // that only affects future launches or loading the collector.
            for enrollment in existing.all()? {
                let id = enrollment.enrollment.id;
                if let Err(error) = Libvirt::emergency_shutdown(id) {
                    eprintln!("startup VM shutdown for {id}: {error}");
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut registry = Registry::open(&database)?;
    let cutoff = broker::stop(&mut registry, None);
    let reconciliation = Lifecycle::new(&mut registry, &Libvirt).reconcile();
    cutoff?;
    reconciliation?;
    registry.recover_effects()?;

    for directory in [
        &config.policies,
        &config.data.join("run"),
        &config
            .socket
            .parent()
            .ok_or("missing socket parent")?
            .to_path_buf(),
    ] {
        if !directory.is_absolute() {
            return Err("daemon paths must be absolute".into());
        }
        secure_directory(directory)?;
    }
    config.emulator_uid = emulator_uid()?;
    let artifacts = config.data.join("run/artifacts");
    match fs::create_dir(&artifacts) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    secure_directory(&artifacts)?;
    alethic_guardd::artifact::restrict_to_emulator(&artifacts, config.emulator_uid)?;
    if let Some((path, optional)) = collector_path {
        config.collector = match fs::symlink_metadata(path) {
            Ok(_) => Some(load_collector(path)?),
            Err(error) if optional && error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
    }

    let fences = Arc::new(Fences::new(fence_directory(&state)?));
    // Startup closes every previous broker binding before serving either socket.
    for row in registry.all()? {
        fences.register(row.enrollment.id)?;
    }
    let cutoff_path = emergency::socket_path(&config.socket)?;
    let cutoff_listener = bind_socket(&cutoff_path)?;
    fs::set_permissions(&cutoff_path, fs::Permissions::from_mode(0o600))?;
    let listener = bind_socket(&config.socket)?;
    let mode = if config.collector.is_some() {
        let path = std::ffi::CString::new(config.socket.as_os_str().as_encoded_bytes())?;
        if unsafe { libc::chown(path.as_ptr(), 0, BROKER_GROUP) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        0o660
    } else {
        0o600
    };
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(mode))?;
    let cutoff_fences = Arc::clone(&fences);
    thread::spawn(move || emergency::serve(cutoff_listener, &cutoff_fences));
    let registry = Arc::new(Mutex::new(registry));
    let config = Arc::new(config);
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        // A failed accept (a client that vanished, a momentary descriptor
        // shortage) concerns one connection. Returning it would end the
        // daemon, and the restart that follows shuts down every enrolled VM.
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("operator accept failed: {error}");
                thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
        };
        // Each connection gets a thread, so a slow client or a request that
        // is hashing an image delays nobody. At the limit, and if a thread
        // cannot be started, connections wait their turn here instead.
        if active.fetch_add(1, Ordering::SeqCst) < MAX_CONNECTIONS {
            let (registry, config, fences, counter) = (
                Arc::clone(&registry),
                Arc::clone(&config),
                Arc::clone(&fences),
                Arc::clone(&active),
            );
            let handed = stream.try_clone().and_then(|stream| {
                thread::Builder::new().spawn(move || {
                    answer(stream, &registry, &config, &fences);
                    counter.fetch_sub(1, Ordering::SeqCst);
                })
            });
            match handed {
                Ok(_) => continue,
                Err(error) => eprintln!("operator connection thread: {error}"),
            }
        }
        answer(stream, &registry, &config, &fences);
        active.fetch_sub(1, Ordering::SeqCst);
    }
    Ok(())
}

const MAX_CONNECTIONS: usize = 64;

/// A request that panics ends the daemon, as it did when requests were served
/// on the main thread. Carrying on with a thread missing would leave state
/// half written; a restart stops every enrolled VM and reconciles.
struct AbortOnPanic;

impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("alethic-guardd: a request panicked");
            std::process::abort();
        }
    }
}

/// True once the client has closed its end and will not read an answer.
fn hung_up(stream: &UnixStream) -> bool {
    let mut poll = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut poll, 1, 0) };
    ready > 0 && poll.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0
}

/// Serve one connection: one request, one answer. Only `handle` runs under
/// the registry lock.
fn answer(mut stream: UnixStream, registry: &Mutex<Registry>, config: &Config, fences: &Fences) {
    let _fatal = AbortOnPanic;
    let request = configure(&stream).and_then(|_| {
        let peer = peer_credentials(&stream)?;
        if peer.uid != 0 {
            let registry = lock(registry);
            let binding = registry.gateway_by_uid(peer.uid)?;
            registry.require_gateway_process(binding, peer)?;
        }
        let request: Request = read_frame(&stream)?;
        let prepared = prepare(&request, registry, config, peer.uid)?;
        let mut registry = lock(registry);
        if peer.uid != 0 {
            // Again, now that nothing can change underneath: while this
            // request waited, its gateway may have been stopped and the
            // identity handed to the next launch.
            let binding = registry.gateway_by_uid(peer.uid)?;
            registry.require_gateway_process(binding, peer)?;
        }
        // A gateway that stopped waiting has already told its guest the
        // request failed. Admitting the effect now would journal one that is
        // never sent, and its failure report can overtake this request.
        if matches!(request, Request::BrokerRedeem { .. }) && hung_up(&stream) {
            return Err("the gateway stopped waiting for this redemption".into());
        }
        handle(request, prepared, &mut registry, config, peer.uid, fences)
    });
    let envelope = match request {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    };
    if let Err(error) = write_frame(&mut stream, &envelope) {
        eprintln!("operator response failed: {error}");
    }
}

fn emulator_uid() -> GuardResult<u32> {
    let account = alethic_guardd::vm::command_with_timeout(
        "3s",
        "/usr/bin/getent",
        &[OsStr::new("passwd"), OsStr::new("libvirt-qemu")],
        None,
    )?;
    let mut fields = account.trim_end().split(':');
    if fields.next() != Some("libvirt-qemu") {
        return Err("expected the installed libvirt-qemu service account".into());
    }
    let uid = fields
        .nth(1)
        .ok_or("missing emulator UID")?
        .parse::<u32>()?;
    if uid == 0 || uid == u32::MAX {
        return Err("invalid emulator UID".into());
    }
    Ok(uid)
}

fn run() -> GuardResult<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.first(), Some(flag) if flag == "--recover") {
        let [_, id, data @ ..] = args.as_slice() else {
            return Err("usage: alethic-guardd --recover WORKLOAD_ID [DATA_DIR]".into());
        };
        let dir = match data {
            [] => Path::new("/var/lib/alethic-guard"),
            [dir] => Path::new(dir),
            _ => return Err("usage: alethic-guardd --recover WORKLOAD_ID [DATA_DIR]".into()),
        };
        return recover(id.to_str().ok_or("invalid workload ID")?.parse()?, dir);
    }
    let installed = matches!(args.as_slice(), [flag] if flag == "--installed");
    let collector_path = match args.as_slice() {
        [_] if installed => Some((Path::new("/etc/alethic-guard/collector.json"), true)),
        [_, _, _, collector] => Some((Path::new(collector), false)),
        _ => None,
    };
    let config =
        match if installed { &[] } else { args.as_slice() } {
            [] => Config {
                data: "/var/lib/alethic-guard".into(),
                policies: "/etc/alethic-guard/policies".into(),
                socket: "/run/alethic-guard/operator.sock".into(),
                collector: None,
                emulator_uid: 0,
            },
            [data, policies, socket, ..] if args.len() <= 4 => Config {
                data: data.into(),
                policies: policies.into(),
                socket: socket.into(),
                collector: None,
                emulator_uid: 0,
            },
            _ => return Err(
                "usage: alethic-guardd [--installed | DATA_DIR POLICY_DIR OPERATOR_SOCKET [COLLECTOR_CONFIG]]"
                    .into(),
            ),
        };
    serve(config, collector_path)
}

fn main() -> std::process::ExitCode {
    // Secure permissions on database sidecars, private overlays and the socket
    // before any file is created. libvirt grants its emulator scoped disk access.
    unsafe {
        libc::umask(0o077);
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("alethic-guardd: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
