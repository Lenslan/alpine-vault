use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::backup::{self, LastRunReport, VerifyReport};
use crate::cloud_sync::SyncStats;
use crate::config::{self, Config};
use crate::doctor::{self, DoctorCheck};
use crate::notify::{self, ChannelOutcome, NotifySeverity};
use crate::platform::TargetOs;
use crate::repo::{ResticRuntimeTuning, SnapshotInfo};
use crate::restore_alpine::{self, AlpineRestoreOptions, AlpineRestoreSummary};
use crate::restore_macos::{self, MacOsRestoreOptions, MacOsRestoreSummary};
use crate::runner::CommandRunner;

const DEFAULT_ALPINE_META_DIR: &str = "/var/backups/alpine-vault/meta";

/// Returns the default configuration file path for the given operating system:
/// - macOS: `~/.config/alpine-vault/config.toml` (resolved via `$HOME`)
/// - Linux / Other: `/etc/alpine-vault/config.toml`
pub fn default_config_path(os: TargetOs) -> PathBuf {
    match os {
        TargetOs::MacOs => std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("alpine-vault")
                    .join("config.toml")
            })
            .unwrap_or_else(|| PathBuf::from("/etc/alpine-vault/config.toml")),
        TargetOs::Alpine | TargetOs::Linux | TargetOs::Other => {
            PathBuf::from("/etc/alpine-vault/config.toml")
        }
    }
}

fn resolve_config_path(explicit: Option<&PathBuf>, os: TargetOs) -> PathBuf {
    explicit
        .cloned()
        .unwrap_or_else(|| default_config_path(os))
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Configuration validation failure (exit code 2).
    #[error("{message}")]
    ConfigValidation {
        message: String,
        already_printed: bool,
    },
    /// Health check or verification check failure (exit code 1).
    #[error("{message}")]
    CheckFailed {
        message: String,
        already_printed: bool,
    },
    /// General runtime error (exit code 1).
    #[error(transparent)]
    Runtime(#[from] anyhow::Error),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::ConfigValidation { .. } => 2,
            Self::CheckFailed { .. } | Self::Runtime(_) => 1,
        }
    }

    pub fn already_printed(&self) -> bool {
        match self {
            Self::ConfigValidation {
                already_printed, ..
            }
            | Self::CheckFailed {
                already_printed, ..
            } => *already_printed,
            Self::Runtime(_) => false,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "alpine-vault",
    version,
    about = "Cross-platform Alpine Linux & macOS encrypted incremental backup and disaster recovery tool for CloudDrive2/BaiduNetdisk"
)]
pub struct Cli {
    /// Enable verbose debug logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize Restic repository or write an example configuration template
    Init {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Write a platform-appropriate example config file instead of initializing a repository
        #[arg(long)]
        write_example: bool,

        /// Overwrite an existing configuration file when used with --write-example
        #[arg(long)]
        force: bool,
    },

    /// Configuration utilities
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Execute the 6-stage encrypted incremental backup pipeline
    Backup {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Skip Stage 6 CloudDrive2 incremental sync
        #[arg(long)]
        skip_sync: bool,

        /// Skip Stage 5 retention pruning (`restic forget --prune`)
        #[arg(long)]
        skip_prune: bool,

        /// Run pre-flight checks and log backup plan without modifying data or stopping services
        #[arg(long)]
        dry_run: bool,

        /// Suppress built-in notifications for this run
        #[arg(long)]
        no_notify: bool,
    },

    /// Manually sync local Restic repository to CloudDrive2 target (local-mirror mode)
    Sync {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Preview sync plan without uploading or deleting remote files
        #[arg(long)]
        dry_run: bool,

        /// Verify SHA-256 of existing remote files with matching sizes and re-upload any corrupted files
        #[arg(long)]
        verify_existing: bool,

        /// Optional pack subset for --verify-existing (e.g. "10%", "1/20") to rotate SHA-256 repair across runs
        #[arg(long, requires = "verify_existing")]
        subset: Option<String>,

        /// Delete stale remote files even when `cloud.defer_delete = true`
        #[arg(long)]
        prune_remote: bool,

        /// Suppress built-in notifications for this run
        #[arg(long)]
        no_notify: bool,
    },

    /// Verify Restic repository integrity and CloudDrive2 mirror consistency
    Verify {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Override repository.check_read_subset (e.g. "5%", "1/20", "2G")
        #[arg(long)]
        subset: Option<String>,

        /// Force SHA-256 verification of every remote file (including all pack files), overriding verify_mode and sampling
        #[arg(long)]
        full_hash: bool,

        /// Override notify_on_verify to send results even when verification passes (still respects notify.enabled & channel min_level)
        #[arg(long, conflicts_with = "no_notify")]
        notify: bool,

        /// Suppress built-in notifications for this run
        #[arg(long, conflicts_with = "notify")]
        no_notify: bool,
    },

    /// Remove stale locks from the active Restic repository
    Unlock {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Skip acquiring the local exclusive FileLock before running `restic unlock`
        #[arg(long)]
        force: bool,
    },

    /// Restart any orphaned quiesced services left stopped after an interrupted backup
    #[command(name = "recover-services")]
    RecoverServices {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },

    /// List snapshots in the active repository or remote CloudDrive2 mirror
    List {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Query snapshots from the remote CloudDrive2 target repository
        #[arg(long)]
        cloud: bool,
    },

    /// Run 7-point environment, repository, CloudDrive2, and last-run health diagnostics
    Doctor {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Emit diagnostics as JSON
        #[arg(long)]
        json: bool,

        /// Override notify_on_doctor to send results even when all checks pass (still respects notify.enabled & channel min_level)
        #[arg(long, conflicts_with = "no_notify")]
        notify: bool,

        /// Suppress built-in notifications for this run
        #[arg(long, conflicts_with = "notify")]
        no_notify: bool,
    },

    /// Notification system utilities
    Notify {
        #[command(subcommand)]
        action: NotifyAction,
    },

    /// Restore an Alpine Linux snapshot 1:1 onto a mounted target root filesystem
    #[command(name = "restore-alpine")]
    RestoreAlpine {
        /// Path to Restic repository (local, USB, or CloudDrive2 mount)
        #[arg(long)]
        repo: String,

        /// Path to Restic passphrase file
        #[arg(long)]
        password_file: String,

        /// Mounted target root filesystem directory (e.g. /mnt/target)
        #[arg(long)]
        target: PathBuf,

        /// Snapshot ID or "latest"
        #[arg(long, default_value = "latest")]
        snapshot: String,

        /// Filter snapshots by hostname when resolving `--snapshot latest` in multi-host repositories
        #[arg(long)]
        host: Option<String>,

        /// Metadata directory path recorded inside the snapshot
        #[arg(long, default_value = DEFAULT_ALPINE_META_DIR)]
        meta_dir: String,

        /// Target block device for BIOS GRUB or syslinux MBR installation (e.g. /dev/sda)
        #[arg(long)]
        boot_disk: Option<String>,

        /// EFI System Partition directory (e.g. /mnt/target/boot/efi)
        #[arg(long)]
        efi_dir: Option<PathBuf>,

        /// Skip chroot mkinitfs and bootloader repair
        #[arg(long)]
        skip_bootloader: bool,

        /// Comment out unmatched real disk/swap block-device entries in restored /etc/fstab
        #[arg(long)]
        comment_unmatched_fstab: bool,

        /// Remove restored `<target>/<meta_dir>/docker/volume_archives/` after Docker volume archives are extracted
        #[arg(long)]
        cleanup_archives: bool,

        /// Replacement LUKS container UUID for `cryptroot=UUID=...` kernel boot parameters
        #[arg(long)]
        cryptroot_uuid: Option<String>,

        /// Replacement swap UUID for `resume=UUID=...` kernel boot parameters
        #[arg(long)]
        resume_uuid: Option<String>,

        /// Optional per-volume timeout in seconds for Docker volume tar extraction (0 = no timeout)
        #[arg(long, default_value_t = 0)]
        volume_timeout_secs: u64,

        /// Optional Go GOGC percentage passed to Restic (0 = default 100; e.g. 20 on low-RAM Live ISOs)
        #[arg(long, default_value_t = 0)]
        gogc: u32,

        /// Optional Go GOMEMLIMIT soft cap passed to Restic (e.g. "512MiB", "1GiB")
        #[arg(long)]
        gomemlimit: Option<String>,

        /// Optional Go GOMAXPROCS CPU thread cap passed to Restic (0 = Restic default)
        #[arg(long, default_value_t = 0)]
        gomaxprocs: u32,

        /// Verify snapshot metadata and target mounts without modifying the target disk
        #[arg(long)]
        dry_run: bool,

        /// Skip interactive YES confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Restore an Alpine or macOS snapshot onto macOS with Docker volume/compose migration
    #[command(name = "restore-macos")]
    RestoreMacos {
        /// Path to Restic repository (local, USB, or CloudDrive2 mount)
        #[arg(long)]
        repo: String,

        /// Path to Restic passphrase file
        #[arg(long)]
        password_file: String,

        /// Destination directory for restored files, metadata, compose file, and report
        #[arg(long)]
        dest: PathBuf,

        /// Snapshot ID or "latest"
        #[arg(long, default_value = "latest")]
        snapshot: String,

        /// Filter snapshots by hostname when resolving `--snapshot latest` in multi-host repositories
        #[arg(long)]
        host: Option<String>,

        /// Optional metadata directory path recorded inside the snapshot
        #[arg(long)]
        meta_dir: Option<String>,

        /// Local Restic cache directory to accelerate restore from CloudDrive2/FUSE mounts
        #[arg(long)]
        cache_dir: Option<String>,

        /// Remove `<dest>/meta/docker/volume_archives/` after named volumes are imported successfully
        #[arg(long)]
        cleanup_archives: bool,

        /// Inject `platform: linux/amd64` into remapped compose services (Apple Silicon compatibility)
        #[arg(long)]
        force_amd64: bool,

        /// Do not run `docker compose up -d` automatically after restore
        #[arg(long)]
        no_start: bool,

        /// Inspect snapshot metadata and preview restore plan without modifying destination or Docker
        #[arg(long)]
        dry_run: bool,

        /// Helper container image used to import Docker named volumes
        #[arg(long, default_value = "alpine:latest")]
        helper_image: String,

        /// Wipe and overwrite existing Docker named volumes instead of aborting
        #[arg(long)]
        overwrite_volumes: bool,

        /// Optional per-volume timeout in seconds for Docker volume import/verification (0 = no timeout)
        #[arg(long, default_value_t = 0)]
        volume_timeout_secs: u64,

        /// Optional Go GOGC percentage passed to Restic (0 = default 100; e.g. 20 on low-RAM hosts)
        #[arg(long, default_value_t = 0)]
        gogc: u32,

        /// Optional Go GOMEMLIMIT soft cap passed to Restic (e.g. "512MiB", "1GiB")
        #[arg(long)]
        gomemlimit: Option<String>,

        /// Optional Go GOMAXPROCS CPU thread cap passed to Restic (0 = Restic default)
        #[arg(long, default_value_t = 0)]
        gomaxprocs: u32,

        /// Additional snapshot paths to extract into `<dest>/fs` (repeatable)
        #[arg(long = "include")]
        extra_includes: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NotifySeverityArg {
    Success,
    Warning,
    Error,
    Critical,
}

impl From<NotifySeverityArg> for NotifySeverity {
    fn from(arg: NotifySeverityArg) -> Self {
        match arg {
            NotifySeverityArg::Success => NotifySeverity::Success,
            NotifySeverityArg::Warning => NotifySeverity::Warning,
            NotifySeverityArg::Error => NotifySeverity::Error,
            NotifySeverityArg::Critical => NotifySeverity::Critical,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum NotifyAction {
    /// Send a synthetic [TEST] notification to configured channels to verify connectivity and formatting
    Test {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Send only to a single named channel (case-insensitive)
        #[arg(long)]
        channel: Option<String>,

        /// Severity level to simulate in the test notification
        #[arg(long, value_enum, default_value_t = NotifySeverityArg::Success)]
        level: NotifySeverityArg,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Parse and validate configuration across syntax, semantic, and filesystem layers
    Check {
        /// Path to configuration TOML file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Treat warnings as validation errors (exit code 2)
        #[arg(long)]
        strict: bool,

        /// Emit validation report as JSON
        #[arg(long)]
        json: bool,
    },
}

/// Executes a parsed CLI command using the provided `CommandRunner` and `TargetOs`.
pub fn execute(cli: Cli, runner: &dyn CommandRunner, os: TargetOs) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    execute_with_io(cli, runner, os, &mut reader, &mut stdout)
}

pub(crate) fn execute_with_io(
    cli: Cli,
    runner: &dyn CommandRunner,
    os: TargetOs,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<(), CliError> {
    // Defer cooperative SIGINT/SIGTERM interception on interactive `restore-alpine` until after
    // the `Type YES` prompt completes so Ctrl-C terminates immediately instead of hanging inside
    // `BufRead::read_line`'s EINTR retry loop (A1).
    let defer_signal_handler = matches!(
        cli.command,
        Commands::RestoreAlpine {
            dry_run: false,
            yes: false,
            ..
        }
    );
    if !defer_signal_handler {
        let _ = crate::lock::ShutdownFlag::install_signal_handler();
    }

    match cli.command {
        Commands::Init {
            config,
            write_example,
            force,
        } => {
            let path = resolve_config_path(config.as_ref(), os);
            if write_example {
                write_example_config(&path, os, force)?;
                return Ok(());
            }
            let cfg = load_validated_config(&path, os)?;
            let summary = backup::run_init(runner, &cfg, os)?;
            println!("{summary}");
            Ok(())
        }

        Commands::Config { action } => match action {
            ConfigAction::Check {
                config,
                strict,
                json,
            } => {
                let path = resolve_config_path(config.as_ref(), os);
                let (_cfg, report) = config::load_and_validate(&path, os);
                if json {
                    let rendered = serde_json::to_string_pretty(&report)
                        .context("failed to serialize validation report as JSON")?;
                    println!("{rendered}");
                } else {
                    println!("{}", report.format_human());
                }
                if report.is_ok(strict) {
                    Ok(())
                } else {
                    Err(CliError::ConfigValidation {
                        message: "configuration validation failed".to_string(),
                        already_printed: true,
                    })
                }
            }
        },

        Commands::Backup {
            config,
            skip_sync,
            skip_prune,
            dry_run,
            no_notify,
        } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            let report = backup::run_backup_with_notify(
                runner, &cfg, os, skip_sync, skip_prune, dry_run, no_notify, None,
            )?;
            println!("{}", format_backup_summary(&report));
            Ok(())
        }

        Commands::Sync {
            config,
            dry_run,
            verify_existing,
            subset,
            prune_remote,
            no_notify,
        } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            if let Some(ref spec) = subset {
                if !config::is_valid_sync_subset(spec) {
                    return Err(CliError::ConfigValidation {
                        message: format!(
                            "invalid --subset value '{spec}': use '<1..=100>%' or '<N>/<M>' (byte-size specs are not supported for sync)"
                        ),
                        already_printed: false,
                    });
                }
            }
            let stats = backup::run_sync_with_notify(
                runner,
                &cfg,
                os,
                dry_run,
                verify_existing,
                subset.as_deref(),
                prune_remote,
                no_notify,
                None,
            )?;
            println!("{}", format_sync_summary(&stats, dry_run));
            Ok(())
        }

        Commands::Verify {
            config,
            subset,
            full_hash,
            notify,
            no_notify,
        } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            if let Some(ref spec) = subset {
                if !config::is_valid_restic_subset(spec) {
                    return Err(CliError::ConfigValidation {
                        message: format!(
                            "invalid --subset value '{spec}': use '<1..=100>%', '<N>/<M>', or '<N><K|M|G|T>'"
                        ),
                        already_printed: false,
                    });
                }
            }
            let notify_override = if notify {
                Some(true)
            } else if no_notify {
                Some(false)
            } else {
                None
            };
            let report = backup::run_verify_with_notify(
                runner,
                &cfg,
                os,
                subset.as_deref(),
                full_hash,
                notify_override,
                None,
            )?;
            println!("{}", format_verify_report(&report, cfg.cloud.defer_delete));
            if report
                .mirror_diff
                .as_ref()
                .is_some_and(|d| !d.is_clean_with_defer_delete(cfg.cloud.defer_delete))
            {
                return Err(CliError::CheckFailed {
                    message: "cloud mirror verification detected discrepancies".to_string(),
                    already_printed: true,
                });
            }
            Ok(())
        }

        Commands::Unlock { config, force } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            let output = backup::run_unlock(runner, &cfg, os, force)?;
            let trimmed = output.trim();
            if trimmed.is_empty() {
                println!("Repository locks removed.");
            } else {
                println!("{trimmed}");
            }
            Ok(())
        }

        Commands::RecoverServices { config } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            let recovered = backup::run_recover_services(runner, &cfg, os)?;
            if recovered {
                println!("Successfully restarted all orphaned quiesced services.");
            } else {
                println!("No orphaned quiesced services found.");
            }
            Ok(())
        }

        Commands::List { config, cloud } => {
            let path = resolve_config_path(config.as_ref(), os);
            let cfg = load_validated_config(&path, os)?;
            let snapshots = backup::run_list(runner, &cfg, os, cloud)?;
            println!("{}", format_snapshots_table(&snapshots));
            Ok(())
        }

        Commands::Doctor {
            config,
            json,
            notify,
            no_notify,
        } => {
            let path = resolve_config_path(config.as_ref(), os);
            let notify_override = if notify {
                Some(true)
            } else if no_notify {
                Some(false)
            } else {
                None
            };
            let checks = doctor::run_doctor_with_notify(runner, &path, os, notify_override, None);
            if json {
                let rendered = serde_json::to_string_pretty(&checks)
                    .context("failed to serialize doctor checks as JSON")?;
                println!("{rendered}");
            } else {
                println!("{}", format_doctor_table(&checks));
            }
            if checks.iter().all(|c| c.ok) {
                Ok(())
            } else {
                Err(CliError::CheckFailed {
                    message: "one or more doctor checks failed".to_string(),
                    already_printed: true,
                })
            }
        }

        Commands::Notify { action } => match action {
            NotifyAction::Test {
                config,
                channel,
                level,
            } => {
                let path = resolve_config_path(config.as_ref(), os);
                let cfg = load_validated_config(&path, os)?;
                let host_id = backup::resolve_host_id(runner, &cfg, os)
                    .unwrap_or_else(|| "unknown-host".to_string());
                let outcomes = notify::run_notify_test(
                    &cfg,
                    host_id,
                    os,
                    channel.as_deref(),
                    level.into(),
                )
                .map_err(|message| CliError::ConfigValidation {
                    message,
                    already_printed: false,
                })?;
                println!("{}", format_notify_outcomes(&outcomes));
                if outcomes.iter().all(|o| o.ok) {
                    Ok(())
                } else {
                    Err(CliError::CheckFailed {
                        message: "one or more notification channels failed".to_string(),
                        already_printed: true,
                    })
                }
            }
        },

        Commands::RestoreAlpine {
            repo,
            password_file,
            target,
            snapshot,
            host,
            meta_dir,
            boot_disk,
            efi_dir,
            skip_bootloader,
            comment_unmatched_fstab,
            cleanup_archives,
            cryptroot_uuid,
            resume_uuid,
            volume_timeout_secs,
            gogc,
            gomemlimit,
            gomaxprocs,
            dry_run,
            yes,
        } => {
            if let Some(ref limit) = gomemlimit {
                if !limit.trim().is_empty() && !config::is_valid_gomemlimit(limit) {
                    return Err(CliError::ConfigValidation {
                        message: format!(
                            "invalid --gomemlimit value '{limit}': use e.g. '512MiB', '1GiB'"
                        ),
                        already_printed: false,
                    });
                }
            }
            let tuning = ResticRuntimeTuning {
                gomaxprocs,
                gogc,
                gomemlimit,
            };
            let mut opts = AlpineRestoreOptions {
                repo,
                password_file,
                target,
                snapshot,
                host,
                meta_dir,
                boot_disk,
                efi_dir,
                skip_bootloader,
                comment_unmatched_fstab,
                cleanup_archives,
                cryptroot_uuid,
                resume_uuid,
                volume_timeout_secs,
                dry_run,
                yes,
            };

            let mut pre_resolved_meta_tag: Option<String> = None;
            let mut pre_resolved_tag_known = false;
            if !opts.dry_run && !opts.yes {
                // Fail fast on obvious invalid local options BEFORE prompting for YES.
                restore_alpine::validate_restore_target_path(&opts.target)?;
                if let Some(ref bd) = opts.boot_disk {
                    restore_alpine::validate_boot_disk_path(bd)?;
                }
                config::validate_restore_password_file(&opts.password_file)?;

                let resolved_snap = best_effort_resolve_snapshot_info(runner, &opts, &tuning);
                if crate::lock::is_shutdown_requested() {
                    return Err(CliError::CheckFailed {
                        message: "restore aborted by termination signal".to_string(),
                        already_printed: false,
                    });
                }
                let confirmed = prompt_alpine_restore_confirmation(
                    &opts,
                    resolved_snap.as_ref(),
                    reader,
                    writer,
                )?;
                if !confirmed {
                    let _ = writeln!(
                        writer,
                        "Restore aborted: confirmation did not match 'YES'."
                    );
                    return Err(CliError::CheckFailed {
                        message: "restore aborted: confirmation did not match 'YES'".to_string(),
                        already_printed: true,
                    });
                }
                let _ = crate::lock::ShutdownFlag::install_signal_handler();
                // Pin `--snapshot latest` to the exact resolved snapshot ID shown to the operator
                // during confirmation so a concurrent backup in a shared repo cannot swap it (TOCTOU),
                // and forward its `meta_dir:` tag to avoid a second `restic snapshots` call (C16).
                if let Some(snap) = resolved_snap.filter(|s| !s.id.trim().is_empty()) {
                    pre_resolved_meta_tag = crate::repo::snapshot_info_meta_dir_tag(&snap);
                    pre_resolved_tag_known = true;
                    if opts.snapshot.trim().eq_ignore_ascii_case("latest") {
                        opts.snapshot = snap.id;
                    }
                }
                opts.yes = true;
            }

            let summary = restore_alpine::run_restore_alpine_with_tuning_and_tag(
                runner,
                &opts,
                &tuning,
                pre_resolved_meta_tag.as_deref(),
                pre_resolved_tag_known,
            )?;
            println!("{}", format_alpine_restore_summary(&summary));
            Ok(())
        }

        Commands::RestoreMacos {
            repo,
            password_file,
            dest,
            snapshot,
            host,
            meta_dir,
            cache_dir,
            cleanup_archives,
            force_amd64,
            no_start,
            dry_run,
            helper_image,
            overwrite_volumes,
            volume_timeout_secs,
            gogc,
            gomemlimit,
            gomaxprocs,
            extra_includes,
        } => {
            if let Some(ref limit) = gomemlimit {
                if !limit.trim().is_empty() && !config::is_valid_gomemlimit(limit) {
                    return Err(CliError::ConfigValidation {
                        message: format!(
                            "invalid --gomemlimit value '{limit}': use e.g. '512MiB', '1GiB'"
                        ),
                        already_printed: false,
                    });
                }
            }
            let tuning = ResticRuntimeTuning {
                gomaxprocs,
                gogc,
                gomemlimit,
            };
            let opts = MacOsRestoreOptions {
                repo,
                password_file,
                dest,
                snapshot,
                host,
                meta_dir,
                cache_dir,
                cleanup_archives,
                force_amd64,
                no_start,
                dry_run,
                helper_image,
                overwrite_volumes,
                volume_timeout_secs,
                extra_includes,
            };
            let summary = restore_macos::run_restore_macos_with_tuning(runner, &opts, &tuning)?;
            println!("{}", format_macos_restore_summary(&summary));
            Ok(())
        }
    }
}

fn load_validated_config(path: &Path, os: TargetOs) -> Result<Config, CliError> {
    let (maybe_cfg, report) = config::load_and_validate(path, os);
    if report.has_errors() {
        eprintln!("{}", report.format_human());
        return Err(CliError::ConfigValidation {
            message: format!("configuration validation failed for '{}'", path.display()),
            already_printed: true,
        });
    }
    let Some(cfg) = maybe_cfg else {
        eprintln!("{}", report.format_human());
        return Err(CliError::ConfigValidation {
            message: format!("configuration validation failed for '{}'", path.display()),
            already_printed: true,
        });
    };
    if report.has_warnings() {
        eprintln!("{}", report.format_human());
    }
    Ok(cfg)
}

fn render_example_toml_for_os(os: TargetOs, home: Option<&str>) -> String {
    let base = config::example_toml(os);
    if os == TargetOs::MacOs {
        if let Some(raw_home) = home {
            let trimmed = raw_home.trim().trim_end_matches('/');
            if !trimmed.is_empty() && trimmed.starts_with('/') {
                return base.replace("/Users/admin", trimmed);
            }
        }
    }
    base.to_string()
}

fn write_example_config(path: &Path, os: TargetOs, force: bool) -> Result<()> {
    // M11: Use `symlink_metadata` so dangling/existing symlinks are always refused (never followed
    // or truncated into an unintended target).
    if let Ok(sym_meta) = fs::symlink_metadata(path) {
        if sym_meta.file_type().is_symlink() {
            bail!(
                "refusing to write example config to symbolic link '{}'; remove the symlink or choose a regular file path",
                path.display()
            );
        }
        if !force {
            bail!(
                "config file '{}' already exists; pass --force to overwrite",
                path.display()
            );
        }
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // R2-A3: Record all missing ancestor directories before creation and tighten every newly
        // created component to `0700` on Unix so `umask 0002` (User Private Groups) never leaves
        // a newly created intermediate directory (e.g. `~/.config`) group-writable and rejected by
        // `alpine-vault config check`.
        let mut missing_dirs: Vec<PathBuf> = Vec::new();
        let mut probe = Some(parent);
        while let Some(dir) = probe {
            if dir.as_os_str().is_empty() || dir.exists() {
                break;
            }
            missing_dirs.push(dir.to_path_buf());
            probe = dir.parent();
        }
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create parent directory '{}' for example config",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in missing_dirs.iter().rev() {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        #[cfg(not(unix))]
        let _ = missing_dirs;
    }
    let current_home = std::env::var("HOME").ok();
    let content = render_example_toml_for_os(os, current_home.as_deref());
    // L2: When `force == true`, write to an exclusive 0600 sibling tempfile and atomically
    // `persist(path)` so a symlink planted between `symlink_metadata` and open can never be
    // followed/truncated, and `--force` overwrites are atomic.
    if force {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".alpine-vault-example-config-")
            .suffix(".tmp")
            .tempfile_in(parent)
            .with_context(|| {
                format!(
                    "failed to create temporary file in '{}' for example config",
                    parent.display()
                )
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to set 0600 permissions on temporary example config in '{}'",
                        parent.display()
                    )
                })?;
        }
        tmp.write_all(content.as_bytes())
            .with_context(|| format!("failed to write example config to '{}'", path.display()))?;
        tmp.as_file()
            .flush()
            .with_context(|| format!("failed to flush example config to '{}'", path.display()))?;
        tmp.persist(path).map_err(|err| {
            anyhow::Error::new(err.error)
                .context(format!("failed to persist example config to '{}'", path.display()))
        })?;
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("failed to write example config to '{}'", path.display()))?;
            file.write_all(content.as_bytes()).with_context(|| {
                format!("failed to write example config to '{}'", path.display())
            })?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to set 0600 permissions on example config '{}'",
                        path.display()
                    )
                })?;
        }
        #[cfg(not(unix))]
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("failed to write example config to '{}'", path.display()))?;
            file.write_all(content.as_bytes()).with_context(|| {
                format!("failed to write example config to '{}'", path.display())
            })?;
        }
    }

    let default_key_path = if os == TargetOs::MacOs {
        "~/.config/alpine-vault/restic.key"
    } else {
        "/etc/alpine-vault/restic.key"
    };

    println!("Wrote example configuration to '{}'.", path.display());
    println!("\nNext steps:");
    println!("  1. Edit '{}' to match your paths and CloudDrive2 mount.", path.display());
    println!("  2. Create your Restic encryption key file and lock down permissions:");
    println!("       (umask 077; openssl rand -base64 48 > {default_key_path}) && chmod 600 {default_key_path}");
    println!("     Back up that key file off-device immediately!");
    println!("  3. Validate your configuration:");
    println!("       alpine-vault config check -c {}", path.display());
    println!("  4. Initialize the repository:");
    println!("       alpine-vault init -c {}", path.display());
    Ok(())
}

fn best_effort_resolve_snapshot_info(
    runner: &dyn CommandRunner,
    opts: &AlpineRestoreOptions,
    tuning: &ResticRuntimeTuning,
) -> Option<SnapshotInfo> {
    let target = opts.snapshot.trim();
    if target.is_empty() || !runner.which("restic") || !Path::new(&opts.password_file).exists() {
        return None;
    }
    // M10: Forward Go runtime tuning (--gogc/--gomemlimit/--gomaxprocs) and give slow 50 KiB/s
    // FUSE mounts enough time (120s) to resolve and pin `--snapshot latest` before YES prompt.
    let repo = crate::repo::ResticRepo::new(runner, &opts.repo, &opts.password_file, None)
        .with_no_lock(true)
        .with_no_cache(true)
        .with_tuning(tuning)
        .with_timeout_secs(Some(120));
    let snaps = repo.snapshots_for_host(opts.host.as_deref()).ok()?;
    if target.eq_ignore_ascii_case("latest") {
        snaps.into_iter().last()
    } else {
        snaps.into_iter().find(|s| {
            s.id == target
                || (!s.short_id.is_empty() && s.short_id == target)
                || s.id.starts_with(target)
        })
    }
}

fn prompt_alpine_restore_confirmation(
    opts: &AlpineRestoreOptions,
    resolved_snapshot: Option<&SnapshotInfo>,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<bool> {
    let bootloader_mode = if opts.skip_bootloader {
        "skip (--skip-bootloader)".to_string()
    } else {
        let mut details = Vec::new();
        if let Some(ref disk) = opts.boot_disk {
            details.push(format!("boot_disk={disk}"));
        }
        if let Some(ref efi) = opts.efi_dir {
            details.push(format!("efi_dir={}", efi.display()));
        }
        if details.is_empty() {
            "auto-detect".to_string()
        } else {
            format!("auto-detect ({})", details.join(", "))
        }
    };

    writeln!(writer, "Alpine Full-System Restore Plan:")?;
    writeln!(writer, "  Repository : {}", opts.repo)?;
    if let Some(snap) = resolved_snapshot {
        let resolved_id = snapshot_short_id(snap);
        let host_display = if snap.hostname.trim().is_empty() {
            "(unknown)"
        } else {
            snap.hostname.as_str()
        };
        writeln!(
            writer,
            "  Snapshot   : {} (resolved: {}, time: {}, host: {})",
            opts.snapshot, resolved_id, snap.time, host_display
        )?;
    } else if opts.snapshot.trim().eq_ignore_ascii_case("latest") {
        writeln!(
            writer,
            "  Snapshot   : {} (warning: could not pre-resolve/pin 'latest' before confirmation)",
            opts.snapshot
        )?;
    } else {
        writeln!(writer, "  Snapshot   : {}", opts.snapshot)?;
    }
    if let Some(ref host) = opts.host {
        writeln!(writer, "  Host       : {host}")?;
    }
    writeln!(writer, "  Target     : {}", opts.target.display())?;
    writeln!(writer, "  Bootloader : {bootloader_mode}")?;
    write!(writer, "Type YES to proceed with full-system restore: ")?;
    writer.flush()?;

    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim() == "YES")
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB ({bytes} B)", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB ({bytes} B)", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB ({bytes} B)", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_backup_summary(report: &LastRunReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("Backup status : {}", report.status));
    lines.push(format!(
        "Snapshot ID   : {}",
        report.snapshot_id.as_deref().unwrap_or("(none)")
    ));
    lines.push(format!(
        "Cloud upload  : {} file(s), {} (deleted: {})",
        report.uploaded_files,
        format_bytes(report.uploaded_bytes),
        report.deleted_files
    ));
    if !report.warnings.is_empty() {
        lines.push("Warnings      :".to_string());
        for w in &report.warnings {
            lines.push(format!("  - {w}"));
        }
    }
    if !report.stages_ms.is_empty() {
        lines.push("Stage timings :".to_string());
        for (stage, ms) in &report.stages_ms {
            lines.push(format!("  - {stage}: {ms} ms"));
        }
    }
    lines.join("\n")
}

fn format_sync_summary(stats: &SyncStats, dry_run: bool) -> String {
    let mode = if dry_run { " (dry-run)" } else { "" };
    format!(
        "Cloud sync complete{mode}:\n  Uploaded : {} file(s), {}\n  Deleted  : {} file(s)\n  Skipped  : {} file(s)",
        stats.uploaded_files,
        format_bytes(stats.uploaded_bytes),
        stats.deleted_files,
        stats.skipped_files
    )
}

fn format_verify_report(report: &VerifyReport, defer_delete: bool) -> String {
    let mut lines = Vec::new();
    let check_out = report.restic_check_output.trim();
    if check_out.is_empty() {
        lines.push("Restic check: OK".to_string());
    } else {
        lines.push(format!("Restic check:\n{check_out}"));
    }

    match &report.mirror_diff {
        Some(diff) => {
            lines.push(format!(
                "Cloud mirror verification: {} ({} file(s) checked, {} SHA-256 hashed)",
                if diff.is_clean_with_defer_delete(defer_delete) {
                    "CLEAN"
                } else {
                    "DISCREPANCIES FOUND"
                },
                diff.checked_files,
                diff.hashed_files
            ));
            if !diff.missing_on_remote.is_empty() {
                lines.push(format!(
                    "  Missing on remote ({}): {}",
                    diff.missing_on_remote.len(),
                    diff.missing_on_remote.join(", ")
                ));
            }
            if !diff.size_mismatched.is_empty() {
                lines.push(format!(
                    "  Size mismatched ({}): {}",
                    diff.size_mismatched.len(),
                    diff.size_mismatched.join(", ")
                ));
            }
            if !diff.hash_mismatched.is_empty() {
                lines.push(format!(
                    "  Hash mismatched ({}): {}",
                    diff.hash_mismatched.len(),
                    diff.hash_mismatched.join(", ")
                ));
            }
            if !diff.extra_on_remote.is_empty() {
                lines.push(format!(
                    "  Extra on remote ({}): {}",
                    diff.extra_on_remote.len(),
                    diff.extra_on_remote.join(", ")
                ));
            }
        }
        None => {
            lines.push("Cloud mirror verification: skipped".to_string());
        }
    }

    lines.join("\n")
}

fn snapshot_short_id(s: &SnapshotInfo) -> String {
    let trimmed = s.short_id.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        s.id.chars().take(8).collect()
    }
}

fn format_snapshots_table(snapshots: &[SnapshotInfo]) -> String {
    if snapshots.is_empty() {
        return "No snapshots found.".to_string();
    }

    let id_col: Vec<String> = snapshots.iter().map(snapshot_short_id).collect();
    let id_w = id_col
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(2)
        .max("ID".len());
    let time_w = snapshots
        .iter()
        .map(|s| s.time.len())
        .max()
        .unwrap_or(4)
        .max("TIME".len());
    let host_w = snapshots
        .iter()
        .map(|s| s.hostname.len())
        .max()
        .unwrap_or(8)
        .max("HOSTNAME".len());
    let tags_col: Vec<String> = snapshots
        .iter()
        .map(|s| {
            if s.tags.is_empty() {
                "-".to_string()
            } else {
                s.tags.join(",")
            }
        })
        .collect();
    let tags_w = tags_col
        .iter()
        .map(|t| t.len())
        .max()
        .unwrap_or(4)
        .max("TAGS".len());

    let mut lines = Vec::with_capacity(snapshots.len() + 2);
    lines.push(format!(
        "{:<id_w$}  {:<time_w$}  {:<host_w$}  {:<tags_w$}  PATHS",
        "ID", "TIME", "HOSTNAME", "TAGS"
    ));
    lines.push(format!(
        "{}  {}  {}  {}  -----",
        "-".repeat(id_w),
        "-".repeat(time_w),
        "-".repeat(host_w),
        "-".repeat(tags_w)
    ));
    for ((snap, id), tags) in snapshots.iter().zip(id_col.iter()).zip(tags_col.iter()) {
        let paths = if snap.paths.is_empty() {
            "-".to_string()
        } else {
            snap.paths.join(", ")
        };
        lines.push(format!(
            "{:<id_w$}  {:<time_w$}  {:<host_w$}  {:<tags_w$}  {paths}",
            id, snap.time, snap.hostname, tags
        ));
    }
    lines.join("\n")
}

fn format_doctor_table(checks: &[DoctorCheck]) -> String {
    let name_w = checks
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(10)
        .max(10);
    let mut lines = Vec::new();
    for check in checks {
        let status = if check.ok { "[OK]  " } else { "[FAIL]" };
        let mut detail_lines = check.detail.lines();
        let first = detail_lines.next().unwrap_or("");
        lines.push(format!("{status} {:<name_w$}  {first}", check.name));
        for cont in detail_lines {
            lines.push(format!("       {:<name_w$}  {cont}", ""));
        }
    }
    let passed = checks.iter().filter(|c| c.ok).count();
    lines.push(format!(
        "\nDoctor summary: {passed}/{} check(s) passed.",
        checks.len()
    ));
    lines.join("\n")
}

fn format_notify_outcomes(outcomes: &[ChannelOutcome]) -> String {
    let name_w = outcomes
        .iter()
        .map(|o| o.channel_name.chars().count())
        .max()
        .unwrap_or(10)
        .max(10);
    let mut lines = Vec::new();
    for o in outcomes {
        let status = if o.ok { "[OK]  " } else { "[FAIL]" };
        let detail = match &o.error {
            Some(err) => format!("({}) {} ms — {err}", o.channel_type, o.elapsed_ms),
            None => format!("({}) delivered in {} ms", o.channel_type, o.elapsed_ms),
        };
        lines.push(format!("{status} {:<name_w$}  {detail}", o.channel_name));
    }
    let ok_count = outcomes.iter().filter(|o| o.ok).count();
    lines.push(format!(
        "\nNotify test summary: {ok_count}/{} channel(s) succeeded.",
        outcomes.len()
    ));
    lines.join("\n")
}

fn format_alpine_restore_summary(summary: &AlpineRestoreSummary) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Alpine restore{}:",
        if summary.dry_run { " (dry-run)" } else { " complete" }
    ));
    lines.push(format!("  Snapshot            : {}", summary.snapshot));
    lines.push(format!("  Target              : {}", summary.target.display()));
    lines.push(format!(
        "  Bootloader repaired : {}",
        summary.bootloader_repaired
    ));
    if !summary.fstab_notes.is_empty() {
        lines.push("  Notes:".to_string());
        for note in &summary.fstab_notes {
            lines.push(format!("    - {note}"));
        }
    }
    let has_nic_note = summary
        .fstab_notes
        .iter()
        .any(|n| n.contains("/etc/network/interfaces"));
    if !has_nic_note {
        lines.push(
            "Reminder: verify /etc/network/interfaces after reboot if network interface names changed on new hardware."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn format_macos_restore_summary(summary: &MacOsRestoreSummary) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "macOS restore{}:",
        if summary.dry_run { " (dry-run)" } else { " complete" }
    ));
    lines.push(format!("  Source OS          : {}", summary.source_os.as_str()));
    lines.push(format!("  Destination        : {}", summary.dest.display()));
    lines.push(format!(
        "  Extracted paths    : {}",
        if summary.extracted_paths.is_empty() {
            "(none)".to_string()
        } else {
            summary.extracted_paths.join(", ")
        }
    ));
    lines.push(format!(
        "  Imported volumes   : {}",
        if summary.imported_volumes.is_empty() {
            "(none)".to_string()
        } else {
            summary.imported_volumes.join(", ")
        }
    ));
    lines.push(format!(
        "  Compose file       : {}",
        summary
            .compose_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(none)".to_string())
    ));
    lines.push(format!(
        "  Containers started : {}",
        summary.containers_started
    ));
    lines.push(format!(
        "  Migration report   : {}",
        summary.report_path.display()
    ));
    if !summary.compose_warnings.is_empty() {
        lines.push("  Warnings:".to_string());
        for w in &summary.compose_warnings {
            lines.push(format!("    - {w}"));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_sync::VerifyDiff;
    use crate::config::StorageMode;
    use crate::runner::{CommandOutput, MockRunner};
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn test_parse_all_ten_subcommands() {
        // 1. init
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "-v",
            "init",
            "-c",
            "/tmp/cfg.toml",
            "--write-example",
            "--force",
        ])
        .unwrap();
        assert!(cli.verbose);
        match cli.command {
            Commands::Init {
                config,
                write_example,
                force,
            } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/cfg.toml")));
                assert!(write_example);
                assert!(force);
            }
            _ => panic!("expected Init"),
        }

        // 2. config check
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "config",
            "check",
            "-c",
            "/etc/alpine-vault/config.toml",
            "--strict",
            "--json",
        ])
        .unwrap();
        assert!(!cli.verbose);
        match cli.command {
            Commands::Config {
                action:
                    ConfigAction::Check {
                        config,
                        strict,
                        json,
                    },
            } => {
                assert_eq!(config, Some(PathBuf::from("/etc/alpine-vault/config.toml")));
                assert!(strict);
                assert!(json);
            }
            _ => panic!("expected Config::Check"),
        }

        // 3. backup (including --skip-prune)
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "backup",
            "-c",
            "/tmp/b.toml",
            "--skip-sync",
            "--skip-prune",
            "--dry-run",
        ])
        .unwrap();
        match cli.command {
            Commands::Backup {
                config,
                skip_sync,
                skip_prune,
                dry_run,
                no_notify,
            } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/b.toml")));
                assert!(skip_sync);
                assert!(skip_prune);
                assert!(dry_run);
                assert!(!no_notify);
            }
            _ => panic!("expected Backup"),
        }

        // 4. sync (including --verify-existing and --prune-remote)
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "sync",
            "--dry-run",
            "--verify-existing",
            "--prune-remote",
        ])
        .unwrap();
        match cli.command {
            Commands::Sync {
                config,
                dry_run,
                verify_existing,
                subset,
                prune_remote,
                no_notify,
            } => {
                assert!(config.is_none());
                assert!(dry_run);
                assert!(verify_existing);
                assert!(subset.is_none());
                assert!(prune_remote);
                assert!(!no_notify);
            }
            _ => panic!("expected Sync"),
        }

        // 5. verify (including --full-hash)
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "verify",
            "--subset",
            "10%",
            "--full-hash",
        ])
        .unwrap();
        match cli.command {
            Commands::Verify {
                config,
                subset,
                full_hash,
                notify,
                no_notify,
            } => {
                assert!(config.is_none());
                assert_eq!(subset.as_deref(), Some("10%"));
                assert!(full_hash);
                assert!(!notify);
                assert!(!no_notify);
            }
            _ => panic!("expected Verify"),
        }

        // 6. unlock (including --force)
        let cli = Cli::try_parse_from(["alpine-vault", "unlock", "-c", "/tmp/u.toml", "--force"])
            .unwrap();
        match cli.command {
            Commands::Unlock { config, force } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/u.toml")));
                assert!(force);
            }
            _ => panic!("expected Unlock"),
        }

        // 6b. recover-services
        let cli =
            Cli::try_parse_from(["alpine-vault", "recover-services", "-c", "/tmp/r.toml"]).unwrap();
        match cli.command {
            Commands::RecoverServices { config } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/r.toml")));
            }
            _ => panic!("expected RecoverServices"),
        }

        // 7. list
        let cli = Cli::try_parse_from(["alpine-vault", "list", "--cloud"]).unwrap();
        match cli.command {
            Commands::List { config, cloud } => {
                assert!(config.is_none());
                assert!(cloud);
            }
            _ => panic!("expected List"),
        }

        // 8. doctor
        let cli = Cli::try_parse_from(["alpine-vault", "doctor", "--json"]).unwrap();
        match cli.command {
            Commands::Doctor {
                config,
                json,
                notify,
                no_notify,
            } => {
                assert!(config.is_none());
                assert!(json);
                assert!(!notify);
                assert!(!no_notify);
            }
            _ => panic!("expected Doctor"),
        }

        // 9. restore-alpine
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-alpine",
            "--repo",
            "/mnt/usb/repo",
            "--password-file",
            "/root/restic.key",
            "--target",
            "/mnt/target",
            "--snapshot",
            "abc12345",
            "--host",
            "alpine-prod-01",
            "--meta-dir",
            "/opt/meta",
            "--boot-disk",
            "/dev/sda",
            "--efi-dir",
            "/mnt/target/boot/efi",
            "--skip-bootloader",
            "--comment-unmatched-fstab",
            "--cleanup-archives",
            "--cryptroot-uuid",
            "luks-1111",
            "--resume-uuid",
            "swap-2222",
            "--dry-run",
            "--yes",
        ])
        .unwrap();
        match cli.command {
            Commands::RestoreAlpine {
                repo,
                password_file,
                target,
                snapshot,
                host,
                meta_dir,
                boot_disk,
                efi_dir,
                skip_bootloader,
                comment_unmatched_fstab,
                cleanup_archives,
                cryptroot_uuid,
                resume_uuid,
                volume_timeout_secs,
                dry_run,
                yes,
                ..
            } => {
                assert_eq!(repo, "/mnt/usb/repo");
                assert_eq!(password_file, "/root/restic.key");
                assert_eq!(target, PathBuf::from("/mnt/target"));
                assert_eq!(snapshot, "abc12345");
                assert_eq!(host.as_deref(), Some("alpine-prod-01"));
                assert_eq!(meta_dir, "/opt/meta");
                assert_eq!(boot_disk.as_deref(), Some("/dev/sda"));
                assert_eq!(efi_dir, Some(PathBuf::from("/mnt/target/boot/efi")));
                assert!(skip_bootloader);
                assert!(comment_unmatched_fstab);
                assert!(cleanup_archives);
                assert_eq!(cryptroot_uuid.as_deref(), Some("luks-1111"));
                assert_eq!(resume_uuid.as_deref(), Some("swap-2222"));
                assert_eq!(volume_timeout_secs, 0);
                assert!(dry_run);
                assert!(yes);
            }
            _ => panic!("expected RestoreAlpine"),
        }

        // 9b. restore-alpine defaults
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-alpine",
            "--repo",
            "/repo",
            "--password-file",
            "/key",
            "--target",
            "/mnt/target",
        ])
        .unwrap();
        match cli.command {
            Commands::RestoreAlpine {
                snapshot,
                host,
                meta_dir,
                skip_bootloader,
                comment_unmatched_fstab,
                cleanup_archives,
                dry_run,
                yes,
                ..
            } => {
                assert_eq!(snapshot, "latest");
                assert!(host.is_none());
                assert_eq!(meta_dir, "/var/backups/alpine-vault/meta");
                assert!(!skip_bootloader);
                assert!(!comment_unmatched_fstab);
                assert!(!cleanup_archives);
                assert!(!dry_run);
                assert!(!yes);
            }
            _ => panic!("expected RestoreAlpine"),
        }

        // 10. restore-macos (including --host, --cache-dir, --cleanup-archives, --helper-image, --overwrite-volumes, --include)
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-macos",
            "--repo",
            "/Volumes/CloudDrive/repo",
            "--password-file",
            "/Users/admin/restic.key",
            "--dest",
            "/Users/admin/restore",
            "--snapshot",
            "deadbeef",
            "--host",
            "alpine-nas",
            "--meta-dir",
            "/custom/meta",
            "--cache-dir",
            "/tmp/restic-cache",
            "--cleanup-archives",
            "--force-amd64",
            "--no-start",
            "--dry-run",
            "--helper-image",
            "registry.local/alpine:3.20",
            "--overwrite-volumes",
            "--include",
            "/srv/extra",
            "--include",
            "/opt/tools",
        ])
        .unwrap();
        match cli.command {
            Commands::RestoreMacos {
                repo,
                password_file,
                dest,
                snapshot,
                host,
                meta_dir,
                cache_dir,
                cleanup_archives,
                force_amd64,
                no_start,
                dry_run,
                helper_image,
                overwrite_volumes,
                volume_timeout_secs,
                extra_includes,
                ..
            } => {
                assert_eq!(repo, "/Volumes/CloudDrive/repo");
                assert_eq!(password_file, "/Users/admin/restic.key");
                assert_eq!(dest, PathBuf::from("/Users/admin/restore"));
                assert_eq!(snapshot, "deadbeef");
                assert_eq!(host.as_deref(), Some("alpine-nas"));
                assert_eq!(meta_dir.as_deref(), Some("/custom/meta"));
                assert_eq!(cache_dir.as_deref(), Some("/tmp/restic-cache"));
                assert!(cleanup_archives);
                assert!(force_amd64);
                assert!(no_start);
                assert!(dry_run);
                assert_eq!(helper_image, "registry.local/alpine:3.20");
                assert!(overwrite_volumes);
                assert_eq!(volume_timeout_secs, 0);
                assert_eq!(
                    extra_includes,
                    vec!["/srv/extra".to_string(), "/opt/tools".to_string()]
                );
            }
            _ => panic!("expected RestoreMacos"),
        }
    }

    #[test]
    fn test_render_example_toml_for_os_and_summary_formatters() {
        let mac_alice = render_example_toml_for_os(TargetOs::MacOs, Some("/Users/alice"));
        assert!(mac_alice.contains("/Users/alice/Documents"));
        assert!(mac_alice.contains("/Users/alice/Backups/alpine-vault/repo"));
        assert!(mac_alice.contains("/Users/alice/.config/alpine-vault/restic.key"));
        assert!(!mac_alice.contains("/Users/admin"));

        // Trailing slash is normalized cleanly
        let mac_trailing = render_example_toml_for_os(TargetOs::MacOs, Some("/Users/bob/"));
        assert!(mac_trailing.contains("/Users/bob/Documents"));
        assert!(!mac_trailing.contains("/Users/bob//Documents"));

        // Non-absolute / empty / None HOME falls back to unmodified template
        for invalid_home in [None, Some(""), Some("/"), Some("relative/home"), Some("C:\\Users\\alice")] {
            assert_eq!(
                render_example_toml_for_os(TargetOs::MacOs, invalid_home),
                config::example_toml(TargetOs::MacOs)
            );
        }

        // Alpine template is untouched regardless of HOME
        assert_eq!(
            render_example_toml_for_os(TargetOs::Alpine, Some("/Users/alice")),
            config::example_toml(TargetOs::Alpine)
        );

        // format_backup_summary prints warnings cleanly
        let report = LastRunReport {
            started_at: "2026-12-20T03:00:00Z".into(),
            finished_at: "2026-12-20T03:05:00Z".into(),
            source_os: TargetOs::Alpine,
            storage_mode: StorageMode::LocalMirror,
            status: "success".into(),
            host_id: None,
            failed_stage: None,
            services_resumed: None,
            service_resume_error: None,
            partial_backup: false,
            snapshot_id: Some("abc12345".into()),
            cloud_sync_status: Some("success".into()),
            synced_at: Some("2026-12-20T03:05:00Z".into()),
            uploaded_files: 3,
            uploaded_bytes: 2048,
            deleted_files: 1,
            error: None,
            warnings: vec!["restic backup exited with code 3 (partial backup)".into()],
            stages_ms: BTreeMap::new(),
        };
        let rendered_backup = format_backup_summary(&report);
        assert!(rendered_backup.contains("Warnings"));
        assert!(rendered_backup.contains("code 3"));

        // format_verify_report includes hashed_files count
        let verify_report = VerifyReport {
            restic_check_output: "no errors were found".into(),
            mirror_diff: Some(VerifyDiff {
                checked_files: 42,
                hashed_files: 6,
                ..VerifyDiff::default()
            }),
        };
        let rendered_verify = format_verify_report(&verify_report, false);
        assert!(rendered_verify.contains("42 file(s) checked"));
        assert!(rendered_verify.contains("6 SHA-256 hashed"));
    }

    #[test]
    fn test_unlock_subcommand_executes_restic_unlock() {
        let tmp = TempDir::new().unwrap();
        let pw_file = tmp.path().join("restic.key");
        fs::write(&pw_file, "strong-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let local_repo = tmp.path().join("repo");
        let meta_dir = tmp.path().join("meta");
        let cfg_path = tmp.path().join("unlock.toml");
        let cfg_toml = format!(
            r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
            local_repo.to_string_lossy().replace('\\', "/"),
            meta_dir.to_string_lossy().replace('\\', "/"),
            pw_file.to_string_lossy().replace('\\', "/"),
        );
        fs::write(&cfg_path, cfg_toml).unwrap();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response(
            "restic unlock",
            CommandOutput::ok("successfully removed locks\n"),
        );

        let cli = Cli::try_parse_from([
            "alpine-vault",
            "unlock",
            "-c",
            cfg_path.to_str().unwrap(),
        ])
        .unwrap();
        execute(cli, &mock, TargetOs::Other).expect("unlock should succeed");

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, "restic");
        assert_eq!(calls[0].args.first().map(String::as_str), Some("unlock"));
    }

    #[test]
    fn test_default_config_path_by_os() {
        assert_eq!(
            default_config_path(TargetOs::Alpine),
            PathBuf::from("/etc/alpine-vault/config.toml")
        );
        assert_eq!(
            default_config_path(TargetOs::Linux),
            PathBuf::from("/etc/alpine-vault/config.toml")
        );
        assert_eq!(
            default_config_path(TargetOs::Other),
            PathBuf::from("/etc/alpine-vault/config.toml")
        );
        let mac_path = default_config_path(TargetOs::MacOs);
        assert!(mac_path.ends_with(Path::new("alpine-vault").join("config.toml")));
    }

    #[test]
    fn test_init_write_example_refuses_overwrite_without_force_and_config_check_exit_code() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nested").join("config.toml");
        let mock = MockRunner::new();

        // First write succeeds
        let cli = Cli::try_parse_from([
            "alpine-vault",
            "init",
            "-c",
            cfg_path.to_str().unwrap(),
            "--write-example",
        ])
        .unwrap();
        execute(cli, &mock, TargetOs::Alpine).expect("write-example should succeed");
        assert!(cfg_path.is_file());
        assert_eq!(
            fs::read_to_string(&cfg_path).unwrap(),
            config::example_toml(TargetOs::Alpine)
        );

        // Second write without --force fails (exit code 1)
        let cli_dup = Cli::try_parse_from([
            "alpine-vault",
            "init",
            "-c",
            cfg_path.to_str().unwrap(),
            "--write-example",
        ])
        .unwrap();
        let err = execute(cli_dup, &mock, TargetOs::Alpine).unwrap_err();
        assert_eq!(err.exit_code(), 1);

        // Write with --force succeeds
        let cli_force = Cli::try_parse_from([
            "alpine-vault",
            "init",
            "-c",
            cfg_path.to_str().unwrap(),
            "--write-example",
            "--force",
        ])
        .unwrap();
        execute(cli_force, &mock, TargetOs::Alpine).expect("write-example --force should succeed");

        // config check fails with exit code 2 because /etc/alpine-vault/restic.key doesn't exist
        let cli_check = Cli::try_parse_from([
            "alpine-vault",
            "config",
            "check",
            "-c",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        let check_err = execute(cli_check, &mock, TargetOs::Alpine).unwrap_err();
        assert_eq!(check_err.exit_code(), 2);
        assert!(check_err.already_printed());
    }

    #[test]
    fn test_alpine_restore_confirmation_requires_exact_yes() {
        let opts = AlpineRestoreOptions {
            repo: "/mnt/usb/repo".into(),
            password_file: "/root/restic.key".into(),
            target: PathBuf::from("/mnt/target"),
            snapshot: "latest".into(),
            host: None,
            meta_dir: DEFAULT_ALPINE_META_DIR.into(),
            boot_disk: Some("/dev/sda".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: false,
        };

        let resolved = SnapshotInfo {
            id: "deadbeef1234567890abcdef".into(),
            short_id: "deadbeef".into(),
            time: "2026-12-20T03:00:00Z".into(),
            hostname: "alpine-prod-01".into(),
            paths: vec!["/".into()],
            tags: vec![],
        };

        let mut out_ok = Vec::new();
        let mut in_ok = Cursor::new(b"YES\n".as_slice());
        assert!(
            prompt_alpine_restore_confirmation(&opts, Some(&resolved), &mut in_ok, &mut out_ok)
                .unwrap()
        );
        let printed = String::from_utf8(out_ok).unwrap();
        assert!(printed.contains("Type YES to proceed with full-system restore: "));
        assert!(printed.contains("/mnt/target"));
        assert!(printed.contains("deadbeef"));
        assert!(printed.contains("2026-12-20T03:00:00Z"));
        assert!(printed.contains("alpine-prod-01"));

        let mut out_no = Vec::new();
        let mut in_no = Cursor::new(b"yes\n".as_slice());
        assert!(!prompt_alpine_restore_confirmation(&opts, None, &mut in_no, &mut out_no).unwrap());
    }

    #[test]
    fn test_doctor_failure_verify_invalid_subset_and_restore_alpine_declined_exit_codes() {
        let tmp = TempDir::new().unwrap();
        let mock = MockRunner::new();

        // 1. doctor failure (missing/invalid config) returns exit code 1
        let missing_cfg = tmp.path().join("missing.toml");
        let doctor_cli = Cli::try_parse_from([
            "alpine-vault",
            "doctor",
            "-c",
            missing_cfg.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        let doctor_err = execute(doctor_cli, &mock, TargetOs::Alpine).unwrap_err();
        assert_eq!(doctor_err.exit_code(), 1);
        assert!(doctor_err.already_printed());

        // 2. verify --subset invalid returns exit code 2
        let pw_file = tmp.path().join("restic.key");
        fs::write(&pw_file, "strong-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let local_repo = tmp.path().join("repo");
        let meta_dir = tmp.path().join("meta");
        let valid_cfg_path = tmp.path().join("valid.toml");
        let valid_toml = format!(
            r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
            local_repo.to_string_lossy().replace('\\', "/"),
            meta_dir.to_string_lossy().replace('\\', "/"),
            pw_file.to_string_lossy().replace('\\', "/"),
        );
        fs::write(&valid_cfg_path, valid_toml).unwrap();

        let verify_cli = Cli::try_parse_from([
            "alpine-vault",
            "verify",
            "-c",
            valid_cfg_path.to_str().unwrap(),
            "--subset",
            "invalid",
        ])
        .unwrap();
        let verify_err = execute(verify_cli, &mock, TargetOs::Alpine).unwrap_err();
        assert_eq!(verify_err.exit_code(), 2);

        // 3. restore-alpine declined confirmation & EOF return exit code 1 without calling restic restore
        //    (and displays resolved snapshot ID, time, and hostname via read-only --no-lock --no-cache snapshots)
        for stdin_bytes in [b"no\n".as_slice(), b"".as_slice()] {
            mock.push_response(
                "restic --no-cache --no-lock snapshots --json",
                CommandOutput::ok(
                    r#"[{"id":"1122334455667788","short_id":"11223344","time":"2026-12-21T03:00:00Z","hostname":"alpine-box","paths":["/"],"tags":[]}]"#,
                ),
            );
            let restore_cli = Cli::try_parse_from([
                "alpine-vault",
                "restore-alpine",
                "--repo",
                "/mnt/usb/repo",
                "--password-file",
                pw_file.to_str().unwrap(),
                "--target",
                "/mnt/target",
            ])
            .unwrap();
            let mut reader = Cursor::new(stdin_bytes);
            let mut writer = Vec::new();
            let err =
                execute_with_io(restore_cli, &mock, TargetOs::Alpine, &mut reader, &mut writer)
                    .unwrap_err();
            assert_eq!(err.exit_code(), 1);
            assert!(err.already_printed());
            let out_text = String::from_utf8(writer).unwrap();
            assert!(out_text.contains("11223344"));
            assert!(out_text.contains("2026-12-21T03:00:00Z"));
            assert!(out_text.contains("alpine-box"));
            assert!(out_text.contains("Restore aborted"));
        }
        assert!(mock
            .calls()
            .iter()
            .all(|c| !(c.program == "restic" && c.args.iter().any(|a| a == "restore"))));
    }

    #[test]
    fn test_cli_audit_sync_subset_restore_mem_flags_and_preflight_before_yes_prompt() {
        // 1. sync --verify-existing --subset 1/20 parses cleanly
        let sync_cli = Cli::try_parse_from([
            "alpine-vault",
            "sync",
            "--verify-existing",
            "--subset",
            "1/20",
        ])
        .unwrap();
        match sync_cli.command {
            Commands::Sync {
                verify_existing,
                subset,
                ..
            } => {
                assert!(verify_existing);
                assert_eq!(subset.as_deref(), Some("1/20"));
            }
            _ => panic!("expected Sync"),
        }

        // 2. restore-alpine and restore-macos accept --gogc, --gomemlimit, --gomaxprocs
        let ra_cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-alpine",
            "--repo",
            "/mnt/usb/repo",
            "--password-file",
            "/root/restic.key",
            "--target",
            "/mnt/target",
            "--gogc",
            "20",
            "--gomemlimit",
            "512MiB",
            "--gomaxprocs",
            "2",
        ])
        .unwrap();
        match ra_cli.command {
            Commands::RestoreAlpine {
                gogc,
                gomemlimit,
                gomaxprocs,
                ..
            } => {
                assert_eq!(gogc, 20);
                assert_eq!(gomemlimit.as_deref(), Some("512MiB"));
                assert_eq!(gomaxprocs, 2);
            }
            _ => panic!("expected RestoreAlpine"),
        }

        let rm_cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-macos",
            "--repo",
            "/Volumes/CD/repo",
            "--password-file",
            "/Users/alice/restic.key",
            "--dest",
            "/Users/alice/restore",
            "--gogc",
            "25",
            "--gomemlimit",
            "1GiB",
            "--gomaxprocs",
            "4",
        ])
        .unwrap();
        match rm_cli.command {
            Commands::RestoreMacos {
                gogc,
                gomemlimit,
                gomaxprocs,
                ..
            } => {
                assert_eq!(gogc, 25);
                assert_eq!(gomemlimit.as_deref(), Some("1GiB"));
                assert_eq!(gomaxprocs, 4);
            }
            _ => panic!("expected RestoreMacos"),
        }

        // 3. restore-alpine with invalid `--target /` fails BEFORE printing the YES confirmation prompt
        let tmp = TempDir::new().unwrap();
        let pw_file = tmp.path().join("restic.key");
        fs::write(&pw_file, "pw\n").unwrap();
        let mock = MockRunner::new();
        let bad_target_cli = Cli::try_parse_from([
            "alpine-vault",
            "restore-alpine",
            "--repo",
            "/mnt/usb/repo",
            "--password-file",
            pw_file.to_str().unwrap(),
            "--target",
            "/",
        ])
        .unwrap();
        let mut reader = Cursor::new(b"YES\n".as_slice());
        let mut writer = Vec::new();
        let err = execute_with_io(bad_target_cli, &mock, TargetOs::Alpine, &mut reader, &mut writer)
            .expect_err("invalid --target / must fail before confirmation prompt");
        assert!(err.to_string().contains("refusing to restore onto"));
        let printed = String::from_utf8(writer).unwrap();
        assert!(
            !printed.contains("Type YES"),
            "must NOT prompt for YES when --target / is invalid; printed={printed:?}"
        );

        // 4. write_example_config creates missing parent dir with mode 0700 on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let new_dir = tmp.path().join("fresh_cfg_dir");
            let new_cfg = new_dir.join("config.toml");
            write_example_config(&new_cfg, TargetOs::Alpine, false).unwrap();
            let dir_mode = fs::metadata(&new_dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                dir_mode, 0o700,
                "newly created config parent directory must have mode 0700, got {:04o}",
                dir_mode
            );
        }

        // 5. sync --verify-existing --subset 500M (byte-size expression) must be rejected with exit code 2
        //    instead of silently falling back to 5% in DataSample.
        let sync_cfg_path = tmp.path().join("sync_subset.toml");
        let sync_repo = tmp.path().join("sync_repo");
        let sync_meta = tmp.path().join("sync_meta");
        fs::write(
            &sync_cfg_path,
            format!(
                r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
                sync_repo.to_string_lossy().replace('\\', "/"),
                sync_meta.to_string_lossy().replace('\\', "/"),
                pw_file.to_string_lossy().replace('\\', "/"),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&sync_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let bad_sync_cli = Cli::try_parse_from([
            "alpine-vault",
            "sync",
            "-c",
            sync_cfg_path.to_str().unwrap(),
            "--verify-existing",
            "--subset",
            "500M",
        ])
        .unwrap();
        let sync_err = execute(bad_sync_cli, &mock, TargetOs::Other)
            .expect_err("byte-size --subset 500M must be rejected for sync");
        assert_eq!(sync_err.exit_code(), 2);
        assert!(
            sync_err.to_string().contains("invalid --subset"),
            "unexpected error: {sync_err}"
        );

        // 6. L5: sync --subset without --verify-existing must be rejected by clap
        assert!(
            Cli::try_parse_from(["alpine-vault", "sync", "--subset", "1/20"]).is_err(),
            "--subset without --verify-existing must be rejected"
        );
    }

    #[test]
    fn test_cli_parses_notify_test_and_notify_flags() {
        let cli_test = Cli::try_parse_from([
            "alpine-vault",
            "notify",
            "test",
            "--channel",
            "ops-tg",
            "--level",
            "critical",
        ])
        .unwrap();
        match cli_test.command {
            Commands::Notify {
                action: NotifyAction::Test { channel, level, .. },
            } => {
                assert_eq!(channel.as_deref(), Some("ops-tg"));
                assert_eq!(level, NotifySeverityArg::Critical);
            }
            _ => panic!("expected Notify::Test"),
        }

        let b = Cli::try_parse_from(["alpine-vault", "backup", "--no-notify"]).unwrap();
        assert!(matches!(b.command, Commands::Backup { no_notify: true, .. }));

        let s = Cli::try_parse_from(["alpine-vault", "sync", "--no-notify"]).unwrap();
        assert!(matches!(s.command, Commands::Sync { no_notify: true, .. }));

        let v = Cli::try_parse_from(["alpine-vault", "verify", "--notify"]).unwrap();
        assert!(matches!(v.command, Commands::Verify { notify: true, no_notify: false, .. }));

        let d = Cli::try_parse_from(["alpine-vault", "doctor", "--no-notify"]).unwrap();
        assert!(matches!(d.command, Commands::Doctor { notify: false, no_notify: true, .. }));

        // --notify and --no-notify conflict on verify and doctor
        assert!(Cli::try_parse_from(["alpine-vault", "verify", "--notify", "--no-notify"]).is_err());
        assert!(Cli::try_parse_from(["alpine-vault", "doctor", "--notify", "--no-notify"]).is_err());
    }

    #[test]
    fn test_cli_notify_test_exit_codes() {
        let tmp = TempDir::new().unwrap();
        let pw_file = tmp.path().join("restic.key");
        fs::write(&pw_file, "secret\n").unwrap();
        let repo_dir = tmp.path().join("repo");
        let meta_dir = tmp.path().join("meta");

        // 1. notify.enabled = false -> exit code 2 (ConfigValidation)
        let cfg_disabled = tmp.path().join("disabled.toml");
        fs::write(
            &cfg_disabled,
            format!(
                r#"
[backup]
mode = "full-system"

[repository]
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false

[notify]
enabled = false
"#,
                repo_dir.to_string_lossy().replace('\\', "/"),
                meta_dir.to_string_lossy().replace('\\', "/"),
                pw_file.to_string_lossy().replace('\\', "/"),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&cfg_disabled, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mock = MockRunner::new();
        let cli1 = Cli::try_parse_from([
            "alpine-vault",
            "notify",
            "test",
            "-c",
            cfg_disabled.to_str().unwrap(),
        ])
        .unwrap();
        let err1 = execute(cli1, &mock, TargetOs::Other).unwrap_err();
        assert_eq!(err1.exit_code(), 2);

        // 2. Unknown --channel -> exit code 2
        let cfg_enabled = tmp.path().join("enabled.toml");
        fs::write(
            &cfg_enabled,
            format!(
                r#"
[backup]
mode = "full-system"

[repository]
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false

[notify]
enabled = true

[[notify.webhook]]
name = "ops-wh"
url = "https://example.com/hook"
"#,
                repo_dir.to_string_lossy().replace('\\', "/"),
                meta_dir.to_string_lossy().replace('\\', "/"),
                pw_file.to_string_lossy().replace('\\', "/"),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_enabled, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cli2 = Cli::try_parse_from([
            "alpine-vault",
            "notify",
            "test",
            "-c",
            cfg_enabled.to_str().unwrap(),
            "--channel",
            "does-not-exist",
        ])
        .unwrap();
        let err2 = execute(cli2, &mock, TargetOs::Other).unwrap_err();
        assert_eq!(err2.exit_code(), 2);
    }
}
