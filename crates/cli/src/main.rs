//! AXCrypt command-line interface: keygen, makekeyfile, pack, unpack, list,
//! info, key management and recovery records.
//!
//! The interface language follows the system language; `--lang en|it`
//! overrides it. Help texts are set at runtime from the translation table,
//! so the clap definitions below carry no doc comments.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Arg, ArgAction, Command, CommandFactory, FromArgMatches, Parser, Subcommand};
use walkdir::WalkDir;

use axcrypt_core as ax;
use axcrypt_i18n::{self as i18n, t, tf, Lang, Msg};

#[derive(Parser)]
#[command(name = "axcrypt", version)]
struct Cli {
    #[arg(long, global = true, value_name = "LANG", value_parser = ["en", "it"], hide_possible_values = true)]
    lang: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    Makekeyfile {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 32, hide_default_value = true)]
        len: usize,
    },
    Pack {
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 9, hide_default_value = true)]
        level: i32,
    },
    Unpack {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    List {
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    Info {
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    Changepw {
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        new_keyfile: Option<PathBuf>,
    },
    Addkey {
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        new_keyfile: Option<PathBuf>,
    },
    Rmkey {
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        target_keyfile: Option<PathBuf>,
    },
    Protect {
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 10, hide_default_value = true)]
        redundancy: u32,
    },
    Repair {
        input: PathBuf,
        #[arg(long)]
        rec: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    i18n::set_lang(lang_from_args(&args).unwrap_or_else(i18n::system_lang));
    let matches = localized_command().get_matches_from(args);
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if let Err(e) = run(cli.cmd) {
        eprintln!("{}", tf(Msg::ErrorPrefix, &[&error_chain(&e)]));
        std::process::exit(1);
    }
}

/// Reads `--lang <code>` or `--lang=<code>` before clap parses the command
/// line, so help and errors come out in the requested language.
fn lang_from_args(args: &[OsString]) -> Option<Lang> {
    let mut it = args.iter().skip(1).map(|a| a.to_string_lossy());
    while let Some(arg) = it.next() {
        if arg == "--" {
            break;
        }
        if arg == "--lang" {
            return it.next().and_then(|v| Lang::parse(&v));
        }
        if let Some(v) = arg.strip_prefix("--lang=") {
            return Lang::parse(v);
        }
    }
    None
}

/// Formats an error and its causes, translating core errors. The causes of
/// a core error are already part of its message, so they are not repeated.
fn error_chain(e: &anyhow::Error) -> String {
    let mut parts = Vec::new();
    for cause in e.chain() {
        if let Some(ax_err) = cause.downcast_ref::<ax::AxError>() {
            parts.push(i18n::error_text(ax_err));
            break;
        }
        parts.push(cause.to_string());
    }
    parts.join(": ")
}

// ---- localized help ----

fn localized_command() -> Command {
    let mut cmd = localize_common(Cli::command())
        .about(t(Msg::CliAbout))
        .subcommand_help_heading(t(Msg::HelpCommands))
        .disable_version_flag(true)
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .help(t(Msg::HelpVersion))
                .help_heading(t(Msg::HelpOptions)),
        )
        .mut_arg("lang", |a| a.help(t(Msg::HelpLang)));

    let names: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for name in names {
        cmd = cmd.mut_subcommand(&name, |sub| localize_subcommand(sub, &name));
    }
    // The `help` subcommand only exists once the command is built.
    cmd.build();
    cmd.mut_subcommand("help", |sub| {
        localize_common(sub).about(t(Msg::HelpHelpCmd))
    })
}

/// Usage heading, help flag and section headings shared by every command.
fn localize_common(cmd: Command) -> Command {
    let template = format!(
        "{{before-help}}{{about-with-newline}}\n{} {{usage}}\n\n{{all-args}}{{after-help}}",
        t(Msg::HelpUsage)
    );
    let mut cmd = cmd.help_template(template).disable_help_flag(true).arg(
        Arg::new("help")
            .short('h')
            .long("help")
            .action(ArgAction::Help)
            .help(t(Msg::HelpHelp)),
    );
    let ids: Vec<(String, bool)> = cmd
        .get_arguments()
        .map(|a| (a.get_id().to_string(), a.is_positional()))
        .collect();
    for (id, positional) in ids {
        let heading = if positional {
            Msg::HelpArguments
        } else {
            Msg::HelpOptions
        };
        cmd = cmd.mut_arg(id, |a| a.help_heading(t(heading)));
    }
    cmd
}

fn localize_subcommand(sub: Command, name: &str) -> Command {
    let about = match name {
        "keygen" => Msg::CmdKeygen,
        "makekeyfile" => Msg::CmdMakekeyfile,
        "pack" => Msg::CmdPack,
        "unpack" => Msg::CmdUnpack,
        "list" => Msg::CmdList,
        "info" => Msg::CmdInfo,
        "changepw" => Msg::CmdChangepw,
        "addkey" => Msg::CmdAddkey,
        "rmkey" => Msg::CmdRmkey,
        "protect" => Msg::CmdProtect,
        "repair" => Msg::CmdRepair,
        _ => return localize_common(sub),
    };
    let mut sub = localize_common(sub).about(t(about));
    let ids: Vec<String> = sub
        .get_arguments()
        .map(|a| a.get_id().to_string())
        .collect();
    for id in ids {
        if let Some(help) = arg_help(name, &id) {
            sub = sub.mut_arg(&id, |a| a.help(t(help)));
        }
    }
    sub
}

fn arg_help(cmd: &str, arg: &str) -> Option<Msg> {
    Some(match (cmd, arg) {
        ("keygen", "out") => Msg::ArgKeygenOut,
        ("makekeyfile", "len") => Msg::ArgLen,
        ("pack", "level") => Msg::ArgLevel,
        (_, "trust") => Msg::ArgTrust,
        ("changepw", "keyfile") => Msg::ArgCurrentKeyfile,
        ("changepw", "new_keyfile") => Msg::ArgChangepwNewKeyfile,
        ("addkey", "keyfile") => Msg::ArgAddkeyKeyfile,
        ("addkey", "new_keyfile") => Msg::ArgAddkeyNewKeyfile,
        ("rmkey", "keyfile") => Msg::ArgRmkeyKeyfile,
        ("rmkey", "target_keyfile") => Msg::ArgTargetKeyfile,
        ("protect", "out") => Msg::ArgProtectOut,
        ("protect", "redundancy") => Msg::ArgRedundancy,
        ("repair", "rec") => Msg::ArgRepairRec,
        ("repair", "out") => Msg::ArgRepairOut,
        _ => return None,
    })
}

// ---- commands ----

fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Keygen { out } => keygen(&out),
        Cmd::Makekeyfile { out, len } => makekeyfile(&out, len),
        Cmd::Pack {
            identity,
            keyfile,
            input,
            output,
            level,
        } => pack(&identity, keyfile.as_deref(), &input, &output, level),
        Cmd::Unpack {
            input,
            output,
            keyfile,
            trust,
        } => unpack(&input, &output, keyfile.as_deref(), trust.as_deref()),
        Cmd::List {
            input,
            keyfile,
            trust,
        } => list(&input, keyfile.as_deref(), trust.as_deref()),
        Cmd::Info {
            input,
            keyfile,
            trust,
        } => info(&input, keyfile.as_deref(), trust.as_deref()),
        Cmd::Changepw {
            input,
            keyfile,
            new_keyfile,
        } => changepw(&input, keyfile.as_deref(), new_keyfile.as_deref()),
        Cmd::Addkey {
            input,
            keyfile,
            new_keyfile,
        } => addkey(&input, keyfile.as_deref(), new_keyfile.as_deref()),
        Cmd::Rmkey {
            input,
            keyfile,
            target_keyfile,
        } => rmkey(&input, keyfile.as_deref(), target_keyfile.as_deref()),
        Cmd::Protect {
            input,
            out,
            redundancy,
        } => protect(&input, out.as_deref(), redundancy),
        Cmd::Repair { input, rec, out } => repair(&input, rec.as_deref(), out.as_deref()),
    }
}

fn protect(input: &Path, out: Option<&Path>, redundancy: u32) -> Result<()> {
    let out_path = out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| append_ext(input, "rec"));
    let stats = ax::protect(input, &out_path, redundancy)?;
    println!(
        "{}",
        tf(
            Msg::RecCreated,
            &[
                &out_path.display(),
                &stats.data_count,
                &stats.parity_count,
                &stats.block_size,
                &stats.overhead_bytes,
            ]
        )
    );
    println!("{}", tf(Msg::RecTolerates, &[&stats.parity_count]));
    Ok(())
}

fn repair(input: &Path, rec: Option<&Path>, out: Option<&Path>) -> Result<()> {
    let rec_path = rec
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| append_ext(input, "rec"));
    let out_path = out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| append_ext(input, "repaired"));
    let report = ax::repair(input, &rec_path, &out_path)?;
    if report.already_ok {
        println!("{}", t(Msg::AlreadyIntact));
    } else {
        println!(
            "{}",
            tf(
                Msg::RepairedCli,
                &[
                    &report.repaired,
                    &report.data_count,
                    &report.parity_count,
                    &out_path.display(),
                ]
            )
        );
    }
    Ok(())
}

fn keygen(out: &Path) -> Result<()> {
    let sk = ax::identity::generate();
    ax::identity::save_identity(out, &sk).context(t(Msg::CtxSaveIdentity))?;
    let pub_path = append_ext(out, "pub");
    ax::identity::save_public(&pub_path, &sk.verifying_key()).context(t(Msg::CtxSavePublic))?;
    let rows = [
        (t(Msg::IdentityPrivate), out.display().to_string()),
        (t(Msg::IdentityPublic), pub_path.display().to_string()),
    ];
    println!("{}", t(Msg::IdentityCreated));
    print_rows(&rows, 2);
    println!("{}", t(Msg::IdentityKeepSecret));
    Ok(())
}

fn makekeyfile(out: &Path, len: usize) -> Result<()> {
    if len < 16 {
        bail!(t(Msg::KeyfileTooShort));
    }
    let kf = ax::make_keyfile(len);
    fs::write(out, &kf).context(t(Msg::CtxWriteKeyfile))?;
    println!("{}", tf(Msg::KeyfileCreated, &[&len, &out.display()]));
    println!("{}", t(Msg::KeyfileKeepUsb));
    Ok(())
}

fn pack(
    identity: &Path,
    keyfile: Option<&Path>,
    input: &Path,
    output: &Path,
    level: i32,
) -> Result<()> {
    let sk = ax::identity::load_identity(identity).context(t(Msg::CtxLoadIdentity))?;
    let kf = read_keyfile(keyfile)?;
    let password = prompt_password_confirm(t(Msg::PromptPassword))?;
    let secret = ax::Secret::new(password.into_bytes(), kf);

    let files = collect_files(input)?;
    if files.is_empty() {
        bail!(tf(Msg::NoFilesIn, &[&input.display()]));
    }
    println!("{}", tf(Msg::Archiving, &[&files.len()]));

    let stats = ax::pack_to_file(
        &files,
        output,
        &secret,
        &sk,
        level,
        &ax::ArgonParams::strong(),
    )?;
    report_ratio(stats.orig_size, stats.archive_size);
    println!(
        "{}",
        tf(
            Msg::ArchiveCreatedCli,
            &[&output.display(), &stats.chunk_count]
        )
    );
    Ok(())
}

fn unpack(input: &Path, output: &Path, keyfile: Option<&Path>, trust: Option<&Path>) -> Result<()> {
    let trusted = load_trust(trust)?;
    let kf = read_keyfile(keyfile)?;
    let password = prompt_password(t(Msg::PromptPassword))?;
    let secret = ax::Secret::new(password.into_bytes(), kf);

    fs::create_dir_all(output).context(t(Msg::CtxCreateOutDir))?;
    let written = ax::unpack_file(input, &secret, trusted.as_ref(), output)?;
    println!(
        "{}",
        tf(Msg::Extracted, &[&written.len(), &output.display()])
    );
    Ok(())
}

fn list(input: &Path, keyfile: Option<&Path>, trust: Option<&Path>) -> Result<()> {
    let info = open_info(input, keyfile, trust)?;
    println!("{:<50} {:>14}", t(Msg::ListPath), t(Msg::ListSize));
    for e in &info.index.entries {
        println!("{:<50} {:>14}", e.path, e.size);
    }
    println!("{}", tf(Msg::ListTotal, &[&info.index.entries.len()]));
    Ok(())
}

fn info(input: &Path, keyfile: Option<&Path>, trust: Option<&Path>) -> Result<()> {
    let archive_len = fs::metadata(input).map(|m| m.len()).unwrap_or(0);
    let info = open_info(input, keyfile, trust)?;
    let rows = [
        (t(Msg::InfoFormat), info.header.format_version.to_string()),
        (t(Msg::InfoSigner), hex(&info.header.signer_pubkey)),
        (
            t(Msg::InfoArgon),
            tf(
                Msg::InfoArgonValue,
                &[&info.argon_mem_kib, &info.argon_iters, &info.argon_lanes],
            ),
        ),
        (t(Msg::InfoKeys), info.slots_used.to_string()),
        (t(Msg::InfoChunks), info.footer.chunk_count.to_string()),
        (t(Msg::InfoFiles), info.index.entries.len().to_string()),
    ];
    print_rows(&rows, 0);
    report_ratio(info.footer.total_orig_size, archive_len);
    Ok(())
}

fn changepw(input: &Path, keyfile: Option<&Path>, new_keyfile: Option<&Path>) -> Result<()> {
    let kf = read_keyfile(keyfile)?;
    let new_kf = match new_keyfile {
        Some(p) => Some(fs::read(p).context(t(Msg::CtxReadNewKeyfile))?),
        None => kf.clone(),
    };
    let old_pw = prompt_password(t(Msg::CurrentPassword))?;
    let new_pw = prompt_password_confirm(t(Msg::NewPassword))?;
    let old = ax::Secret::new(old_pw.into_bytes(), kf);
    let new = ax::Secret::new(new_pw.into_bytes(), new_kf);
    ax::changepw(input, &old, &new, &ax::ArgonParams::strong())?;
    println!("{}", t(Msg::PasswordUpdated));
    Ok(())
}

fn addkey(input: &Path, keyfile: Option<&Path>, new_keyfile: Option<&Path>) -> Result<()> {
    let kf = read_keyfile(keyfile)?;
    let new_kf = match new_keyfile {
        Some(p) => Some(fs::read(p).context(t(Msg::CtxReadNewKeyfile))?),
        None => kf.clone(),
    };
    let existing_pw = prompt_password(t(Msg::PromptValidKeyPassword))?;
    let new_pw = prompt_password_confirm(t(Msg::PromptNewKeyPassword))?;
    let existing = ax::Secret::new(existing_pw.into_bytes(), kf);
    let newsec = ax::Secret::new(new_pw.into_bytes(), new_kf);
    ax::addkey(input, &existing, &newsec, &ax::ArgonParams::strong())?;
    println!("{}", t(Msg::KeyAdded));
    Ok(())
}

fn rmkey(input: &Path, keyfile: Option<&Path>, target_keyfile: Option<&Path>) -> Result<()> {
    let kf = read_keyfile(keyfile)?;
    let target_kf = match target_keyfile {
        Some(p) => Some(fs::read(p).context(t(Msg::CtxReadTargetKeyfile))?),
        None => kf.clone(),
    };
    let auth_pw = prompt_password(t(Msg::AuthPassword))?;
    let target_pw = prompt_password(t(Msg::PromptRemovePassword))?;
    let existing = ax::Secret::new(auth_pw.into_bytes(), kf);
    let target = ax::Secret::new(target_pw.into_bytes(), target_kf);
    ax::rmkey(input, &existing, &target)?;
    println!("{}", t(Msg::KeyRemoved));
    Ok(())
}

// ---- helpers ----

fn open_info(
    input: &Path,
    keyfile: Option<&Path>,
    trust: Option<&Path>,
) -> Result<ax::ArchiveInfo> {
    let trusted = load_trust(trust)?;
    let kf = read_keyfile(keyfile)?;
    let password = prompt_password(t(Msg::PromptPassword))?;
    let secret = ax::Secret::new(password.into_bytes(), kf);
    Ok(ax::read_index_file(input, &secret, trusted.as_ref())?)
}

fn collect_files(input: &Path) -> Result<Vec<ax::InputFile>> {
    let mut out = Vec::new();
    if input.is_file() {
        let name = input.file_name().unwrap().to_string_lossy().to_string();
        out.push(ax::InputFile {
            rel_path: name,
            abs_path: input.to_path_buf(),
            mode: 0,
        });
        return Ok(out);
    }
    let base = input;
    for entry in WalkDir::new(base).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let rel = entry.path().strip_prefix(base).unwrap_or(entry.path());
            let rel_path = rel.to_string_lossy().replace('\\', "/");
            out.push(ax::InputFile {
                rel_path,
                abs_path: entry.path().to_path_buf(),
                mode: 0,
            });
        }
    }
    Ok(out)
}

fn read_keyfile(path: Option<&Path>) -> Result<Option<Vec<u8>>> {
    match path {
        Some(p) => {
            Ok(Some(fs::read(p).with_context(|| {
                tf(Msg::CtxReadKeyfile, &[&p.display()])
            })?))
        }
        None => Ok(None),
    }
}

fn load_trust(path: Option<&Path>) -> Result<Option<[u8; 32]>> {
    match path {
        Some(p) => Ok(Some(
            ax::identity::load_public(p).context(t(Msg::CtxReadTrusted))?,
        )),
        None => Ok(None),
    }
}

fn prompt_password(label: &str) -> Result<String> {
    rpassword::prompt_password(format!("{label}: ")).context(t(Msg::CtxReadPassword))
}

fn prompt_password_confirm(label: &str) -> Result<String> {
    let p1 = prompt_password(label)?;
    let p2 = prompt_password(&tf(Msg::PromptConfirm, &[&label.to_lowercase()]))?;
    if p1 != p2 {
        bail!(t(Msg::PasswordsMismatch));
    }
    if p1.len() < 8 {
        eprintln!("{}", t(Msg::WarnShortPassword));
    }
    Ok(p1)
}

/// Prints `label : value` rows with the labels padded to the same width.
fn print_rows(rows: &[(&str, String)], indent: usize) {
    let width = rows
        .iter()
        .map(|(l, _)| l.chars().count())
        .max()
        .unwrap_or(0);
    for (label, value) in rows {
        let pad = width - label.chars().count();
        println!("{:indent$}{label}{:pad$} : {value}", "", "");
    }
}

fn report_ratio(orig: u64, archive: u64) {
    if orig == 0 {
        return;
    }
    let ratio = format!("{:.1}", archive as f64 / orig as f64 * 100.0);
    println!("{}", tf(Msg::Ratio, &[&orig, &archive, &ratio]));
}

fn append_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The language is process-wide: tests that change it run one at a time.
    static LANG_LOCK: Mutex<()> = Mutex::new(());

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn lang_flag_is_read_before_parsing() {
        assert_eq!(
            lang_from_args(&args(&["axcrypt", "--lang", "it", "info", "a"])),
            Some(Lang::It)
        );
        assert_eq!(
            lang_from_args(&args(&["axcrypt", "list", "a", "--lang=en"])),
            Some(Lang::En)
        );
        assert_eq!(lang_from_args(&args(&["axcrypt", "list", "a"])), None);
        assert_eq!(
            lang_from_args(&args(&["axcrypt", "list", "--", "--lang", "it"])),
            None
        );
    }

    #[test]
    fn localized_command_is_valid_in_every_language() {
        let _guard = LANG_LOCK.lock().unwrap();
        for lang in Lang::ALL {
            i18n::set_lang(lang);
            localized_command().debug_assert();
            let mut cmd = localized_command();
            let help = cmd.render_help().to_string();
            assert!(help.contains(t(Msg::CliAbout)), "{lang:?}: {help}");
            assert!(help.contains(t(Msg::HelpUsage)), "{lang:?}: {help}");
            let m = cmd
                .try_get_matches_from_mut(["axcrypt", "--lang", lang.code(), "list", "a.axc"])
                .unwrap();
            let cli = Cli::from_arg_matches(&m).unwrap();
            assert_eq!(cli.lang.as_deref(), Some(lang.code()));
            assert!(matches!(cli.cmd, Cmd::List { .. }));
        }
        i18n::set_lang(Lang::En);
    }

    #[test]
    fn core_errors_are_translated_once() {
        let _guard = LANG_LOCK.lock().unwrap();
        i18n::set_lang(Lang::En);
        let e = anyhow::Error::new(ax::AxError::Io(std::io::Error::other("disk")))
            .context("reading keyfile x");
        assert_eq!(error_chain(&e), "reading keyfile x: I/O error: disk");
    }
}
