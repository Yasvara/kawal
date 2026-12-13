//! 7-Gate ROM Silent-Regression, Play Integrity & QPR2 Pure-Performance Verification Engine.
//!
//! Used in two modes:
//!   1. `kawal [-R <repo>] rom-verify <pre_ref> [head] [--repo-name <name>]` — full post-merge gate.
//!   2. Dry-run pre-merge risk analyzer wired into `kawal sync merge --dry-run`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::*;

// ====================================================== 1. Gate 1 & Gate 2 Symbol Tables

const FWB_INTEGRITY_SYMBOLS: &[&str] = &[
    // Attestation / Keybox / PIF
    "YasvaraAttestationService",
    "YasvaraBootDigestPublisher",
    "YasvaraKeyboxStore",
    "YasvaraIntegrityNative",
    "YasvaraSpoofEngine",
    "PROP_RKP_MANUFACTURER",
    "purge_gen",
    "syncPif",
    "syncControl",
    "restartIntegrityProcesses",
    "onBootDigestPublished",
    // Kait
    "YasvaraKait",
    "KaitManagerService",
    "ProcessService",
    "InjectedModuleService",
    "RENDEZVOUS_CODE",
    "MANAGE_CODE",
    "YasvaraKait.start",
    "YasvaraKait.systemReady",
    "shouldInject",
    // Tabir & AppVisibility
    "YasvaraTabirPolicy",
    "YasvaraAppVisibilityService",
    "shouldConcealDevSettings",
    "shouldHidePackage",
    "shouldStripXposedMetaData",
    "shouldHideUid",
    // Samar
    "SamarService",
    "SamarHooks",
    "SamarNative",
    // SuperUser / Akar
    "YasvaraSuperUser",
    "YasvaraRootService",
    "yasvara_session",
    "yasvara_rootd",
];

const FWB_INTEGRITY_CRITICAL_PATHS: &[&str] = &[
    "services/java/com/android/server/SystemServer.java",
    "services/proguard.flags",
    "services/core/java/com/android/server/am/ProcessList.java",
    "services/core/java/com/android/server/am/BroadcastController.java",
    "services/core/java/com/android/server/pm/AppsFilterBase.java",
    "services/core/java/com/android/server/pm/ComputerEngine.java",
    "services/permission/java/com/android/server/permission/access/permission/PermissionService.kt",
    "core/jni/com_android_internal_os_Zygote.cpp",
    "services/core/jni/onload.cpp",
];

const PROGUARD_KEEP_CLASSES: &[&str] = &[
    "YasvaraIntegrityNative",
    "SamarNative",
    "TempelNative",
    "FramefxBroker",
    "ActivityTriggerService",
];

const BIONIC_INTEGRITY_SYMBOLS: &[&str] = &[
    "integrity-bionic",
    "libyasvara_integrity_bionic",
    "yasvara_integrity_bionic",
    "yasvara_prop_hide",
    "yasvara_prop_area_serial",
    "libc_system_property_api_yasvara",
    "prop_area",
];

const BIONIC_INTEGRITY_PATHS: &[&str] = &[
    "libc/Android.bp",
    "libc/bionic/yasvara_prop_hide.cpp",
    "libc/bionic/system_property_api.cpp",
    "libc/system_properties/",
    "libc/bionic/open.cpp",
    "libc/bionic/stat.cpp",
    "libc/bionic/fstat.cpp",
];

const SECURITY_INTEGRITY_SYMBOLS: &[&str] = &[
    "yasvara_attest",
    "yasvara_rkp_ta",
    "yasvara_integrity_core",
    "yasvara_integrity_attest",
    "is_software_key_blob",
    "maybe_patch_generated_key",
    "maybe_generate_software_key",
    "prepare_keymint_params",
    "begin_software_operation",
    "crate::yasvara",
];

const SECURITY_INTEGRITY_PATHS: &[&str] = &[
    "keystore2/Android.bp",
    "keystore2/src/security_level.rs",
    "keystore2/src/globals.rs",
    "keystore2/src/attestation_key_utils.rs",
    "keystore2/src/database.rs",
    "keystore2/src/remote_provisioning.rs",
    "keystore2/src/yasvara/",
];

const NATIVE_INTEGRITY_SYMBOLS: &[&str] = &["canFind", "yasvara"];

const NATIVE_INTEGRITY_PATHS: &[&str] = &[
    "cmds/servicemanager/ServiceManager.cpp",
    "cmds/servicemanager/ServiceManager.h",
    "cmds/servicemanager/Access.cpp",
    "cmds/servicemanager/Access.h",
];

const CORE_INTEGRITY_SYMBOLS: &[&str] = &[
    "ro.boot.verifiedbootstate",
    "ro.boot.vbmeta",
    "ro.bootloader",
    "yasvara",
];

const CORE_INTEGRITY_PATHS: &[&str] = &[
    "init/property_service.cpp",
    "init/init.cpp",
    "init/selinux.cpp",
    "rootdir/init.rc",
];

const YASVARA_SUBSYSTEM_SYMBOLS: &[&str] = &[
    "LelapPolicy",
    "YasvaraLelapService",
    "Lelap",
    "NadaService",
    "SwaraService",
    "HentakService",
    "RabaHaptics",
    "LayangCore",
    "YasvaraLayangService",
    "PentasService",
    "PadatService",
    "FramefxBroker",
    "YasvaraTempelService",
    "TempelNative",
    "YasvaraKetikService",
    "YasvaraSaringService",
    "libyasvara_kaca_rs",
    "KawaseBlurDualFilterV2",
    "Kaca",
    "Sisip",
    "Resik",
    "DisplayFeature",
    "ServiceManager.addService(",
];

const YASVARA_FILE_TOKENS: &[&str] = &[
    "yasvara",
    "lelap",
    "nada",
    "swara",
    "hentak",
    "layang",
    "pentas",
    "padat",
    "framefx",
    "tempel",
    "ketik",
    "saring",
    "kaca",
    "sisip",
    "resik",
    "samar",
    "kait",
    "tabir",
];

// ====================================================== 2. Result Structs

#[derive(Debug, Clone, Default)]
pub struct Gate7Report {
    pub hardening_drop: Vec<String>,
    pub junk_drop: Vec<String>,
    pub latency_risk: Vec<String>,
    pub integrity_watch: Vec<String>,
}

impl Gate7Report {
    pub fn total(&self) -> usize {
        self.hardening_drop.len()
            + self.junk_drop.len()
            + self.latency_risk.len()
            + self.integrity_watch.len()
    }
}

#[derive(Debug, Clone, Default)]
pub struct DryRunRiskReport {
    pub p0_integrity: Vec<String>,
    pub p1_yasvara: Vec<String>,
    pub p1_sig_drift: Vec<String>,
    pub p1_hygiene: Vec<String>,
    pub p1_onyx_abi: Vec<String>,
    pub p0_repo_state: Vec<String>,
    pub gate7: Gate7Report,
}

impl DryRunRiskReport {
    pub fn has_p0(&self) -> bool {
        !self.p0_integrity.is_empty() || !self.p0_repo_state.is_empty()
    }

    pub fn badge_summary(&self) -> String {
        let mut tags = Vec::new();
        if !self.p0_integrity.is_empty() {
            tags.push(format!("[P0-INTEGRITY-RISK:{}]", self.p0_integrity.len()));
        }
        if !self.p0_repo_state.is_empty() {
            tags.push(format!("[P0-STATE:{}]", self.p0_repo_state.len()));
        }
        if !self.p1_yasvara.is_empty() {
            tags.push(format!("[P1-YASVARA-RISK:{}]", self.p1_yasvara.len()));
        }
        if !self.p1_onyx_abi.is_empty() {
            tags.push(format!("[P1-ONYX-ABI-RISK:{}]", self.p1_onyx_abi.len()));
        }
        if !self.p1_sig_drift.is_empty() {
            tags.push(format!("[P1-SIG-DRIFT:{}]", self.p1_sig_drift.len()));
        }
        if !self.p1_hygiene.is_empty() {
            tags.push(format!("[P1-HYGIENE:{}]", self.p1_hygiene.len()));
        }
        let g7 = self.gate7.total();
        if g7 > 0 {
            tags.push(format!(
                "[QPR2:H={}/J={}/L={}/I={}]",
                self.gate7.hardening_drop.len(),
                self.gate7.junk_drop.len(),
                self.gate7.latency_risk.len(),
                self.gate7.integrity_watch.len()
            ));
        }
        tags.join(" ")
    }
}

// ====================================================== 3. Repo Name & Path Classifiers

pub fn canonical_repo_name(ctx: &Ctx, explicit: Option<&str>) -> String {
    if let Some(name) = explicit {
        return name.trim_matches('/').to_string();
    }
    let src_root = ctx.ws_root.join("src");
    if let Ok(rel) = ctx.repo.strip_prefix(&src_root) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() {
            return s;
        }
    }
    ctx.repo
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string())
}

fn repo_kind(repo_name: &str) -> &'static str {
    let low = repo_name.to_ascii_lowercase();
    if low == "frameworks/base" || low.ends_with("frameworks_base") {
        "frameworks/base"
    } else if low == "bionic" || low.ends_with("android_bionic") {
        "bionic"
    } else if low == "system/security" || low.ends_with("system_security") {
        "system/security"
    } else if low == "frameworks/native" || low.ends_with("frameworks_native") {
        "frameworks/native"
    } else if low == "system/core" || low.ends_with("system_core") {
        "system/core"
    } else if low == "frameworks/av" || low.ends_with("frameworks_av") {
        "frameworks/av"
    } else if low == "frameworks/opt/telephony" || low.ends_with("opt_telephony") {
        "frameworks/opt/telephony"
    } else if low == "hardware/interfaces" || low.ends_with("hardware_interfaces") {
        "hardware/interfaces"
    } else {
        "other"
    }
}

fn integrity_symbols_for_repo(repo_name: &str) -> &'static [&'static str] {
    match repo_kind(repo_name) {
        "frameworks/base" => FWB_INTEGRITY_SYMBOLS,
        "bionic" => BIONIC_INTEGRITY_SYMBOLS,
        "system/security" => SECURITY_INTEGRITY_SYMBOLS,
        "frameworks/native" => NATIVE_INTEGRITY_SYMBOLS,
        "system/core" => CORE_INTEGRITY_SYMBOLS,
        _ => &[],
    }
}

fn is_integrity_critical_path(repo_name: &str, file_path: &str) -> bool {
    let low = file_path.to_ascii_lowercase();
    if low.contains("yasvara") && (low.contains("attest") || low.contains("kait") || low.contains("tabir") || low.contains("samar") || low.contains("integrity") || low.contains("spoof") || low.contains("root") || low.contains("superuser") || low.contains("visibility") || low.contains("prop_hide")) {
        return true;
    }
    let paths: &[&str] = match repo_kind(repo_name) {
        "frameworks/base" => FWB_INTEGRITY_CRITICAL_PATHS,
        "bionic" => BIONIC_INTEGRITY_PATHS,
        "system/security" => SECURITY_INTEGRITY_PATHS,
        "frameworks/native" => NATIVE_INTEGRITY_PATHS,
        "system/core" => CORE_INTEGRITY_PATHS,
        _ => &[],
    };
    paths.iter().any(|p| {
        if p.ends_with('/') {
            file_path.starts_with(p)
        } else {
            file_path == *p
        }
    })
}

fn is_yasvara_owned_path(file_path: &str) -> bool {
    let low = file_path.to_ascii_lowercase();
    if low.contains("/yasvara/") || low.starts_with("yasvara/") {
        return true;
    }
    let fname = low.rsplit('/').next().unwrap_or(&low);
    YASVARA_FILE_TOKENS.iter().any(|t| fname.contains(t))
}

fn is_test_or_doc_path(file_path: &str) -> bool {
    let low = file_path.to_ascii_lowercase();
    low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("/tests/")
        || low.contains("/test/")
        || low.contains("/cts/")
        || low.contains("/vts/")
        || low.contains("/robolectric/")
        || low.contains("/testdata/")
        || low.ends_with("test.java")
        || low.ends_with("tests.java")
        || low.ends_with("test.kt")
        || low.ends_with("tests.kt")
        || low.ends_with("_test.cpp")
        || low.ends_with("_test.cc")
        || low.ends_with("_test.c")
        || low.ends_with("_test.rs")
        || low.ends_with(".md")
        || low.ends_with(".txt")
}

fn is_code_source_path(file_path: &str) -> bool {
    matches!(
        Path::new(file_path).extension().and_then(|e| e.to_str()),
        Some("java" | "kt" | "cpp" | "cc" | "c" | "h" | "hpp" | "rs" | "aidl")
    )
}

// ====================================================== 4. Gate 1 Checks (Play Integrity & Stealth)

/// Verify `SystemServer.java` starts `YasvaraAttestationService` / `YasvaraBootDigestPublisher`
/// and `YasvaraKait.start()` inside `startBootstrapServices` strictly BEFORE `ActivityManagerService`.
pub fn check_system_server_boot_order(src: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let lines: Vec<&str> = src.lines().collect();

    // Find startBootstrapServices range
    let mut boot_start: Option<usize> = None;
    let mut boot_end: usize = lines.len();
    for (i, ln) in lines.iter().enumerate() {
        if boot_start.is_none() && ln.contains("void startBootstrapServices(") {
            boot_start = Some(i);
            continue;
        }
        if let Some(bs) = boot_start
            && i > bs + 2
                && (ln.contains("void startCoreServices(") || ln.contains("void startOtherServices("))
            {
                boot_end = i;
                break;
            }
    }

    let Some(bs) = boot_start else {
        return hits;
    };

    let mut ams_line: Option<usize> = None;
    for (i, ln) in lines.iter().enumerate().take(boot_end).skip(bs) {
        if ln.contains("ActivityManagerService.Lifecycle")
            && (ln.contains("startService(") || ln.contains("mActivityManagerService"))
        {
            ams_line = Some(i);
            break;
        }
    }

    let must_precede_ams = [
        ("YasvaraAttestationService", "YasvaraAttestationService"),
        ("YasvaraBootDigestPublisher", "YasvaraBootDigestPublisher"),
        ("YasvaraKait.start(", "YasvaraKait.start()"),
    ];

    if let Some(ams_idx) = ams_line {
        // Strip comments and ignore `import` / `package` lines when locating boot call sites.
        let mut code_lines: Vec<(usize, String)> = Vec::with_capacity(lines.len());
        let mut in_blk = false;
        for (idx, raw) in lines.iter().enumerate() {
            let mut s = *raw;
            if in_blk {
                if let Some(end) = s.find("*/") {
                    s = &s[end + 2..];
                    in_blk = false;
                } else {
                    continue;
                }
            }
            if let Some(st) = s.find("/*")
                && !s[st + 2..].contains("*/")
            {
                in_blk = true;
            }
            let code = strip_c_comments(s).trim();
            if code.is_empty()
                || code.starts_with("import ")
                || code.starts_with("package ")
                || code.starts_with('*')
            {
                continue;
            }
            code_lines.push((idx, code.to_string()));
        }

        for (needle, label) in must_precede_ams {
            if let Some((found_idx, _)) = code_lines.iter().find(|(_, code)| code.contains(needle)) {
                let found_idx = *found_idx;
                if found_idx < bs || found_idx >= boot_end {
                    hits.push(format!(
                        "[P0-INTEGRITY-RISK] SystemServer.java:L{}: `{label}` moved OUTSIDE startBootstrapServices()!",
                        found_idx + 1
                    ));
                } else if found_idx > ams_idx {
                    hits.push(format!(
                        "[P0-INTEGRITY-RISK] SystemServer.java:L{}: `{label}` runs AFTER ActivityManagerService (L{}) — must run strictly before AMS!",
                        found_idx + 1,
                        ams_idx + 1
                    ));
                }
            }
        }
    }
    hits
}

/// Verify `services/proguard.flags` preserves `-keep` rules for native-JNI Yasvara classes.
pub fn check_proguard_keep_rules(pre_txt: &str, head_txt: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let has_active_keep = |txt: &str, sym: &str| -> bool {
        txt.lines().any(|raw| {
            let t = raw.trim();
            !t.starts_with('#') && t.contains(sym)
        })
    };
    for sym in PROGUARD_KEEP_CLASSES {
        if has_active_keep(pre_txt, sym) && !has_active_keep(head_txt, sym) {
            hits.push(format!(
                "[P0-INTEGRITY-RISK] services/proguard.flags: dropped `-keep` rule for `{sym}`!"
            ));
        }
    }
    hits
}

/// Single-pass diff check for Gate 1 symbol/file losses in `pre_ref..head`.
pub fn scan_gate1_diff(
    repo_name: &str,
    diff_text: &str,
    deleted_files: &[String],
) -> Vec<String> {
    let mut hits = Vec::new();
    let syms = integrity_symbols_for_repo(repo_name);

    for df in deleted_files {
        if is_integrity_critical_path(repo_name, df) {
            hits.push(format!(
                "[P0-INTEGRITY-RISK] critical integrity/stealth file DELETED: {df}"
            ));
        }
    }

    if syms.is_empty() {
        return hits;
    }

    // Track per-file (removed, added) counts for each Gate 1 symbol in one pass.
    let mut cur_file: Option<String> = None;
    let mut counts: BTreeMap<(String, &'static str), (usize, usize)> = BTreeMap::new();

    for ln in diff_text.lines() {
        if let Some(p) = ln.strip_prefix("+++ b/") {
            cur_file = Some(p.trim().to_string());
            continue;
        }
        if ln.starts_with("--- ") || ln.starts_with("+++ ") {
            continue;
        }
        let Some(ref file) = cur_file else { continue };
        if is_test_or_doc_path(file) {
            continue;
        }
        if let Some(rest) = ln.strip_prefix('-') {
            for &sym in syms {
                if rest.contains(sym) {
                    counts.entry((file.clone(), sym)).or_insert((0, 0)).0 += 1;
                }
            }
        } else if let Some(rest) = ln.strip_prefix('+') {
            for &sym in syms {
                if rest.contains(sym) {
                    counts.entry((file.clone(), sym)).or_insert((0, 0)).1 += 1;
                }
            }
        }
    }

    for ((file, sym), (rem, add)) in counts {
        if rem > add {
            hits.push(format!(
                "[P0-INTEGRITY-RISK] {file}: integrity/stealth symbol `{sym}` dropped/reduced (-{rem}/+{add})"
            ));
        }
    }
    hits
}

// ====================================================== 5. Gate 2 Checks (Yasvara Subsystem Wipe)

pub fn scan_gate2_wipe(diff_text: &str, deleted_files: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for df in deleted_files {
        if is_yasvara_owned_path(df) {
            hits.push(format!("[P0-YASVARA-WIPE] deleted Yasvara file: {df}"));
        }
    }

    let mut cur_file: Option<String> = None;
    let mut counts: BTreeMap<(String, &'static str), (usize, usize)> = BTreeMap::new();

    for ln in diff_text.lines() {
        if let Some(p) = ln.strip_prefix("+++ b/") {
            cur_file = Some(p.trim().to_string());
            continue;
        }
        if ln.starts_with("--- ") || ln.starts_with("+++ ") {
            continue;
        }
        let Some(ref file) = cur_file else { continue };
        if is_test_or_doc_path(file) {
            continue;
        }
        if let Some(rest) = ln.strip_prefix('-') {
            for &sym in YASVARA_SUBSYSTEM_SYMBOLS {
                if rest.contains(sym) {
                    counts.entry((file.clone(), sym)).or_insert((0, 0)).0 += 1;
                }
            }
        } else if let Some(rest) = ln.strip_prefix('+') {
            for &sym in YASVARA_SUBSYSTEM_SYMBOLS {
                if rest.contains(sym) {
                    counts.entry((file.clone(), sym)).or_insert((0, 0)).1 += 1;
                }
            }
        }
    }

    for ((file, sym), (rem, add)) in counts {
        if rem > add {
            hits.push(format!(
                "[P0-YASVARA-WIPE] {file}: subsystem hook `{sym}` count dropped (-{rem}/+{add})"
            ));
        }
    }
    hits
}

// ====================================================== 6. Gate 3 Checks (Signature Drift & Double-Exec)

/// Extract `(method_name, normalized_params)` from a Java/Kotlin/C++/Rust/AIDL method signature line.
fn extract_method_sig(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('*')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('@')
        || trimmed.starts_with('#')
        || trimmed.starts_with("return ")
        || trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("for ")
        || trimmed.starts_with("for(")
        || trimmed.starts_with("while ")
        || trimmed.starts_with("while(")
        || trimmed.starts_with("switch ")
        || trimmed.starts_with("catch ")
        || trimmed.starts_with("new ")
        || trimmed.contains(" = ")
        || trimmed.contains("=>")
    {
        return None;
    }

    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    if close <= open {
        return None;
    }
    let before = trimmed[..open].trim();
    if before.is_empty() || before.contains('.') || before.contains("->") || before.contains('|') {
        return None;
    }
    // Must look like a declaration (either has visibility/fn/fun/type tokens before the name,
    // or ends with `{` / `)` / `throws ...` / `override` / `const` / `;`).
    let after = trimmed[close + 1..].trim();
    let looks_decl = before.contains(' ')
        || before.contains("::")
        || trimmed.ends_with('{')
        || after.starts_with("throws ")
        || after.starts_with("->")
        || after.starts_with("const")
        || after.starts_with("override");
    if !looks_decl {
        return None;
    }

    // Grab trailing identifier from `before` (handling `Class::method` and generics `<T>`)
    let before_clean = before.trim_end_matches(|c: char| c.is_ascii_whitespace());
    let b = before_clean.as_bytes();
    let mut start = b.len();
    while start > 0 && is_ident_char(b[start - 1]) {
        start -= 1;
    }
    let name = &before_clean[start..];
    if name.len() < 3
        || !is_ident_start(name.as_bytes()[0])
        || matches!(
            name,
            "if" | "for"
                | "while"
                | "switch"
                | "catch"
                | "return"
                | "synchronized"
                | "sizeof"
                | "Some"
                | "None"
                | "Ok"
                | "Err"
                | "Box"
                | "Arc"
                | "Vec"
        )
    {
        return None;
    }
    // Reject Rust enum tuple variants / constructors (`Foo::Bar(...)`) unless explicitly `fn`
    if before.contains("::") && !before.contains("fn ") && name.as_bytes()[0].is_ascii_uppercase() {
        return None;
    }

    let raw_params = &trimmed[open + 1..close];
    let norm_params = raw_params
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    Some((name.to_string(), norm_params))
}

/// Detect parameter-list signature drift on files that carry Yasvara hooks.
pub fn scan_signature_drift(diff_text: &str, yasvara_files: &HashSet<String>) -> Vec<String> {
    let mut hits = Vec::new();
    let mut cur_file: Option<String> = None;
    let mut hunk_rem: Vec<(String, String)> = Vec::new();
    let mut hunk_add: Vec<(String, String)> = Vec::new();

    let flush = |file: &Option<String>,
                 rem: &mut Vec<(String, String)>,
                 add: &mut Vec<(String, String)>,
                 out: &mut Vec<String>| {
        if let Some(f) = file {
            for (rn, rp) in rem.iter() {
                for (an, ap) in add.iter() {
                    if rn == an && rp != ap {
                        out.push(format!(
                            "[P1-SIG-DRIFT] {f}: `{rn}` signature changed: ({}) -> ({})",
                            truncate_str(rp, 55),
                            truncate_str(ap, 55)
                        ));
                    }
                }
            }
        }
        rem.clear();
        add.clear();
    };

    for ln in diff_text.lines() {
        if let Some(p) = ln.strip_prefix("+++ b/") {
            flush(&cur_file, &mut hunk_rem, &mut hunk_add, &mut hits);
            let f = p.trim().to_string();
            cur_file = if yasvara_files.contains(&f) && is_code_source_path(&f) {
                Some(f)
            } else {
                None
            };
            continue;
        }
        if ln.starts_with("@@ ") {
            flush(&cur_file, &mut hunk_rem, &mut hunk_add, &mut hits);
            continue;
        }
        if cur_file.is_none() || ln.starts_with("--- ") || ln.starts_with("+++ ") {
            continue;
        }
        if let Some(r) = ln.strip_prefix('-') {
            if let Some(sig) = extract_method_sig(r) {
                hunk_rem.push(sig);
            }
        } else if let Some(a) = ln.strip_prefix('+')
            && let Some(sig) = extract_method_sig(a) {
                hunk_add.push(sig);
            }
    }
    flush(&cur_file, &mut hunk_rem, &mut hunk_add, &mut hits);
    hits.sort();
    hits.dedup();
    hits
}

const DOUBLE_EXEC_HOOK_TOKENS: &[&str] = &[
    "YasvaraAttestationService",
    "YasvaraBootDigestPublisher",
    "YasvaraKait.start(",
    "YasvaraKait.systemReady(",
    "YasvaraTabirPolicy.",
    "YasvaraAppVisibilityService",
    "SamarHooks.",
    "LelapPolicy.",
    "FramefxBroker",
    "YasvaraSuperUser",
    "YasvaraRootService",
    "ServiceManager.addService(",
];

/// Detect Yasvara hook statements that went from 1 occurrence in `pre_txt` to >= 2 in `head_txt`
/// (classic moved-block double-execution merge hazard).
pub fn detect_dup_hook_in_texts(file: &str, pre_txt: &str, head_txt: &str) -> Vec<String> {
    let mut pre_counts: HashMap<String, usize> = HashMap::new();
    let mut head_counts: HashMap<String, usize> = HashMap::new();

    let count_hooks = |txt: &str, map: &mut HashMap<String, usize>| {
        for raw in txt.lines() {
            let t = raw.trim();
            if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") || t.starts_with("import ") {
                continue;
            }
            if DOUBLE_EXEC_HOOK_TOKENS.iter().any(|tok| t.contains(tok)) && t.contains('(') {
                *map.entry(t.to_string()).or_insert(0) += 1;
            }
        }
    };

    count_hooks(pre_txt, &mut pre_counts);
    count_hooks(head_txt, &mut head_counts);

    let mut hits = Vec::new();
    for (stmt, &hc) in &head_counts {
        let pc = pre_counts.get(stmt).copied().unwrap_or(0);
        if hc >= 2 && hc > pc {
            hits.push(format!(
                "[P1-DOUBLE-EXEC] {file}: hook duplicated ({pc} -> {hc}x): `{}`",
                truncate_str(stmt, 72)
            ));
        }
    }
    hits.sort();
    hits
}

// ====================================================== 7. Gate 4 Checks (Build, Soong, Syntax)

pub fn scan_conflict_markers(path: &str, content: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut saw_open = false;
    let is_code_or_bp = is_code_source_path(path)
        || path.ends_with("Android.bp")
        || path.ends_with(".mk")
        || path.ends_with(".xml")
        || path.ends_with(".te")
        || path.ends_with(".aconfig");

    for (idx, raw) in content.lines().enumerate() {
        if raw.starts_with("<<<<<<< ") || raw == "<<<<<<<" {
            saw_open = true;
            hits.push(format!("{path}:L{}: stray conflict marker `<<<<<<<`", idx + 1));
        } else if raw.starts_with(">>>>>>> ") || raw == ">>>>>>>" {
            saw_open = false;
            hits.push(format!("{path}:L{}: stray conflict marker `>>>>>>>`", idx + 1));
        } else if raw.starts_with("||||||| ") || raw == "|||||||" {
            hits.push(format!("{path}:L{}: stray diff3 marker `|||||||`", idx + 1));
        } else if raw == "=======" && (saw_open || is_code_or_bp) {
            hits.push(format!("{path}:L{}: stray conflict separator `=======`", idx + 1));
        }
    }
    hits
}

const BP_LIST_KEYS: &[&str] = &["srcs", "shared_libs", "static_libs", "whole_static_libs"];

/// Audit an `Android.bp` file for:
///  1. Duplicate module `name: "..."` definitions.
///  2. Duplicate entries inside `srcs`, `shared_libs`, `static_libs`, `whole_static_libs` arrays.
///  3. References inside `srcs` to files in `deleted_files`.
pub fn scan_android_bp(
    bp_path: &str,
    content: &str,
    deleted_files: &HashSet<String>,
) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen_mod_names: HashMap<String, usize> = HashMap::new();

    let bp_dir = Path::new(bp_path)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    let mut brace_depth: i32 = 0;
    let mut active_list: Option<(&'static str, HashMap<String, usize>)> = None;

    for (idx, raw) in content.lines().enumerate() {
        let lno = idx + 1;
        // Strip `//` line comments outside quotes
        let code = strip_bp_line_comment(raw);
        let trim = code.trim();
        if trim.is_empty() {
            continue;
        }

        // Top-level module `name: "..."` appears at brace_depth == 1
        if brace_depth == 1
            && let Some(rest) = trim.strip_prefix("name:")
                && let Some(val) = extract_first_quoted(rest) {
                    if let Some(&prev_line) = seen_mod_names.get(&val) {
                        hits.push(format!(
                            "{bp_path}:L{lno}: duplicate Android.bp module `name: \"{val}\"` (first at L{prev_line})"
                        ));
                    } else {
                        seen_mod_names.insert(val, lno);
                    }
                }

        // Detect start of `srcs: [`, `shared_libs: [`, `static_libs: [`, `whole_static_libs: [`
        if active_list.is_none() {
            for &key in BP_LIST_KEYS {
                let prefix = format!("{key}:");
                if let Some(after_colon) = trim.strip_prefix(&prefix)
                    && let Some(b_idx) = after_colon.find('[') {
                        let mut seen = HashMap::new();
                        let tail = &after_colon[b_idx + 1..];
                        let closed = if let Some(end_idx) = tail.find(']') {
                            collect_bp_list_items(
                                bp_path,
                                &bp_dir,
                                key,
                                lno,
                                &tail[..end_idx],
                                &mut seen,
                                deleted_files,
                                &mut hits,
                            );
                            true
                        } else {
                            collect_bp_list_items(
                                bp_path,
                                &bp_dir,
                                key,
                                lno,
                                tail,
                                &mut seen,
                                deleted_files,
                                &mut hits,
                            );
                            false
                        };
                        if !closed {
                            active_list = Some((key, seen));
                        }
                        break;
                    }
            }
        } else if let Some((key, mut seen)) = active_list.take() {
            if let Some(end_idx) = trim.find(']') {
                collect_bp_list_items(
                    bp_path,
                    &bp_dir,
                    key,
                    lno,
                    &trim[..end_idx],
                    &mut seen,
                    deleted_files,
                    &mut hits,
                );
            } else {
                collect_bp_list_items(
                    bp_path,
                    &bp_dir,
                    key,
                    lno,
                    trim,
                    &mut seen,
                    deleted_files,
                    &mut hits,
                );
                active_list = Some((key, seen));
            }
        }

        // Update brace depth outside quotes
        let mut in_q = false;
        for b in trim.bytes() {
            match b {
                b'"' => in_q = !in_q,
                b'{' if !in_q => brace_depth += 1,
                b'}' if !in_q => brace_depth = (brace_depth - 1).max(0),
                _ => {}
            }
        }
    }
    hits
}

fn strip_bp_line_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_q = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' && (i == 0 || b[i - 1] != b'\\') {
            in_q = !in_q;
        } else if !in_q && i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let q1 = s.find('"')?;
    let rest = &s[q1 + 1..];
    let q2 = rest.find('"')?;
    Some(rest[..q2].to_string())
}

#[allow(clippy::too_many_arguments)]
fn collect_bp_list_items(
    bp_path: &str,
    bp_dir: &str,
    key: &str,
    lno: usize,
    segment: &str,
    seen: &mut HashMap<String, usize>,
    deleted_files: &HashSet<String>,
    hits: &mut Vec<String>,
) {
    let mut rest = segment;
    while let Some(q1) = rest.find('"') {
        rest = &rest[q1 + 1..];
        let Some(q2) = rest.find('"') else { break };
        let item = &rest[..q2];
        rest = &rest[q2 + 1..];
        if item.is_empty() {
            continue;
        }
        if let Some(&prev) = seen.get(item) {
            hits.push(format!(
                "{bp_path}:L{lno}: duplicate `{key}` entry \"{item}\" (first at L{prev})"
            ));
        } else {
            seen.insert(item.to_string(), lno);
        }
        if key == "srcs" && !item.contains('*') && !item.starts_with(':') {
            let full_rel = if bp_dir.is_empty() {
                item.to_string()
            } else {
                format!("{bp_dir}/{item}")
            };
            if deleted_files.contains(&full_rel) {
                hits.push(format!(
                    "{bp_path}:L{lno}: broken `srcs` reference to deleted file `{full_rel}`"
                ));
            }
        }
    }
}

/// Detect duplicate `import` lines and duplicate method signatures at identical class scope
/// in modified Java/Kotlin files.
pub fn scan_java_kt_hygiene(path: &str, content: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen_imports: HashMap<String, usize> = HashMap::new();
    let mut scope_methods: Vec<HashMap<String, usize>> = vec![HashMap::new()];
    let mut depth = 0usize;
    let mut in_block_comment = false;

    for (idx, raw) in content.lines().enumerate() {
        let lno = idx + 1;
        let mut s = raw;
        if in_block_comment {
            if let Some(end) = s.find("*/") {
                s = &s[end + 2..];
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if let Some(st) = s.find("/*")
            && !s[st + 2..].contains("*/") {
                in_block_comment = true;
            }
        let code = strip_c_comments(s).trim();
        if code.is_empty() {
            continue;
        }

        // Duplicate import check
        if code.starts_with("import ") {
            let norm = code.trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" ");
            if let Some(&prev) = seen_imports.get(&norm) {
                hits.push(format!("{path}:L{lno}: duplicate `{norm}` (first at L{prev})"));
            } else {
                seen_imports.insert(norm, lno);
            }
        }

        // Check duplicate method signatures at class member depth (depth == 1)
        if depth == 1 && code.ends_with('{') && !code.starts_with("class ") && !code.starts_with("interface ")
            && let Some((name, params)) = extract_method_sig(code) {
                let sig_key = format!("{name}({params})");
                if let Some(top) = scope_methods.last_mut() {
                    if let Some(&prev) = top.get(&sig_key) {
                        hits.push(format!(
                            "{path}:L{lno}: duplicate method signature `{}` (first at L{prev})",
                            truncate_str(&sig_key, 64)
                        ));
                    } else {
                        top.insert(sig_key, lno);
                    }
                }
            }

        let mut in_q = false;
        for b in code.bytes() {
            match b {
                b'"' => in_q = !in_q,
                b'{' if !in_q => {
                    depth += 1;
                    scope_methods.push(HashMap::new());
                }
                b'}' if !in_q => {
                    depth = depth.saturating_sub(1);
                    if scope_methods.len() > 1 {
                        scope_methods.pop();
                    }
                }
                _ => {}
            }
        }
    }
    hits
}

pub fn scan_selinux_contexts(path: &str, content: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (idx, raw) in content.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(key) = t.split_whitespace().next() {
            if let Some(&prev) = seen.get(key) {
                hits.push(format!("{path}:L{}: duplicate SELinux context key `{key}` (first at L{prev})", idx + 1));
            } else {
                seen.insert(key.to_string(), idx + 1);
            }
        }
    }
    hits
}

// ====================================================== 8. Gate 5 Checks (onyx SM8735 Vendor ABI Bridge)

fn snake_to_camel(flag: &str) -> String {
    let mut out = String::with_capacity(flag.len());
    let mut upper_next = false;
    for ch in flag.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Extract `.aconfig` flags removed (and not re-added in the same `.aconfig` file) from a unified diff.
pub fn extract_deleted_aconfig_flags(diff_text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut cur_aconfig: Option<String> = None;
    let mut rem_flags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add_flags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for ln in diff_text.lines() {
        if let Some(p) = ln.strip_prefix("+++ b/") {
            let f = p.trim();
            cur_aconfig = if f.ends_with(".aconfig") { Some(f.to_string()) } else { None };
            continue;
        }
        let Some(ref ac) = cur_aconfig else { continue };
        if let Some(rest) = ln.strip_prefix('-') {
            if !ln.starts_with("---")
                && let Some(val) = rest.trim().strip_prefix("name:").and_then(extract_first_quoted)
            {
                rem_flags.entry(ac.clone()).or_default().insert(val);
            }
        } else if let Some(rest) = ln.strip_prefix('+')
            && !ln.starts_with("+++")
            && let Some(val) = rest.trim().strip_prefix("name:").and_then(extract_first_quoted)
        {
            add_flags.entry(ac.clone()).or_default().insert(val);
        }
    }

    let mut deleted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (ac, removed) in rem_flags {
        let added = add_flags.get(&ac);
        for flag in removed {
            if !added.is_some_and(|s| s.contains(&flag)) {
                deleted.entry(ac.clone()).or_default().insert(flag);
            }
        }
    }
    deleted
}

/// Scan `candidate_files` under `repo_dir` to find which deleted `.aconfig` flags are actively
/// referenced by Yasvara code (via raw snake_case, Java camelCase `Flags.<camel>`, or `FLAG_<UPPER>`).
pub fn find_referenced_aconfig_flags(
    deleted_by_file: &BTreeMap<String, BTreeSet<String>>,
    repo_dir: &Path,
    candidate_files: &HashSet<String>,
) -> HashSet<String> {
    let mut referenced = HashSet::new();
    if deleted_by_file.is_empty() || candidate_files.is_empty() {
        return referenced;
    }

    let all_flags: Vec<(String, String, String)> = deleted_by_file
        .values()
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|f| {
            let camel = snake_to_camel(f);
            let upper = format!("FLAG_{}", f.to_ascii_uppercase());
            (f.clone(), camel, upper)
        })
        .collect();
    if all_flags.is_empty() {
        return referenced;
    }

    for rel in candidate_files {
        if !is_code_source_path(rel) || is_test_or_doc_path(rel) {
            continue;
        }
        let Ok(txt) = fs::read_to_string(repo_dir.join(rel)) else { continue };
        for (raw, camel, upper) in &all_flags {
            if referenced.contains(raw) {
                continue;
            }
            if word_in_text(&txt, raw)
                || (camel != raw && word_in_text(&txt, camel))
                || word_in_text(&txt, upper)
            {
                referenced.insert(raw.clone());
            }
        }
        if referenced.len() == all_flags.len() {
            break;
        }
    }
    referenced
}

pub fn scan_onyx_abi_risk(
    repo_name: &str,
    changed_files: &[String],
    diff_text: &str,
    yasvara_aconfig_refs: &HashSet<String>,
    is_yasvara_tracked: bool,
) -> Vec<String> {
    let mut hits = Vec::new();
    let rk = repo_kind(repo_name);

    for f in changed_files {
        if is_test_or_doc_path(f) {
            continue;
        }
        match rk {
            "frameworks/native" => {
                if f.starts_with("services/surfaceflinger/") {
                    hits.push(format!("[P1-ONYX-ABI-RISK] SurfaceFlinger/SDM ABI boundary: {f}"));
                } else if f.starts_with("libs/gui/") || f.starts_with("libs/ui/") {
                    hits.push(format!("[P1-ONYX-ABI-RISK] libgui/libui vendor blob ABI boundary: {f}"));
                } else if f.contains("BlurFilter")
                    || f.contains("KawaseBlur")
                    || f.contains("SkiaRenderEngine")
                    || f.starts_with("libs/renderengine/")
                {
                    hits.push(format!("[P1-ONYX-ABI-RISK] RenderEngine / Kaca blur boundary: {f}"));
                }
            }
            "frameworks/opt/telephony" => {
                let low = f.to_ascii_lowercase();
                if low.contains("euicc")
                    || low.contains("lpa")
                    || low.contains("qti")
                    || low.contains("phonefactory")
                    || low.contains("dctracker")
                    || low.contains("gsmcdmaphone")
                    || low.contains("imsphone")
                {
                    hits.push(format!("[P1-ONYX-ABI-RISK] QTI Telephony / Sisip eUICC boundary: {f}"));
                }
            }
            "hardware/interfaces"
                if (f.contains("/aidl_api/") || f.ends_with(".aidl")) => {
                    let critical_hal = [
                        "graphics/", "audio/", "radio/", "camera/", "power/", "vibrator/",
                        "biometrics/", "security/keymint/", "sensors/", "bluetooth/", "wifi/",
                        "health/", "thermal/", "nfc/", "uwb/",
                    ]
                    .iter()
                    .any(|p| f.starts_with(p));
                    if critical_hal {
                        hits.push(format!("[P1-ONYX-ABI-RISK] Frozen HAL AIDL interface change: {f}"));
                    }
                }
            "frameworks/av"
                if (f.ends_with("MediaCodec.cpp")
                    || f.starts_with("media/codec2/")
                    || f.starts_with("services/audiopolicy/")
                    || f.starts_with("services/audioflinger/"))
                => {
                    hits.push(format!("[P1-ONYX-ABI-RISK] Framefx / QTI C2 / Audio HAL boundary: {f}"));
                }
            _ => {}
        }
    }

    // `.aconfig` flag deletions / renames across Yasvara-tracked repos and core frameworks
    let deleted_flags = extract_deleted_aconfig_flags(diff_text);
    for (ac, removed) in deleted_flags {
        for flag in removed {
            let yas_tag = if yasvara_aconfig_refs.contains(&flag) {
                " [REFERENCED BY YASVARA!]"
            } else {
                ""
            };
            if !yas_tag.is_empty()
                || is_yasvara_tracked
                || rk == "frameworks/base"
                || rk == "frameworks/native"
            {
                hits.push(format!(
                    "[P1-ONYX-ABI-RISK] .aconfig flag deleted/renamed: `{flag}` in {ac}{yas_tag}"
                ));
            }
        }
    }

    hits.sort();
    hits.dedup();
    hits
}

// ====================================================== 9. Gate 6 Checks (Half-Merged / Promisor State)

pub fn check_repo_state_guard(dir: &Path, extra_refs: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    for marker in ["MERGE_HEAD", "CHERRY_PICK_HEAD", "REBASE_HEAD", "REVERT_HEAD"] {
        let (rc, out, _) = git_nolazy(dir, &["rev-parse", "--git-path", marker]);
        if rc == 0 {
            let p = out.trim();
            if !p.is_empty() {
                let full = if Path::new(p).is_absolute() {
                    PathBuf::from(p)
                } else {
                    dir.join(p)
                };
                if full.exists() {
                    hits.push(format!("[P0-STATE] leftover {marker} present (half-merged/interrupted op)"));
                }
            }
        }
    }

    let (rc_u, out_u, err_u) = git_nolazy(dir, &["ls-files", "-u"]);
    if rc_u != 0 {
        hits.push(format!(
            "[P0-STATE] git ls-files -u failed: {}",
            err_u.lines().last().unwrap_or("unknown").trim()
        ));
    } else {
        let unmerged_cnt = out_u.lines().filter(|l| !l.trim().is_empty()).count();
        if unmerged_cnt > 0 {
            hits.push(format!("[P0-STATE] {unmerged_cnt} unmerged index entry/entries remain"));
        }
    }

    // Verify HEAD^{tree} and any caller-supplied refs resolve without promisor/object corruption
    for r in std::iter::once(&"HEAD").chain(extra_refs.iter()) {
        let spec = format!("{r}^{{tree}}");
        let (rc, _, err) = git_nolazy(dir, &["rev-parse", "--verify", "--quiet", &spec]);
        if rc != 0 {
            let msg = err.lines().last().unwrap_or("unresolvable tree").trim();
            hits.push(format!("[P0-STATE] promisor/object integrity failure on `{r}`: {msg}"));
        }
    }
    hits
}

// ====================================================== 10. Gate 7 (Pure-Performance QPR2 Hardening/Junk/Latency/Integrity Radar)

fn is_hot_path_for_hardening(repo_name: &str, file_path: &str) -> bool {
    let rk = repo_kind(repo_name);
    if matches!(rk, "bionic" | "frameworks/native" | "frameworks/av" | "system/core" | "system/security")
        || matches!(
            repo_name,
            "art"
                | "system/netd"
                | "system/vold"
                | "system/bpf"
                | "system/zygote"
                | "system/memory/libmeminfo"
                | "external/zstd"
                | "packages/modules/Connectivity"
        )
    {
        return true;
    }
    file_path.starts_with("services/")
        || file_path.starts_with("packages/SystemUI/")
        || file_path.starts_with("libs/")
        || file_path.starts_with("core/jni/")
        || file_path.starts_with("core/java/android/security/")
        || file_path.starts_with("core/java/android/os/")
}

fn is_hot_path_for_latency(repo_name: &str, file_path: &str) -> bool {
    let rk = repo_kind(repo_name);
    file_path.starts_with("services/core/java/")
        || file_path.starts_with("services/core/jni/")
        || (rk == "frameworks/native"
            && (file_path.starts_with("services/surfaceflinger/") || file_path.starts_with("libs/gui/")))
        || (rk == "bionic" && file_path.starts_with("libc/"))
}

fn is_integrity_watch_repo(repo_name: &str) -> bool {
    matches!(
        repo_kind(repo_name),
        "bionic" | "frameworks/base" | "system/core" | "system/security" | "frameworks/native"
    )
}

/// Scan ONLY newly added `+` lines in an incoming upstream diff (`HEAD..theirs` or `pre..head`)
/// for QPR2 pure-performance trim/drop targets and Play Integrity / banking watches.
pub fn scan_gate7_qpr2_diff(
    repo_name: &str,
    diff_text: &str,
    trimmed_hints: &HashSet<String>,
) -> Gate7Report {
    let mut rep = Gate7Report::default();
    let mut cur_file = String::new();
    let mut cur_lno = 0usize;
    let mut skip_file = false;
    let mut in_bp_sanitize = false;
    let mut hunk_has_lock_or_binder = false;
    let mut seen_dedup: HashSet<String> = HashSet::new();

    let mut push_unique = |vec: &mut Vec<String>, key: String, msg: String| {
        if seen_dedup.insert(key) {
            vec.push(msg);
        }
    };

    for ln in diff_text.lines() {
        if let Some(p) = ln.strip_prefix("+++ b/") {
            cur_file = p.trim().to_string();
            cur_lno = 0;
            skip_file = is_test_or_doc_path(&cur_file);
            in_bp_sanitize = false;
            hunk_has_lock_or_binder = false;
            continue;
        }
        if ln.starts_with("@@ ") {
            if let Some(plus_idx) = ln.find('+') {
                let after = &ln[plus_idx + 1..];
                let num_str: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                cur_lno = num_str.parse().unwrap_or(0);
            }
            in_bp_sanitize = false;
            hunk_has_lock_or_binder = false;
            continue;
        }
        if skip_file || cur_file.is_empty() {
            continue;
        }
        if ln.starts_with('-') || ln.starts_with("+++") || ln.starts_with("---") || ln.starts_with('\\') {
            continue;
        }

        let is_add = ln.starts_with('+');
        let line_text = if is_add { &ln[1..] } else { ln };
        let lno_now = cur_lno;
        if cur_lno > 0 {
            cur_lno += 1;
        }

        if line_text.contains("Mutex")
            || line_text.contains("AutoMutex")
            || line_text.contains("synchronized")
            || line_text.contains("IBinder")
            || line_text.contains("Parcel")
            || line_text.contains("transact(")
        {
            hunk_has_lock_or_binder = true;
        }

        if !is_add {
            continue;
        }

        let trim = line_text.trim();
        if trim.is_empty()
            || trim.starts_with("//")
            || trim.starts_with("/*")
            || trim.starts_with('*')
            || trim.starts_with('#')
        {
            continue;
        }

        let is_bp = cur_file.ends_with("Android.bp");
        let hot_hard = is_hot_path_for_hardening(repo_name, &cur_file);

        // ---- Bucket 1: [QPR2-HARDENING-DROP]
        if is_bp && hot_hard {
            if trim.starts_with("sanitize:") {
                in_bp_sanitize = true;
                push_unique(
                    &mut rep.hardening_drop,
                    format!("H:bp_san:{cur_file}:{lno_now}"),
                    format!("[QPR2-HARDENING-DROP] {cur_file}:L{lno_now}: added `sanitize:` block in hot-path Android.bp"),
                );
            } else if in_bp_sanitize && trim == "}," {
                in_bp_sanitize = false;
            }
            for flag in [
                "cfi: true",
                "scs: true",
                "memtag_heap: true",
                "memtag_globals: true",
                "hwaddress: true",
                "integer_overflow: true",
                "all_undefined: true",
                "fuzzer: true",
                "misc_undefined:",
                "-ftrivial-auto-var-init=zero",
                "-fsanitize=",
            ] {
                if trim.contains(flag) {
                    push_unique(
                        &mut rep.hardening_drop,
                        format!("H:bp_flag:{cur_file}:{flag}"),
                        format!("[QPR2-HARDENING-DROP] {cur_file}:L{lno_now}: `{flag}` in hot-path Android.bp"),
                    );
                }
            }
        } else if hot_hard {
            if trim.contains("-ftrivial-auto-var-init=zero")
                || trim.contains("GwpAsan")
                || trim.contains("gwp_asan")
                || (trim.contains("scudo") && (trim.contains("quarantine") || trim.contains("ZeroContents") || trim.contains("zero_contents")))
                || trim.contains("ZeroContents")
            {
                push_unique(
                    &mut rep.hardening_drop,
                    format!("H:scudo:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-HARDENING-DROP] {cur_file}:L{lno_now}: allocator/init hardening tax: `{}`",
                        truncate_str(trim, 70)
                    ),
                );
            } else if trim.contains("StrictMode.enableDefaults")
                || trim.contains("StrictMode.setThreadPolicy")
                || trim.contains("StrictMode.setVmPolicy")
                || trim.contains("StrictMode.noteSlowCall")
            {
                push_unique(
                    &mut rep.hardening_drop,
                    format!("H:strict:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-HARDENING-DROP] {cur_file}:L{lno_now}: StrictMode runtime overhead: `{}`",
                        truncate_str(trim, 70)
                    ),
                );
            }
        }

        // ---- Bucket 2: [QPR2-JUNK-DROP]
        if is_bp {
            for dep in ["statslog", "profcollect", "libperfetto", "libtraced"] {
                if trim.contains(dep) && trim.contains('"') {
                    push_unique(
                        &mut rep.junk_drop,
                        format!("J:bp_dep:{cur_file}:{dep}"),
                        format!("[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: telemetry dep `{dep}` added in Android.bp"),
                    );
                }
            }
        } else {
            let log_spam = (trim.starts_with("Slog.i(")
                || trim.starts_with("Slog.d(")
                || trim.starts_with("ALOGI(")
                || trim.starts_with("ALOGD("))
                && !trim.contains("DEBUG")
                && !trim.contains("DBG");
            if log_spam && hot_hard {
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:log:{cur_file}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: unconditional hot-path log spam `{}`",
                        truncate_str(trim, 68)
                    ),
                );
            }
            if (trim.contains("FrameworkStatsLog.write(") || trim.contains("StatsLog.write(")) && hot_hard {
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:stats:{cur_file}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: telemetry stats write `{}`",
                        truncate_str(trim, 68)
                    ),
                );
            }
            if trim.contains("Trace.traceBegin(") && trim.contains(" + ") {
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:trace:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: Trace.traceBegin string-concat alloc `{}`",
                        truncate_str(trim, 68)
                    ),
                );
            }
            if trim.contains("SystemProperties.set(\"debug.") {
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:dbgprop:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: debug prop write `{}`",
                        truncate_str(trim, 68)
                    ),
                );
            }
            if trim.contains("Profcollect")
                || trim.contains("LooperStats")
                || trim.contains("BinderCallsStats")
            {
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:tel:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: profiler/telemetry hook `{}`",
                        truncate_str(trim, 68)
                    ),
                );
            }
            if cur_file.ends_with("SystemServer.java")
                && (trim.contains("mSystemServiceManager.startService(")
                    || trim.contains("ServiceManager.addService("))
            {
                let low = trim.to_ascii_lowercase();
                let trim_match = trimmed_hints.iter().any(|h| !h.is_empty() && low.contains(h))
                    || low.contains("car")
                    || low.contains("tv")
                    || low.contains("wear")
                    || low.contains("profcollect")
                    || low.contains("stats")
                    || low.contains("telemetry");
                let note = if trim_match { " [TRIM-CANDIDATE]" } else { "" };
                push_unique(
                    &mut rep.junk_drop,
                    format!("J:sys_svc:{lno_now}"),
                    format!(
                        "[QPR2-JUNK-DROP] {cur_file}:L{lno_now}: new always-on SystemServer service{note}: `{}`",
                        truncate_str(trim, 64)
                    ),
                );
            }
        }

        // ---- Bucket 3: [QPR2-LATENCY-RISK]
        if is_hot_path_for_latency(repo_name, &cur_file) {
            if trim.contains("FileUtils.sync(")
                || trim.contains(".finishWrite(")
                || trim.contains("fsync(")
                || trim.contains("fdatasync(")
            {
                push_unique(
                    &mut rep.latency_risk,
                    format!("L:io:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-LATENCY-RISK] {cur_file}:L{lno_now}: synchronous disk sync on hot path: `{}`",
                        truncate_str(trim, 66)
                    ),
                );
            }
            if trim.contains("Settings.Global.get")
                || trim.contains("Settings.Secure.get")
                || trim.contains("Settings.System.get")
            {
                push_unique(
                    &mut rep.latency_risk,
                    format!("L:settings:{cur_file}"),
                    format!(
                        "[QPR2-LATENCY-RISK] {cur_file}:L{lno_now}: Settings IPC read on hot path: `{}`",
                        truncate_str(trim, 66)
                    ),
                );
            }
            if (trim.contains("GetPrimitiveArrayCritical(") || trim.contains("GetByteArrayElements("))
                && hunk_has_lock_or_binder
            {
                push_unique(
                    &mut rep.latency_risk,
                    format!("L:jni:{cur_file}:{lno_now}"),
                    format!(
                        "[QPR2-LATENCY-RISK] {cur_file}:L{lno_now}: JNI critical array near lock/Binder: `{}`",
                        truncate_str(trim, 66)
                    ),
                );
            }
        }

        // ---- Bucket 4: [QPR2-INTEGRITY-WATCH]
        if is_integrity_watch_repo(repo_name) && !is_bp {
            for pat in [
                "Build.IS_DEBUGGABLE",
                "ro.debuggable",
                "ro.boot.verifiedbootstate",
                "ro.boot.vbmeta",
                "ro.boot.flash.locked",
                "IKeyMintDevice",
                "IRemotelyProvisionedComponent",
                "/proc/self/maps",
                "SELinux.isSELinuxEnforced",
                "selinux_check_access",
            ] {
                if trim.contains(pat) {
                    push_unique(
                        &mut rep.integrity_watch,
                        format!("I:{cur_file}:{pat}"),
                        format!(
                            "[QPR2-INTEGRITY-WATCH] {cur_file}:L{lno_now}: new anti-tamper/integrity check `{pat}`: `{}`",
                            truncate_str(trim, 60)
                        ),
                    );
                }
            }
        }
    }

    rep
}

// ====================================================== 11. Batched Dry-Run Analyzer (`sync merge --dry-run`)

fn load_trimmed_service_hints(ws_root: &Path) -> HashSet<String> {
    let mut hints = HashSet::new();
    let p = ws_root.join("manifest/snippets/trim.xml");
    if let Ok(txt) = fs::read_to_string(p) {
        for ln in txt.lines() {
            if let Some(path) = crate::clo::extract_xml_attr(ln, "path")
                && let Some(leaf) = path.rsplit('/').next() {
                    let low = leaf.to_ascii_lowercase();
                    if low.len() >= 4 {
                        hints.insert(low);
                    }
                }
        }
    }
    hints
}

/// Fast, batched, strictly read-only pre-merge risk scan across Gates 1–7 for a single repo
/// comparing `HEAD` (relative to `local_base`) against fetched upstream `theirs_sha`
/// (relative to `upstream_base`). For normal shared-history repos `local_base == upstream_base ==
/// merge_base`; for squashed-base Yasvara repos `local_base = old_rev` (CLO base) and
/// `upstream_base = merge-base(old_rev, theirs_sha)` (AOSP common ancestor) so Gate 7 strictly
/// scans pure incoming AOSP QPR2 additions without CLO noise!
pub fn analyze_dry_run_merge(
    ws_root: &Path,
    repo_dir: &Path,
    repo_name: &str,
    local_base: &str,
    upstream_base: &str,
    theirs_sha: &str,
) -> DryRunRiskReport {
    // Gate 6: repo state guard
    let mut rep = DryRunRiskReport {
        p0_repo_state: check_repo_state_guard(repo_dir, &[theirs_sha]),
        ..Default::default()
    };

    // Batched git call #1: locally modified files (`local_base..HEAD`)
    let (rc_loc, local_out, loc_err) =
        git_nolazy(repo_dir, &["diff", "--name-only", local_base, "HEAD", "--"]);
    if rc_loc != 0 {
        let diag = loc_err.lines().last().unwrap_or("diff --name-only failed").trim();
        rep.p0_repo_state.push(format!("[P0-STATE] git diff failed: {diag}"));
    }
    let local_files: HashSet<String> = local_out
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Batched git call #2: incoming upstream changed files + status (`upstream_base..theirs_sha`)
    let (rc_up, up_ns, up_err) = git_nolazy(
        repo_dir,
        &["diff", "--name-status", "--no-renames", upstream_base, theirs_sha, "--"],
    );
    if rc_up != 0 {
        let diag = up_err.lines().last().unwrap_or("diff --name-status failed").trim();
        rep.p0_repo_state.push(format!("[P0-STATE] git diff failed: {diag}"));
    }
    let mut upstream_files: Vec<String> = Vec::new();
    let mut upstream_deleted: HashSet<String> = HashSet::new();
    for ln in up_ns.lines() {
        let mut parts = ln.split('\t');
        let Some(st) = parts.next() else { continue };
        let Some(path) = parts.next() else { continue };
        let p = path.trim().to_string();
        if p.is_empty() {
            continue;
        }
        if st == "D" {
            upstream_deleted.insert(p.clone());
        }
        upstream_files.push(p);
    }

    // Overlap between Yasvara local modifications and incoming QPR2 changes
    let overlap_files: HashSet<String> = upstream_files
        .iter()
        .filter(|f| local_files.contains(*f))
        .cloned()
        .collect();

    // Gate 1 [P0-INTEGRITY-RISK]: flag ANY incoming upstream file touching Gate 1 critical paths
    // OR overlapping a local file containing Gate 1 symbols!
    let g1_syms = integrity_symbols_for_repo(repo_name);
    let mut yasvara_hooked_files: HashSet<String> = HashSet::new();

    for f in &upstream_files {
        if is_integrity_critical_path(repo_name, f) {
            let ov = if overlap_files.contains(f) { " [BOTH-MODIFIED]" } else { " [UPSTREAM-TOUCH]" };
            rep.p0_integrity.push(format!("[P0-INTEGRITY-RISK] {f}{ov}"));
            yasvara_hooked_files.insert(f.clone());
        }
    }

    for f in &overlap_files {
        let full = repo_dir.join(f);
        if let Ok(txt) = fs::read_to_string(&full) {
            let has_g1 = g1_syms.iter().any(|s| txt.contains(s));
            if has_g1 && !is_integrity_critical_path(repo_name, f) {
                rep.p0_integrity.push(format!(
                    "[P0-INTEGRITY-RISK] {f} [BOTH-MODIFIED, contains integrity/stealth hooks]"
                ));
                yasvara_hooked_files.insert(f.clone());
            }
            let has_g2 = is_yasvara_owned_path(f)
                || YASVARA_SUBSYSTEM_SYMBOLS.iter().any(|s| txt.contains(s))
                || txt.contains("Yasvara")
                || txt.contains("yasvara");
            if has_g2 {
                rep.p1_yasvara.push(format!("[P1-YASVARA-RISK] {f} [BOTH-MODIFIED]"));
                yasvara_hooked_files.insert(f.clone());
            }
        }
    }

    // Gate 4 dry-run: check if upstream deleted a file referenced by a locally-modified Android.bp
    if !upstream_deleted.is_empty() {
        for lf in &local_files {
            if lf.ends_with("Android.bp")
                && let Ok(txt) = fs::read_to_string(repo_dir.join(lf)) {
                    for h in scan_android_bp(lf, &txt, &upstream_deleted) {
                        if h.contains("broken `srcs` reference") {
                            rep.p1_hygiene.push(format!("[P1-HYGIENE] {h}"));
                        }
                    }
                }
        }
    }

    // Batched git call #3: targeted incoming upstream diff for Gate 3 (signature drift),
    // Gate 5 (.aconfig), and Gate 7 (Pure-Performance QPR2 Hardening/Junk/Latency/Integrity Radar).
    // Filter to relevant non-test/non-binary code, Android.bp, and .aconfig paths so partial clones
    // only lazy-fetch small source blobs (never multi-MB assets/prebuilts/tests) and never silently
    // fail under GIT_NO_LAZY_FETCH=1.
    let mut diff_targets: BTreeSet<String> = BTreeSet::new();
    for f in &yasvara_hooked_files {
        diff_targets.insert(f.clone());
    }
    for f in &upstream_files {
        if is_test_or_doc_path(f) {
            continue;
        }
        if f.ends_with(".aconfig") {
            diff_targets.insert(f.clone());
            continue;
        }
        if f.ends_with("Android.bp") && is_hot_path_for_hardening(repo_name, f) {
            diff_targets.insert(f.clone());
            continue;
        }
        if is_code_source_path(f)
            && (is_hot_path_for_hardening(repo_name, f)
                || is_hot_path_for_latency(repo_name, f)
                || (is_integrity_watch_repo(repo_name)
                    && (f.starts_with("core/java/android/security/")
                        || f.starts_with("core/java/android/os/")
                        || f.starts_with("services/")
                        || f.starts_with("libc/")
                        || f.starts_with("init/")
                        || f.starts_with("keystore2/")
                        || f.starts_with("cmds/servicemanager/"))))
        {
            diff_targets.insert(f.clone());
        }
    }

    let mut diff_txt = String::new();
    if !diff_targets.is_empty() {
        let target_vec: Vec<String> = diff_targets.into_iter().collect();
        // Chunk pathspecs to keep argv well below OS limits and let git 2.x batch blob fetches cleanly.
        for chunk in target_vec.chunks(200) {
            let mut args = vec!["diff", "-U2", "--no-renames", upstream_base, theirs_sha, "--"];
            args.extend(chunk.iter().map(|s| s.as_str()));
            let (rc_diff, out_diff, err_diff) = run_cmd("git", &args, repo_dir, None);
            if rc_diff != 0 {
                let diag = err_diff.lines().last().unwrap_or("diff -U2 failed").trim();
                rep.p0_repo_state.push(format!("[P0-STATE] git diff failed: {diag}"));
            } else if !out_diff.is_empty() {
                diff_txt.push_str(&out_diff);
                if !diff_txt.ends_with('\n') {
                    diff_txt.push('\n');
                }
            }
        }
    }

    let is_yasvara_tracked = crate::sync::load_yasvara_snippet_paths(ws_root).contains(repo_name);
    if !diff_txt.is_empty() {
        if !yasvara_hooked_files.is_empty() {
            rep.p1_sig_drift = scan_signature_drift(&diff_txt, &yasvara_hooked_files);
        }
        let deleted_aconfig = extract_deleted_aconfig_flags(&diff_txt);
        let mut aconfig_scan_files = local_files.clone();
        aconfig_scan_files.extend(yasvara_hooked_files.iter().cloned());
        let yasvara_aconfig_refs =
            find_referenced_aconfig_flags(&deleted_aconfig, repo_dir, &aconfig_scan_files);
        rep.p1_onyx_abi = scan_onyx_abi_risk(
            repo_name,
            &upstream_files,
            &diff_txt,
            &yasvara_aconfig_refs,
            is_yasvara_tracked,
        );
        let trim_hints = load_trimmed_service_hints(ws_root);
        rep.gate7 = scan_gate7_qpr2_diff(repo_name, &diff_txt, &trim_hints);
    } else {
        let empty_aconfig_refs = HashSet::new();
        rep.p1_onyx_abi = scan_onyx_abi_risk(
            repo_name,
            &upstream_files,
            "",
            &empty_aconfig_refs,
            is_yasvara_tracked,
        );
    }

    rep.p0_repo_state.sort();
    rep.p0_repo_state.dedup();
    rep.p0_integrity.sort();
    rep.p0_integrity.dedup();
    rep.p1_yasvara.sort();
    rep.p1_yasvara.dedup();
    rep
}

// ====================================================== 12. Live CLI Command: `kawal rom-verify`

pub fn cmd_rom_verify(
    ctx: &Ctx,
    pre_ref: &str,
    head_ref: &str,
    repo_name_ov: Option<&str>,
) -> i32 {
    let repo_name = canonical_repo_name(ctx, repo_name_ov);
    let dir = &ctx.repo;

    println!("==========================================================================================");
    println!("kawal rom-verify: {repo_name} ({pre_ref} -> {head_ref}) [7-Gate ROM Integrity & QPR2 Audit]");
    println!("==========================================================================================");

    let mut p0_fails = 0usize;
    let mut p1_warns = 0usize;

    // ---- Gate 6 [P0 BLOCKING] — Half-Merged / Promisor State Guard (run first!)
    let g6_hits = check_repo_state_guard(dir, &[pre_ref, head_ref]);
    if g6_hits.is_empty() {
        println!("  [PASS] Gate 6 [P0] — Repo state & promisor integrity clean (0 half-merged/unmerged)");
    } else {
        p0_fails += g6_hits.len();
        println!("  [FAIL] Gate 6 [P0] — {} repo/promisor state blocker(s):", g6_hits.len());
        for h in &g6_hits {
            println!("         {h}");
        }
    }

    // Batched git diff queries (2 spawns total for the whole repo!)
    let (rc_ns, ns_out, ns_err) =
        git_nolazy(dir, &["diff", "--name-status", "--no-renames", pre_ref, head_ref, "--"]);
    if rc_ns != 0 {
        eprintln!(
            "!! git diff --name-status {pre_ref} {head_ref} failed: {}",
            ns_err.trim()
        );
        return 2;
    }

    let mut changed_files: Vec<String> = Vec::new();
    let mut deleted_files: Vec<String> = Vec::new();
    let mut modified_or_added: Vec<String> = Vec::new();
    for ln in ns_out.lines() {
        let mut parts = ln.split('\t');
        let Some(st) = parts.next() else { continue };
        let Some(p) = parts.next() else { continue };
        let path = p.trim().to_string();
        if path.is_empty() {
            continue;
        }
        changed_files.push(path.clone());
        if st == "D" {
            deleted_files.push(path);
        } else {
            modified_or_added.push(path);
        }
    }

    let (rc_diff, diff_u2, err_diff) =
        git_nolazy(dir, &["diff", "-U2", "--no-renames", pre_ref, head_ref, "--"]);
    if rc_diff != 0 {
        p0_fails += 1;
        let diag = err_diff.lines().last().unwrap_or("unknown git diff error").trim();
        println!("  [FAIL] Gate 6 [P0] — [P0-STATE] git diff -U2 failed: {diag}");
        println!("------------------------------------------------------------------------------------------");
        println!("Verdict: BLOCKED ({p0_fails} P0 failure(s), {p1_warns} P1 warning(s))");
        return 1;
    }

    // ---- Gate 1 [P0 BLOCKING] — Play Integrity, Keybox, PIF & Stealth Preservation
    let mut g1_hits = scan_gate1_diff(&repo_name, &diff_u2, &deleted_files);
    if repo_kind(&repo_name) == "frameworks/base" {
        let ss_rel = "services/java/com/android/server/SystemServer.java";
        let (rc_ss, ss_txt, _) = git_nolazy(dir, &["show", &format!("{head_ref}:{ss_rel}")]);
        if rc_ss == 0 {
            g1_hits.extend(check_system_server_boot_order(&ss_txt));
        }
        let pg_rel = "services/proguard.flags";
        let (rc_p1, pg_pre, _) = git_nolazy(dir, &["show", &format!("{pre_ref}:{pg_rel}")]);
        let (rc_p2, pg_head, _) = git_nolazy(dir, &["show", &format!("{head_ref}:{pg_rel}")]);
        if rc_p1 == 0 && rc_p2 == 0 {
            g1_hits.extend(check_proguard_keep_rules(&pg_pre, &pg_head));
        }
    }
    if g1_hits.is_empty() {
        println!("  [PASS] Gate 1 [P0] — Play Integrity, Keybox, PIF & Stealth intact");
    } else {
        p0_fails += g1_hits.len();
        println!("  [FAIL] Gate 1 [P0] — {} Play Integrity / Stealth regression(s) BLOCKING:", g1_hits.len());
        for h in g1_hits.iter().take(25) {
            println!("         {h}");
        }
    }

    // ---- Gate 2 [P0 BLOCKING] — Silent Yasvara Subsystem Wipe (`WIPED->THEIRS`)
    let mut g2_hits = scan_gate2_wipe(&diff_u2, &deleted_files);
    // Forensic tree/blob wipe check if `head_ref` is a merge commit (`head^2` exists)
    let (rc_p2, p2_out, _) = git_nolazy(dir, &["rev-parse", "--verify", "--quiet", &format!("{head_ref}^2")]);
    let theirs_parent = if rc_p2 == 0 { Some(p2_out.trim().to_string()) } else { None };
    if let Some(ref theirs_sha) = theirs_parent {
        let (rc_mb, mb_out, _) = git_nolazy(dir, &["merge-base", pre_ref, theirs_sha]);
        if rc_mb == 0 {
            let mb = mb_out.trim();
            let loc_out = git_nolazy(dir, &["diff", "--name-only", mb, pre_ref, "--"]).1;
            let loc_set: HashSet<String> = loc_out.lines().map(|s| s.trim().to_string()).collect();
            let parse_ls = |r: &str| -> HashMap<String, String> {
                let mut m = HashMap::new();
                for l in git_nolazy(dir, &["ls-tree", "-r", r]).1.lines() {
                    if let Some((meta, path)) = l.split_once('\t') {
                        let mut sp = meta.split_whitespace();
                        if let (Some(_), Some("blob"), Some(sha)) = (sp.next(), sp.next(), sp.next()) {
                            m.insert(path.to_string(), sha.to_string());
                        }
                    }
                }
                m
            };
            let head_blobs = parse_ls(head_ref);
            let their_blobs = parse_ls(theirs_sha);
            let pre_blobs = parse_ls(pre_ref);
            for lf in &loc_set {
                if let (Some(hb), Some(tb), Some(pb)) =
                    (head_blobs.get(lf), their_blobs.get(lf), pre_blobs.get(lf))
                    && hb == tb && pb != tb && (is_yasvara_owned_path(lf) || is_integrity_critical_path(&repo_name, lf)) {
                        g2_hits.push(format!(
                            "[P0-YASVARA-WIPE] WIPED->THEIRS: {lf} matches upstream verbatim (local Yasvara delta discarded!)"
                        ));
                    }
            }
        }
    }
    if g2_hits.is_empty() {
        println!("  [PASS] Gate 2 [P0] — Zero silent Yasvara subsystem wipes (WIPED->THEIRS)");
    } else {
        p0_fails += g2_hits.len();
        println!("  [FAIL] Gate 2 [P0] — {} Yasvara subsystem wipe(s) BLOCKING:", g2_hits.len());
        for h in g2_hits.iter().take(25) {
            println!("         {h}");
        }
    }

    // Identify modified files that contain Yasvara hooks (for Gate 3)
    let mut yasvara_mod_files: HashSet<String> = HashSet::new();
    let mut g3_double_exec: Vec<String> = Vec::new();
    for f in &modified_or_added {
        if !is_code_source_path(f) || is_test_or_doc_path(f) {
            continue;
        }
        let p = dir.join(f);
        let Ok(head_txt) = fs::read_to_string(&p) else { continue };
        let has_yas = is_yasvara_owned_path(f)
            || is_integrity_critical_path(&repo_name, f)
            || head_txt.contains("Yasvara")
            || YASVARA_SUBSYSTEM_SYMBOLS.iter().any(|s| head_txt.contains(s));
        if has_yas {
            yasvara_mod_files.insert(f.clone());
            let (rc_pre, pre_txt, _) = git_nolazy(dir, &["show", &format!("{pre_ref}:{f}")]);
            if rc_pre == 0 {
                g3_double_exec.extend(detect_dup_hook_in_texts(f, &pre_txt, &head_txt));
            }
        }
    }

    // ---- Gate 3 [P1] — Dead-Overload, Signature Drift & Double-Execution Detector
    let mut g3_hits = scan_signature_drift(&diff_u2, &yasvara_mod_files);
    g3_hits.extend(g3_double_exec);
    if g3_hits.is_empty() {
        println!("  [PASS] Gate 3 [P1] — Zero signature drift / dead-overload / double-exec hits");
    } else {
        p1_warns += g3_hits.len();
        println!("  [WARN] Gate 3 [P1] — {} signature-drift / double-execution hit(s):", g3_hits.len());
        for h in g3_hits.iter().take(20) {
            println!("         {h}");
        }
    }

    // ---- Gate 4 [P1] — Build, Soong, SELinux & Syntax Hygiene
    let del_set: HashSet<String> = deleted_files.iter().cloned().collect();
    let mut g4_hits: Vec<String> = Vec::new();
    for f in &modified_or_added {
        let full = dir.join(f);
        let Ok(txt) = fs::read_to_string(&full) else { continue };
        g4_hits.extend(scan_conflict_markers(f, &txt));
        if f.ends_with("Android.bp") {
            g4_hits.extend(scan_android_bp(f, &txt, &del_set));
        } else if f.ends_with(".java") || f.ends_with(".kt") {
            g4_hits.extend(scan_java_kt_hygiene(f, &txt));
        } else if f.ends_with("service_contexts") || f.ends_with("property_contexts") {
            g4_hits.extend(scan_selinux_contexts(f, &txt));
        }
    }
    if g4_hits.is_empty() {
        println!(
            "  [PASS] Gate 4 [P1] — Build/Soong/SELinux/syntax hygiene clean ({} file(s) scanned)",
            modified_or_added.len()
        );
    } else {
        p1_warns += g4_hits.len();
        println!("  [WARN] Gate 4 [P1] — {} build/Soong/syntax hygiene issue(s):", g4_hits.len());
        for h in g4_hits.iter().take(25) {
            println!("         {h}");
        }
    }

    // ---- Gate 5 [P1] — onyx (SM8735) CLO-to-AOSP Vendor ABI Bridge Watch
    let deleted_aconfig = extract_deleted_aconfig_flags(&diff_u2);
    let yasvara_aconfig_refs = find_referenced_aconfig_flags(&deleted_aconfig, dir, &yasvara_mod_files);
    let is_yasvara_tracked = crate::sync::load_yasvara_snippet_paths(&ctx.ws_root).contains(&repo_name);
    let g5_hits = scan_onyx_abi_risk(
        &repo_name,
        &changed_files,
        &diff_u2,
        &yasvara_aconfig_refs,
        is_yasvara_tracked,
    );
    if g5_hits.is_empty() {
        println!("  [PASS] Gate 5 [P1] — Zero onyx (SM8735) vendor ABI bridge collisions");
    } else {
        p1_warns += g5_hits.len();
        println!("  [WARN] Gate 5 [P1] — {} onyx SM8735 vendor ABI bridge watch hit(s):", g5_hits.len());
        for h in g5_hits.iter().take(20) {
            println!("         {h}");
        }
    }

    // ---- Gate 7 [P1 ADVISORY] — Pure-Performance QPR2 Hardening-Tax, Junk & Latency Radar
    // Always audit the actual merged result (`pre_ref..head_ref`) so intentionally dropped
    // upstream hardening/junk/telemetry is not falsely reported.
    let trim_hints = load_trimmed_service_hints(&ctx.ws_root);
    let g7 = scan_gate7_qpr2_diff(&repo_name, &diff_u2, &trim_hints);
    println!(
        "  [INFO] Gate 7 [P1] — Pure-Performance QPR2 Radar: HARDENING-DROP={} | JUNK-DROP={} | LATENCY-RISK={} | INTEGRITY-WATCH={}",
        g7.hardening_drop.len(),
        g7.junk_drop.len(),
        g7.latency_risk.len(),
        g7.integrity_watch.len()
    );
    for h in g7.hardening_drop.iter().take(12) {
        println!("         {h}");
    }
    for h in g7.junk_drop.iter().take(12) {
        println!("         {h}");
    }
    for h in g7.latency_risk.iter().take(10) {
        println!("         {h}");
    }
    for h in g7.integrity_watch.iter().take(10) {
        println!("         {h}");
    }

    println!("------------------------------------------------------------------------------------------");
    let verdict = if p0_fails > 0 {
        format!("BLOCKED ({p0_fails} P0 failure(s), {p1_warns} P1 warning(s))")
    } else if p1_warns > 0 {
        format!("PASS WITH WARNINGS (0 P0, {p1_warns} P1 warning(s), {} Gate-7 advisory)", g7.total())
    } else {
        format!("CLEAN PASS (0 P0, 0 P1, {} Gate-7 advisory)", g7.total())
    };
    println!("Verdict: {verdict}");
    if p0_fails > 0 { 1 } else { 0 }
}

// ====================================================== 13. Unit Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gate1_integrity_wipe_and_boot_order() {
        let diff = r#"diff --git a/services/java/com/android/server/SystemServer.java b/services/java/com/android/server/SystemServer.java
--- a/services/java/com/android/server/SystemServer.java
+++ b/services/java/com/android/server/SystemServer.java
@@ -100,4 +100,1 @@
-        YasvaraKait.start();
-        mSystemServiceManager.startService(YasvaraAttestationService.class);
+        // upstream replaced
"#;
        let hits = scan_gate1_diff("frameworks/base", diff, &[]);
        assert!(hits.iter().any(|h| h.contains("YasvaraKait.start")));
        assert!(hits.iter().any(|h| h.contains("YasvaraAttestationService")));

        // Boot order check: top-of-file imports + comments must NOT trigger false positives
        let good_ss = r#"
package com.android.server;
import com.android.server.yasvara.YasvaraAttestationService;
import com.android.server.yasvara.YasvaraBootDigestPublisher;
import com.android.server.yasvara.kait.YasvaraKait;
/* YasvaraAttestationService javadoc mention */
// YasvaraBootDigestPublisher comment mention
public final class SystemServer {
    private void startBootstrapServices(@NonNull TimingsTraceAndSlog t) {
        mSystemServiceManager.startService(YasvaraAttestationService.class);
        YasvaraBootDigestPublisher.publish();
        YasvaraKait.start();
        mActivityManagerService = ActivityManagerService.Lifecycle.startService(
                mSystemServiceManager, atm);
    }
    private void startCoreServices(@NonNull TimingsTraceAndSlog t) {}
}
"#;
        assert!(check_system_server_boot_order(good_ss).is_empty());

        // Boot order check: Kait placed AFTER AMS + Attestation moved OUTSIDE -> 2 P0 fails
        let bad_ss = r#"
import com.android.server.yasvara.YasvaraAttestationService;
import com.android.server.yasvara.YasvaraBootDigestPublisher;
public final class SystemServer {
    private void startBootstrapServices(@NonNull TimingsTraceAndSlog t) {
        YasvaraBootDigestPublisher.publish();
        mActivityManagerService = ActivityManagerService.Lifecycle.startService(
                mSystemServiceManager, atm);
        YasvaraKait.start();
    }
    private void startCoreServices(@NonNull TimingsTraceAndSlog t) {
        mSystemServiceManager.startService(YasvaraAttestationService.class);
    }
}
"#;
        let order_hits = check_system_server_boot_order(bad_ss);
        assert_eq!(order_hits.len(), 2);
        assert!(order_hits.iter().any(|h| h.contains("AFTER ActivityManagerService")));
        assert!(order_hits.iter().any(|h| h.contains("OUTSIDE startBootstrapServices")));

        // Proguard keep-rule drop check
        let pre_pg = "-keep class com.android.server.yasvara.YasvaraIntegrityNative { *; }\n";
        let post_pg = "# stripped\n";
        let pg_hits = check_proguard_keep_rules(pre_pg, post_pg);
        assert_eq!(pg_hits.len(), 1);
        assert!(pg_hits[0].contains("YasvaraIntegrityNative"));
    }

    #[test]
    fn test_gate2_yasvara_subsystem_wipe() {
        let diff = r#"+++ b/services/java/com/android/server/SystemServer.java
@@ -200,2 +200,0 @@
-        mSystemServiceManager.startService(PadatService.class);
-        ServiceManager.addService("lelap", new YasvaraLelapService());
"#;
        let del = vec!["services/core/java/com/android/server/yasvara/nada/NadaService.java".to_string()];
        let hits = scan_gate2_wipe(diff, &del);
        assert!(hits.iter().any(|h| h.contains("NadaService.java")));
        assert!(hits.iter().any(|h| h.contains("PadatService")));
        assert!(hits.iter().any(|h| h.contains("ServiceManager.addService(")));
    }

    #[test]
    fn test_gate3_signature_drift_and_double_exec() {
        let diff = r#"+++ b/services/core/java/com/android/server/pm/AppsFilterBase.java
@@ -55,1 +55,1 @@
-    public boolean shouldFilterApplication(PackageDataSnapshot snapshot, int callingUid, Object setting) {
+    public boolean shouldFilterApplication(PackageDataSnapshot snapshot, int callingUid, Object setting, int userId) {
"#;
        let mut yas_files = HashSet::new();
        yas_files.insert("services/core/java/com/android/server/pm/AppsFilterBase.java".to_string());
        let drift = scan_signature_drift(diff, &yas_files);
        assert_eq!(drift.len(), 1);
        assert!(drift[0].contains("shouldFilterApplication"));

        let pre = "void boot() {\n    YasvaraKait.start();\n}\n";
        let post = "void boot() {\n    YasvaraKait.start();\n    YasvaraKait.start();\n}\n";
        let dup = detect_dup_hook_in_texts("SystemServer.java", pre, post);
        assert_eq!(dup.len(), 1);
        assert!(dup[0].contains("[P1-DOUBLE-EXEC]"));
    }

    #[test]
    fn test_gate4_android_bp_dups_deleted_src_and_java_dups() {
        let bp = r#"
cc_library_shared {
    name: "libfoo",
    srcs: [
        "a.cpp",
        "a.cpp",
        "gone.cpp",
    ],
    shared_libs: [
        "libbase",
        "libbase",
    ],
}
cc_library_shared {
    name: "libfoo",
}
"#;
        let mut deleted = HashSet::new();
        deleted.insert("libs/gui/gone.cpp".to_string());
        let bp_hits = scan_android_bp("libs/gui/Android.bp", bp, &deleted);
        assert!(bp_hits.iter().any(|h| h.contains("duplicate Android.bp module `name: \"libfoo\"`")));
        assert!(bp_hits.iter().any(|h| h.contains("duplicate `srcs` entry \"a.cpp\"")));
        assert!(bp_hits.iter().any(|h| h.contains("duplicate `shared_libs` entry \"libbase\"")));
        assert!(bp_hits.iter().any(|h| h.contains("broken `srcs` reference to deleted file `libs/gui/gone.cpp`")));

        let java = "import android.os.Binder;\nimport android.os.Binder;\nclass A {\n  void foo(int x) {\n  }\n  void foo(int x) {\n  }\n}\n";
        let j_hits = scan_java_kt_hygiene("A.java", java);
        assert!(j_hits.iter().any(|h| h.contains("duplicate `import android.os.Binder`")));
        assert!(j_hits.iter().any(|h| h.contains("duplicate method signature `foo(int x)`")));

        let bad_markers = "<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> theirs\n";
        assert_eq!(scan_conflict_markers("Test.java", bad_markers).len(), 3);
    }

    #[test]
    fn test_gate5_onyx_abi_bridge_and_aconfig() {
        let changed = vec![
            "libs/renderengine/skia/filters/KawaseBlurFilter.cpp".to_string(),
            "services/surfaceflinger/SurfaceFlinger.cpp".to_string(),
        ];
        let ac_diff = r#"+++ b/services/core/flags.aconfig
@@ -10,3 +10,0 @@
-flag {
-    name: "legacy_blur_flag"
-}
-flag {
-    name: "extra_settings_flag"
-}
"#;
        // Verify wired helper extracts deleted flags and matches camelCase & snake_case refs on disk
        let tmp = std::env::temp_dir().join(format!("kawal_g5_aconfig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).expect("mkdir");
        fs::write(
            tmp.join("src/YasvaraBlurHook.java"),
            "class YasvaraBlurHook { boolean ok() { return Flags.legacyBlurFlag(); } }\n",
        )
        .expect("write");

        let deleted = extract_deleted_aconfig_flags(ac_diff);
        let mut yas_files = HashSet::new();
        yas_files.insert("src/YasvaraBlurHook.java".to_string());
        let refs = find_referenced_aconfig_flags(&deleted, &tmp, &yas_files);
        assert!(refs.contains("legacy_blur_flag"));
        assert!(!refs.contains("extra_settings_flag"));

        let hits = scan_onyx_abi_risk("frameworks/native", &changed, ac_diff, &refs, true);
        assert!(hits.iter().any(|h| h.contains("KawaseBlurFilter.cpp")));
        assert!(hits.iter().any(|h| h.contains("SurfaceFlinger.cpp")));
        assert!(hits.iter().any(|h| h.contains("legacy_blur_flag") && h.contains("REFERENCED BY YASVARA")));

        // Verify yasvara.xml-tracked repos outside frameworks/base & frameworks/native still report deleted .aconfig flags
        let tracked_hits = scan_onyx_abi_risk("packages/apps/Settings", &[], ac_diff, &HashSet::new(), true);
        assert!(tracked_hits.iter().any(|h| h.contains("extra_settings_flag")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_analyze_dry_run_merge_fails_loudly_on_git_diff_error() {
        let tmp = std::env::temp_dir().join(format!("kawal_diff_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        assert_eq!(run_cmd("git", &["init", "-q"], &tmp, None).0, 0);
        let _ = run_cmd("git", &["config", "user.email", "t@t"], &tmp, None);
        let _ = run_cmd("git", &["config", "user.name", "t"], &tmp, None);
        fs::write(tmp.join("a.txt"), "ok\n").expect("write");
        assert_eq!(run_cmd("git", &["add", "a.txt"], &tmp, None).0, 0);
        assert_eq!(run_cmd("git", &["commit", "-q", "--no-gpg-sign", "-m", "init"], &tmp, None).0, 0);

        let rep = analyze_dry_run_merge(
            &tmp,
            &tmp,
            "frameworks/base",
            "0000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000",
            "HEAD",
        );
        assert!(rep.has_p0());
        assert!(rep.p0_repo_state.iter().any(|h| h.contains("[P0-STATE] git diff failed:")));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_gate7_pure_performance_qpr2_radar() {
        let diff = r#"+++ b/services/core/jni/Android.bp
@@ -10,0 +10,6 @@
+    sanitize: {
+        cfi: true,
+        memtag_heap: true,
+    },
+    shared_libs: [
+        "libstatslog_foo",
+    ],
+++ b/services/core/java/com/android/server/am/ActivityManagerService.java
@@ -50,0 +50,6 @@
+        Trace.traceBegin(TRACE_TAG, "bind " + pkgName);
+        Slog.i(TAG, "noisy upstream log");
+        FileUtils.sync(fos);
+        if (Build.IS_DEBUGGABLE) {
+            StrictMode.enableDefaults();
+        }
"#;
        let rep = scan_gate7_qpr2_diff("frameworks/base", diff, &HashSet::new());
        assert!(rep.hardening_drop.iter().any(|h| h.contains("cfi: true")));
        assert!(rep.hardening_drop.iter().any(|h| h.contains("memtag_heap: true")));
        assert!(rep.hardening_drop.iter().any(|h| h.contains("StrictMode")));
        assert!(rep.junk_drop.iter().any(|h| h.contains("Trace.traceBegin")));
        assert!(rep.junk_drop.iter().any(|h| h.contains("Slog.i")));
        assert!(rep.junk_drop.iter().any(|h| h.contains("statslog")));
        assert!(rep.latency_risk.iter().any(|h| h.contains("FileUtils.sync")));
        assert!(rep.integrity_watch.iter().any(|h| h.contains("Build.IS_DEBUGGABLE")));
    }

    #[test]
    fn test_gate6_half_merged_state_guard() {
        let tmp = std::env::temp_dir().join(format!("kawal_g6_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        assert_eq!(run_cmd("git", &["init", "-q"], &tmp, None).0, 0);
        let _ = run_cmd("git", &["config", "user.email", "t@t"], &tmp, None);
        let _ = run_cmd("git", &["config", "user.name", "t"], &tmp, None);
        fs::write(tmp.join("a.txt"), "hello\n").expect("write");
        assert_eq!(run_cmd("git", &["add", "a.txt"], &tmp, None).0, 0);
        assert_eq!(run_cmd("git", &["commit", "-q", "--no-gpg-sign", "-m", "init"], &tmp, None).0, 0);

        // Clean repo passes Gate 6
        assert!(check_repo_state_guard(&tmp, &[]).is_empty());

        // Leftover MERGE_HEAD triggers P0 block
        fs::write(tmp.join(".git/MERGE_HEAD"), "0000000000000000000000000000000000000000\n").expect("write");
        let hits = check_repo_state_guard(&tmp, &[]);
        assert!(hits.iter().any(|h| h.contains("MERGE_HEAD")));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_dry_run_risk_report_badges() {
        let mut r = DryRunRiskReport::default();
        assert!(!r.has_p0());
        r.p0_integrity.push("[P0-INTEGRITY-RISK] SystemServer.java".into());
        assert!(r.has_p0());
        assert!(r.badge_summary().contains("[P0-INTEGRITY-RISK:1]"));
    }
}
