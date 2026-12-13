use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::util::*;

// ====================================================== 1. Manifest XML Parser & Diff

pub const AOSP_BASE: &str = "https://android.googlesource.com";
pub const CLO_BASE: &str = "https://git.codelinaro.org/clo/la";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamKind {
    #[default]
    Clo,
    Aosp,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRemote {
    pub name: String,
    pub fetch: String,
    pub raw_fetch: String,
    pub revision: Option<String>,
    pub kind: UpstreamKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRef {
    pub name: String,
    pub project: String,
    pub tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveProject {
    pub name: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestProject {
    pub name: String,
    pub path: String,
    pub revision: String,
    pub upstream: String,
    pub remote: String,
    pub remote_fetch: String,
    pub kind: UpstreamKind,
}

impl ManifestProject {
    pub fn is_aosp(&self) -> bool {
        self.kind == UpstreamKind::Aosp
    }

    pub fn fetch_url(&self) -> String {
        build_project_url(self.kind, &self.remote_fetch, &self.name)
    }
}

#[derive(Debug, Default, Clone)]
pub struct Manifest {
    pub remotes: BTreeMap<String, ManifestRemote>,
    pub default_remote: String,
    pub default_revision: String,
    pub is_aosp: bool,
    pub kind: UpstreamKind,
    pub refs: BTreeMap<String, ManifestRef>,
    pub projects: BTreeMap<String, ManifestProject>,
    pub remove_projects: Vec<RemoveProject>,
}

pub fn build_project_url(kind: UpstreamKind, remote_fetch: &str, name: &str) -> String {
    let base = remote_fetch.trim_end_matches('/');
    let proj = name.trim_start_matches('/');
    match kind {
        UpstreamKind::Aosp => {
            let b = if base.is_empty() { AOSP_BASE } else { base };
            format!("{b}/{proj}")
        }
        UpstreamKind::Clo => {
            let b = if base.is_empty() { CLO_BASE } else { base };
            if proj.ends_with(".git") {
                format!("{b}/{proj}")
            } else {
                format!("{b}/{proj}.git")
            }
        }
        UpstreamKind::Custom => {
            if base.is_empty() {
                proj.to_string()
            } else {
                format!("{base}/{proj}")
            }
        }
    }
}

/// Tokenize XML tags (`<...>`) across multiple lines while ignoring XML comments (`<!-- ... -->`)
/// and respecting quoted attribute values.
pub(crate) fn iter_xml_tags(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut tags = Vec::new();
    let mut i = 0;

    while i < n {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip XML comment `<!-- ... -->`
        if i + 4 <= n && &bytes[i..i + 4] == b"<!--" {
            i += 4;
            while i + 3 <= n && &bytes[i..i + 3] != b"-->" {
                i += 1;
            }
            i = (i + 3).min(n);
            continue;
        }
        // Skip processing instructions `<?...?>` or declarations `<!...>`
        if i + 1 < n && (bytes[i + 1] == b'?' || bytes[i + 1] == b'!') {
            while i < n && bytes[i] != b'>' {
                i += 1;
            }
            if i < n {
                i += 1;
            }
            continue;
        }

        let start = i;
        i += 1;
        let mut quote: u8 = 0;
        while i < n {
            let b = bytes[i];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                i += 1;
                break;
            }
            i += 1;
        }
        if let Some(slice) = text.get(start..i) {
            let trimmed = slice.trim();
            if trimmed.starts_with('<') && trimmed.ends_with('>') {
                tags.push(trimmed.to_string());
            }
        }
    }
    tags
}

/// Extract XML attribute value respecting attribute-name word boundaries and single/double quotes.
pub(crate) fn extract_xml_attr(tag: &str, key: &str) -> Option<String> {
    let kb = key.as_bytes();
    let tb = tag.as_bytes();
    let mut pos = 0;
    while let Some(rel) = tag[pos..].find(key) {
        let idx = pos + rel;
        // Must be preceded by ASCII whitespace so `name=` doesn't match `foo-name=`.
        let boundary_ok = idx > 0 && tb[idx - 1].is_ascii_whitespace();
        let after_key = idx + kb.len();
        if boundary_ok && after_key < tb.len() {
            let mut j = after_key;
            while j < tb.len() && tb[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < tb.len() && tb[j] == b'=' {
                j += 1;
                while j < tb.len() && tb[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < tb.len() && (tb[j] == b'"' || tb[j] == b'\'') {
                    let q = tb[j];
                    let val_start = j + 1;
                    if let Some(end_rel) = tag[val_start..].find(q as char) {
                        return Some(tag[val_start..val_start + end_rel].to_string());
                    }
                }
            }
        }
        pos = idx + 1;
    }
    None
}

pub(crate) fn tag_name(tag: &str) -> &str {
    let inner = tag.trim_start_matches('<').trim_end_matches('>').trim_end_matches('/');
    inner.split_whitespace().next().unwrap_or("")
}

fn classify_url_kind(url: &str, remote_name: &str, review: Option<&str>) -> UpstreamKind {
    let low = url.to_ascii_lowercase();
    if low.contains("android.googlesource.com") {
        return UpstreamKind::Aosp;
    }
    if low.contains("codelinaro.org") {
        return UpstreamKind::Clo;
    }
    if let Some(rev) = review {
        let rlow = rev.to_ascii_lowercase();
        if rlow.contains("android-review.googlesource.com") {
            return UpstreamKind::Aosp;
        }
    }
    if remote_name == "aosp" {
        return UpstreamKind::Aosp;
    }
    if remote_name.starts_with("clo") {
        return UpstreamKind::Clo;
    }
    UpstreamKind::Custom
}

fn resolve_relative_url(base: &str, rel: &str) -> String {
    let base_trimmed = base.trim_end_matches('/');
    let Some((scheme, rest)) = base_trimmed.split_once("://") else {
        return base_trimmed.to_string();
    };
    let mut parts: Vec<&str> = rest.split('/').collect();
    if parts.is_empty() {
        return base_trimmed.to_string();
    }
    let host = parts.remove(0);
    // In repo manifests, relative `fetch` is evaluated relative to the manifest repo URL's parent
    // when the base URL points to a manifest repo (e.g. `.../platform/manifest`), or server root.
    if parts.last().copied() == Some("manifest") || parts.last().copied() == Some("manifest.git") {
        parts.pop();
    }
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}/{}", parts.join("/"))
    }
}

pub(crate) fn resolve_remote_fetch(
    remote_name: &str,
    raw_fetch: &str,
    review: Option<&str>,
    base_url: Option<&str>,
    manifest_has_aosp: bool,
) -> (String, UpstreamKind) {
    let trimmed = raw_fetch.trim();
    if trimmed.contains("://") || trimmed.starts_with("git@") {
        let clean = trimmed.trim_end_matches('/').to_string();
        let kind = classify_url_kind(&clean, remote_name, review);
        return (clean, kind);
    }
    // Relative fetch such as `".."`, `"."`, `"../.."`
    if let Some(base) = base_url {
        let resolved = resolve_relative_url(base, trimmed);
        let kind = classify_url_kind(&resolved, remote_name, review);
        return (resolved, kind);
    }
    let rev_low = review.unwrap_or("").to_ascii_lowercase();
    if remote_name == "aosp"
        || rev_low.contains("android-review.googlesource.com")
        || (manifest_has_aosp && trimmed == "..")
    {
        return (AOSP_BASE.to_string(), UpstreamKind::Aosp);
    }
    if rev_low.contains("lineageos.org") || remote_name == "github" || remote_name == "lineage" {
        return ("https://github.com".to_string(), UpstreamKind::Custom);
    }
    if remote_name.starts_with("clo") {
        return (CLO_BASE.to_string(), UpstreamKind::Clo);
    }
    (CLO_BASE.to_string(), UpstreamKind::Clo)
}

pub fn parse_manifest_xml(text: &str) -> Manifest {
    parse_manifest_xml_with_base(text, None)
}

pub fn parse_manifest_xml_with_base(text: &str, base_url: Option<&str>) -> Manifest {
    let mut m = Manifest::default();
    let tags = iter_xml_tags(text);

    // Pre-scan to detect if this manifest declares an AOSP remote (`<remote name="aosp" ...>`).
    let manifest_has_aosp = tags.iter().any(|t| {
        tag_name(t) == "remote"
            && (extract_xml_attr(t, "name").as_deref() == Some("aosp")
                || extract_xml_attr(t, "fetch")
                    .as_deref()
                    .is_some_and(|f| f.contains("android.googlesource.com"))
                || extract_xml_attr(t, "review")
                    .as_deref()
                    .is_some_and(|r| r.contains("android-review.googlesource.com")))
    });

    // Pass 1: `<remote>`, `<default>`, `<image>`, `<remove-project>`
    for tag in &tags {
        match tag_name(tag) {
            "remote" => {
                if let (Some(name), Some(raw_fetch)) =
                    (extract_xml_attr(tag, "name"), extract_xml_attr(tag, "fetch"))
                {
                    let revision = extract_xml_attr(tag, "revision");
                    let review = extract_xml_attr(tag, "review");
                    let (fetch, kind) = resolve_remote_fetch(
                        &name,
                        &raw_fetch,
                        review.as_deref(),
                        base_url,
                        manifest_has_aosp,
                    );
                    m.remotes.insert(
                        name.clone(),
                        ManifestRemote { name, fetch, raw_fetch, revision, kind },
                    );
                }
            }
            "default" => {
                if let Some(r) = extract_xml_attr(tag, "remote") {
                    m.default_remote = r;
                }
                if let Some(rev) = extract_xml_attr(tag, "revision") {
                    m.default_revision = rev;
                }
            }
            "image" => {
                if let (Some(name), Some(project), Some(tag_val)) = (
                    extract_xml_attr(tag, "name"),
                    extract_xml_attr(tag, "project"),
                    extract_xml_attr(tag, "tag"),
                ) {
                    m.refs.insert(name.clone(), ManifestRef { name, project, tag: tag_val });
                }
            }
            "remove-project" => {
                let name = extract_xml_attr(tag, "name");
                let path = extract_xml_attr(tag, "path");
                if name.is_some() || path.is_some() {
                    m.remove_projects.push(RemoveProject { name, path });
                }
            }
            _ => {}
        }
    }

    // Determine overall manifest UpstreamKind / is_aosp
    let default_kind = m.remotes.get(&m.default_remote).map(|r| r.kind);
    m.kind = match default_kind {
        Some(k) => k,
        None if manifest_has_aosp => UpstreamKind::Aosp,
        None if m.remotes.values().any(|r| r.kind == UpstreamKind::Clo) => UpstreamKind::Clo,
        None if !m.remotes.is_empty() => {
            m.remotes.values().next().map(|r| r.kind).unwrap_or(UpstreamKind::Clo)
        }
        None => UpstreamKind::Clo,
    };
    m.is_aosp = m.kind == UpstreamKind::Aosp;

    // Pass 2: `<project>` with full revision inheritance (`project -> remote -> default`)
    for tag in &tags {
        if tag_name(tag) != "project" {
            continue;
        }
        let Some(name) = extract_xml_attr(tag, "name") else {
            continue;
        };
        let path = extract_xml_attr(tag, "path").unwrap_or_else(|| name.clone());
        let remote = extract_xml_attr(tag, "remote").unwrap_or_else(|| m.default_remote.clone());
        let rem_info = m.remotes.get(&remote);
        let revision = extract_xml_attr(tag, "revision")
            .or_else(|| rem_info.and_then(|r| r.revision.clone()))
            .or_else(|| {
                if !m.default_revision.is_empty() {
                    Some(m.default_revision.clone())
                } else {
                    None
                }
            })
            .unwrap_or_default();

        // Keep projects even if revision is empty only when they belong to snippet XMLs
        // without `<default>`; for standard manifests with no revision anywhere, skip only if empty
        // AND manifest has a default/clo revision convention.
        if revision.is_empty() && m.remotes.is_empty() && m.default_revision.is_empty() {
            continue;
        }

        let kind = rem_info.map(|r| r.kind).unwrap_or(m.kind);
        let remote_fetch = rem_info.map(|r| r.fetch.clone()).unwrap_or_else(|| {
            if kind == UpstreamKind::Aosp {
                AOSP_BASE.to_string()
            } else {
                CLO_BASE.to_string()
            }
        });

        let upstream = match extract_xml_attr(tag, "upstream") {
            Some(u) => u.trim_start_matches("refs/heads/").to_string(),
            None if kind == UpstreamKind::Aosp && !revision.is_empty() => revision
                .trim_start_matches("refs/tags/")
                .trim_start_matches("refs/heads/")
                .to_string(),
            None => String::new(),
        };

        m.projects.insert(
            path.clone(),
            ManifestProject { name, path, revision, upstream, remote, remote_fetch, kind },
        );
    }
    m
}

/// Compare two CLO/Android manifest XML files (`<refs>` techpacks + `<project>` revisions).
/// When `check_local_src` is given (e.g. `src/`), annotates changed projects with local commit
/// count ahead of the old manifest revision & dirty status (huge time-saver for ROM QSSI bumps!).
pub fn cmd_clo_diff(old_path: &Path, new_path: &Path, filter: Option<&str>, check_local_src: Option<&Path>) -> i32 {
    let Ok(old_txt) = fs::read_to_string(old_path) else {
        eprintln!("cannot read {}", old_path.display());
        return 2;
    };
    let Ok(new_txt) = fs::read_to_string(new_path) else {
        eprintln!("cannot read {}", new_path.display());
        return 2;
    };
    let old = parse_manifest_xml(&old_txt);
    let new = parse_manifest_xml(&new_txt);
    let flt = filter.map(|s| s.to_ascii_lowercase());

    println!("=== manifest diff: {} -> {} ===", old_path.display(), new_path.display());

    // 1. Techpack <refs>
    let all_refs: BTreeSet<&String> = old.refs.keys().chain(new.refs.keys()).collect();
    if !all_refs.is_empty() {
        let mut changed_refs = Vec::new();
        for k in all_refs {
            if let Some(ref f) = flt
                && !k.to_ascii_lowercase().contains(f) {
                    continue;
                }
            match (old.refs.get(k), new.refs.get(k)) {
                (Some(a), Some(b)) if a.tag != b.tag => {
                    changed_refs.push(format!("  [CHG] {:<26} {} -> {}", k, a.tag, b.tag));
                }
                (None, Some(b)) => {
                    changed_refs.push(format!("  [ADD] {:<26} {}", k, b.tag));
                }
                (Some(a), None) => {
                    changed_refs.push(format!("  [DEL] {:<26} {}", k, a.tag));
                }
                _ => {}
            }
        }
        println!("\n<refs> techpacks ({} changed):", changed_refs.len());
        for ln in changed_refs {
            println!("{ln}");
        }
    }

    // 2. <project> entries
    let all_projs: BTreeSet<&String> = old.projects.keys().chain(new.projects.keys()).collect();
    let mut changed = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut same = 0usize;

    for p in all_projs {
        if let Some(ref f) = flt {
            let p_low = p.to_ascii_lowercase();
            let n_low = new
                .projects
                .get(p)
                .or_else(|| old.projects.get(p))
                .map(|x| x.name.to_ascii_lowercase())
                .unwrap_or_default();
            if !p_low.contains(f) && !n_low.contains(f) {
                continue;
            }
        }
        match (old.projects.get(p), new.projects.get(p)) {
            (Some(a), Some(b)) if a.revision == b.revision => same += 1,
            (Some(a), Some(b)) => {
                let local_note = if let Some(src_root) = check_local_src {
                    let repo_dir = src_root.join(p);
                    if repo_dir.join(".git").exists() {
                        let dirty = !git_in(&repo_dir, &["status", "--porcelain"]).trim().is_empty();
                        let ahead = git_in(&repo_dir, &["rev-list", "--count", &format!("{}..HEAD", a.revision)]);
                        let cnt = ahead.trim();
                        if !cnt.is_empty() && cnt != "0" {
                            format!(" [LOCAL +{cnt}{}]", if dirty { " DIRTY" } else { "" })
                        } else if dirty {
                            " [LOCAL DIRTY]".to_string()
                        } else {
                            " [CLEAN-FF]".to_string()
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                changed.push(format!(
                    "  [CHG] {:<52} {} -> {}  ({}){}",
                    p,
                    truncate_str(&a.revision, 10),
                    truncate_str(&b.revision, 10),
                    b.upstream,
                    local_note
                ));
            }
            (None, Some(b)) => added.push(format!(
                "  [ADD] {:<52} {}  ({})",
                p,
                truncate_str(&b.revision, 10),
                b.name
            )),
            (Some(a), None) => removed.push(format!(
                "  [DEL] {:<52} {}  ({})",
                p,
                truncate_str(&a.revision, 10),
                a.name
            )),
            (None, None) => {}
        }
    }

    println!(
        "\n<project> summary: {} unchanged, {} changed, {} added, {} removed",
        same,
        changed.len(),
        added.len(),
        removed.len()
    );
    for ln in changed {
        println!("{ln}");
    }
    for ln in added {
        println!("{ln}");
    }
    for ln in removed {
        println!("{ln}");
    }
    0
}

// ====================================================== 2. Exact Blob-SHA1 Fork-Point Fingerprinter

fn ls_tree_blobs(git_dir: &Path, rev: &str, subpath: Option<&str>) -> HashMap<String, String> {
    let mut args = vec!["ls-tree", "-r", rev];
    let spec;
    if let Some(sub) = subpath {
        spec = format!("{rev}:{sub}");
        args = vec!["ls-tree", "-r", &spec];
    }
    let out = if git_dir.join("HEAD").is_file() && !git_dir.join(".git").exists() {
        bare_git(git_dir, &args).1
    } else {
        git_in(git_dir, &args)
    };
    let mut map = HashMap::new();
    for ln in out.lines() {
        // `<mode> <type> <sha>\t<path>`
        let Some((meta, path)) = ln.split_once('\t') else { continue };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() >= 3 && parts[1] == "blob" {
            map.insert(path.to_string(), parts[2].to_string());
        }
    }
    map
}

fn bare_git(bare: &Path, args: &[&str]) -> (i32, String, String) {
    let mut full = Vec::with_capacity(args.len() + 2);
    full.push("--git-dir");
    full.push(".");
    full.extend_from_slice(args);
    run_cmd("git", &full, bare, None)
}

fn score_commit(bare: &Path, sha: &str, local_blobs: &HashMap<String, String>) -> (usize, usize) {
    let up = ls_tree_blobs(bare, sha, None);
    let mut exact = 0usize;
    let mut common = 0usize;
    for (path, up_sha) in &up {
        if let Some(loc_sha) = local_blobs.get(path) {
            common += 1;
            if loc_sha == up_sha {
                exact += 1;
            }
        }
    }
    (exact, common)
}

fn classify_clo_commit(subj: &str) -> &'static str {
    let sl = subj.to_ascii_lowercase();
    if ["uaf", "use-after-free", "use after free", "oob", "out-of-bound", "overflow", "cve",
        "arbitrary", "confused deputy", "type confusion", "toctou", "kva leak", "privilege",
        "uninitialized", "bypass", "reject mmap"]
        .iter()
        .any(|k| sl.contains(k))
    {
        "SEC!"
    } else if ["panic", "crash", "deadlock", "race", "null", "hang", "freeze", "leak", "corrupt", "fix"]
        .iter()
        .any(|k| sl.contains(k))
    {
        "FIX "
    } else if sl.starts_with("revert") {
        "REV "
    } else {
        "FEAT"
    }
}

/// Fingerprint the exact upstream CLO commit that our squashed local subpath was forked from,
/// using blob SHA-1 matching across coarse grid + local refinement!
pub fn cmd_clo_probe(ctx: &Ctx, local_sub: &str, bare_path: &Path, target_rev: &str, file_filter: Option<&str>) -> i32 {
    let sub_opt = if local_sub == "." || local_sub.is_empty() {
        None
    } else {
        Some(local_sub)
    };
    let local_blobs = ls_tree_blobs(&ctx.repo, "HEAD", sub_opt);
    if local_blobs.is_empty() {
        eprintln!("!! no git blobs found at HEAD:{local_sub} in {}", ctx.repo.display());
        return 2;
    }

    // Fetch first-parent commit history up to 1500 commits back from target_rev
    let (_, rev_out, err) = bare_git(bare_path, &["rev-list", "--first-parent", "-n", "1500", target_rev]);
    let commits: Vec<String> = rev_out.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if commits.is_empty() {
        eprintln!("!! rev-list failed on {} for {target_rev}: {}", bare_path.display(), err.trim());
        return 2;
    }

    // Step 1: Coarse grid scan (up to ~60 evenly spaced points) in parallel!
    let step = (commits.len() / 50).max(1);
    let mut sample_idxs: Vec<usize> = (0..commits.len()).step_by(step).collect();
    if sample_idxs.last().copied() != Some(commits.len() - 1) {
        sample_idxs.push(commits.len() - 1);
    }

    let coarse: Vec<(usize, usize, usize)> = par_map(&sample_idxs, ctx.threads.min(8), |&idx| {
        let (ex, com) = score_commit(bare_path, &commits[idx], &local_blobs);
        (idx, ex, com)
    });

    // Pick best coarse peak (tie-break: prefer older/closer-to-fork or higher exact ratio)
    let best_coarse = coarse
        .iter()
        .max_by_key(|(_, ex, _)| *ex)
        .map(|(i, _, _)| *i)
        .unwrap_or(0);

    // Step 2: Fine scan around best_coarse +/- step*2 in parallel!
    let lo = best_coarse.saturating_sub(step * 2);
    let hi = (best_coarse + step * 2).min(commits.len() - 1);
    let fine_idxs: Vec<usize> = (lo..=hi).collect();
    let fine: Vec<(usize, usize, usize)> = par_map(&fine_idxs, ctx.threads.min(8), |&idx| {
        let (ex, com) = score_commit(bare_path, &commits[idx], &local_blobs);
        (idx, ex, com)
    });

    // Among commits achieving the maximum exact blob match count, pick the NEWEST (smallest idx)
    // because commits that didn't touch existing files keep the same exact match, OR prefer
    // the one with smallest total diff (fewest changed files vs local)!
    let max_ex = fine.iter().map(|(_, ex, _)| *ex).max().unwrap_or(0);
    let best_idx = fine
        .iter()
        .filter(|(_, ex, _)| *ex == max_ex)
        .map(|(i, _, _)| *i)
        .min()
        .unwrap_or(best_coarse);
    let (_, best_ex, best_com) = fine
        .iter()
        .find(|(i, _, _)| *i == best_idx)
        .copied()
        .unwrap_or((best_idx, 0, 0));

    let base_sha = &commits[best_idx];
    let (_, base_meta, _) = bare_git(bare_path, &["show", "-s", "--format=%h %ad %s", "--date=short", base_sha]);
    let (_, tgt_meta, _) = bare_git(bare_path, &["show", "-s", "--format=%h %ad %s", "--date=short", target_rev]);

    // Identify local Xiaomi/custom customized files (differs from detected BASE)
    let base_blobs = ls_tree_blobs(bare_path, base_sha, None);
    let mut local_only = 0usize;
    let mut local_modified: HashSet<String> = HashSet::new();
    for (p, lsha) in &local_blobs {
        match base_blobs.get(p) {
            None => local_only += 1,
            Some(bsha) if bsha != lsha => {
                local_modified.insert(p.clone());
            }
            _ => {}
        }
    }

    // List commits in BASE..TARGET and check which overlap local_modified files!
    let rng = format!("{base_sha}..{target_rev}");
    let (_, log_out, _) = bare_git(
        bare_path,
        &["log", "--no-merges", "--reverse", "--format=@@@%h%x1f%ad%x1f%s", "--date=short", "--name-only", &rng],
    );

    let mut delta_commits: Vec<(String, String, String, Vec<String>)> = Vec::new();
    for ln in log_out.lines() {
        if let Some(rest) = ln.strip_prefix("@@@") {
            let p: Vec<&str> = rest.splitn(3, '\x1f').collect();
            if p.len() == 3 {
                delta_commits.push((p[0].to_string(), p[1].to_string(), p[2].to_string(), Vec::new()));
            }
        } else if !ln.trim().is_empty()
            && let Some(last) = delta_commits.last_mut() {
                last.3.push(ln.trim().to_string());
            }
    }

    let pct = (best_ex * 1000).checked_div(best_com).unwrap_or(0);
    println!("=== clo probe: {local_sub} ===");
    println!("  detected BASE : {}", base_meta.trim());
    println!("  target        : {}", tgt_meta.trim());
    println!(
        "  blob match    : {best_ex}/{best_com} ({}.{}%) byte-identical | {} local-modified | {} local-only (Xiaomi/custom)",
        pct / 10,
        pct % 10,
        local_modified.len(),
        local_only
    );
    println!("  delta commits : {} non-merge commit(s) in BASE..TARGET", delta_commits.len());

    let mut sec_cnt = 0usize;
    let mut overlap_cnt = 0usize;
    let mut flt_cnt = 0usize;
    let flt_low = file_filter.map(|f| f.to_ascii_lowercase());
    for (h, d, s, files) in &delta_commits {
        let tag = classify_clo_commit(s);
        if tag == "SEC!" {
            sec_cnt += 1;
        }
        let ov = files.iter().any(|f| local_modified.contains(f));
        if ov {
            overlap_cnt += 1;
        }
        let matches_flt = flt_low.as_ref().is_none_or(|pat| {
            pat.split('|').any(|p| {
                !p.is_empty()
                    && (s.to_ascii_lowercase().contains(p)
                        || files.iter().any(|f| f.to_ascii_lowercase().contains(p)))
            })
        });
        if matches_flt {
            flt_cnt += 1;
        }
        let ov_tag = if ov { "OVLP" } else { "    " };
        if (flt_low.is_some() && matches_flt) || (flt_low.is_none() && (delta_commits.len() <= 35 || tag == "SEC!" || ov)) {
            println!("    [{tag}] {ov_tag} {h} {d} {s}");
        }
    }
    if let Some(pat) = file_filter {
        println!("  filter `{pat}`: {flt_cnt}/{} commits matched ({sec_cnt} SEC!, {overlap_cnt} OVLP total)", delta_commits.len());
    } else if delta_commits.len() > 35 {
        println!(
            "  summary: {sec_cnt} SEC!, {overlap_cnt} overlap local-modified files (showing SEC!/OVLP only; total {})",
            delta_commits.len()
        );
    }
    println!("  RECOMMENDED 3-WAY MERGE: ktool -R {} clo merge {local_sub} {} {base_sha} {target_rev}",
        ctx.repo.display(), bare_path.display());
    0
}

// ====================================================== 3. True 3-Way Techpack Merge

/// Perform a true 3-way merge of upstream `base_sha..target_sha` from `bare_path` into
/// `ctx.repo/<local_sub>`, preserving 100% of local-only files (Xiaomi `mi_disp`, `nt36532`,
/// `aw882xx`, etc.) and running `git merge-file` on every file modified by BOTH sides!
pub fn cmd_clo_merge(
    ctx: &Ctx,
    local_sub: &str,
    bare_path: &Path,
    base_sha: &str,
    target_sha: &str,
    dry_run: bool,
) -> i32 {
    println!("=== clo merge ({}): {local_sub} ({} -> {}) ===",
        if dry_run { "DRY-RUN" } else { "APPLY" },
        truncate_str(base_sha, 12),
        truncate_str(target_sha, 12)
    );

    let (_, ns_out, err) = bare_git(bare_path, &["diff", "--name-status", "--no-renames", base_sha, target_sha]);
    if !err.trim().is_empty() && ns_out.is_empty() {
        eprintln!("!! git diff failed: {}", err.trim());
        return 2;
    }

    let tmp_dir = ctx.ws_root.join(format!("lab/clo-cache/.merge-tmp-{}", std::process::id()));
    if !dry_run {
        let _ = fs::create_dir_all(&tmp_dir);
    }

    let mut clean_updated = 0usize;
    let mut clean_added = 0usize;
    let mut clean_deleted = 0usize;
    let mut skipped_same = 0usize;
    let mut merged_clean = 0usize;
    let mut conflicts: Vec<String> = Vec::new();
    let mut upstream_markers: Vec<String> = Vec::new();

    // Collect executable (100755) file paths in target_sha so added/updated scripts keep +x!
    let mut exec_paths: HashSet<String> = HashSet::new();
    let (_, mode_out, _) = bare_git(bare_path, &["ls-tree", "-r", target_sha]);
    for ln in mode_out.lines() {
        if let Some((meta, p)) = ln.split_once('\t')
            && meta.starts_with("100755 ") {
                exec_paths.insert(p.to_string());
            }
    }

    let check_upstream_markers = |rel_p: &str, bytes: &[u8], out: &mut Vec<String>| {
        if let Ok(txt) = std::str::from_utf8(bytes) {
            for (i, l) in txt.lines().enumerate() {
                if l.starts_with("<<<<<<< ") || l.starts_with(">>>>>>> ") {
                    out.push(format!("{local_sub}/{rel_p}:L{} (`{}`)", i + 1, truncate_str(l, 60)));
                    break;
                }
            }
        }
    };

    #[cfg(unix)]
    let apply_exec_if_needed = |dst: &Path, rel: &str, execs: &HashSet<String>| {
        use std::os::unix::fs::PermissionsExt;
        if execs.contains(rel)
            && let Ok(meta) = fs::metadata(dst) {
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() | 0o111);
                let _ = fs::set_permissions(dst, perms);
            }
    };

    for ln in ns_out.lines() {
        let parts: Vec<&str> = ln.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let status = parts[0];
        let rel = parts[1];
        let dst = ctx.repo.join(local_sub).join(rel);

        match status {
            "A" => {
                let (_, data, _) = bare_git_bytes(bare_path, &["show", &format!("{target_sha}:{rel}")]);
                if dst.exists() {
                    let cur = fs::read(&dst).unwrap_or_default();
                    if cur == data {
                        skipped_same += 1;
                        continue;
                    }
                    // Both added differently -> 3-way merge with empty base
                    if !dry_run {
                        let base_f = tmp_dir.join("base");
                        let their_f = tmp_dir.join("theirs");
                        let _ = fs::write(&base_f, b"");
                        let _ = fs::write(&their_f, &data);
                        let (rc, _, _) = run_cmd(
                            "git",
                            &[
                                "merge-file",
                                "-L", "HEAD",
                                "-L", "CLO-BASE",
                                "-L", "CLO-TARGET",
                                &dst.to_string_lossy(),
                                &base_f.to_string_lossy(),
                                &their_f.to_string_lossy(),
                            ],
                            &ctx.repo,
                            None,
                        );
                        if rc == 0 {
                            merged_clean += 1;
                        } else {
                            conflicts.push(format!("{local_sub}/{rel} (add/add)"));
                        }
                    } else {
                        conflicts.push(format!("{local_sub}/{rel} (add/add)"));
                    }
                } else {
                    if !dry_run {
                        if let Some(par) = dst.parent() {
                            let _ = fs::create_dir_all(par);
                        }
                        let _ = fs::write(&dst, &data);
                        #[cfg(unix)]
                        apply_exec_if_needed(&dst, rel, &exec_paths);
                    }
                    check_upstream_markers(rel, &data, &mut upstream_markers);
                    clean_added += 1;
                }
            }
            "D" => {
                if !dst.exists() {
                    skipped_same += 1;
                    continue;
                }
                let (_, base_data, _) = bare_git_bytes(bare_path, &["show", &format!("{base_sha}:{rel}")]);
                let cur = fs::read(&dst).unwrap_or_default();
                if cur == base_data {
                    if !dry_run {
                        let _ = fs::remove_file(&dst);
                    }
                    clean_deleted += 1;
                } else {
                    conflicts.push(format!("{local_sub}/{rel} (modify/delete — kept local)"));
                }
            }
            "M" | "T" => {
                let (_, base_data, _) = bare_git_bytes(bare_path, &["show", &format!("{base_sha}:{rel}")]);
                let (_, their_data, _) = bare_git_bytes(bare_path, &["show", &format!("{target_sha}:{rel}")]);
                if !dst.exists() {
                    // Local deleted it -> flag conflict, don't blindly resurrect
                    conflicts.push(format!("{local_sub}/{rel} (delete/modify — skipped)"));
                    continue;
                }
                let cur = fs::read(&dst).unwrap_or_default();
                if cur == their_data {
                    skipped_same += 1;
                    continue;
                }
                if cur == base_data {
                    // Unmodified locally -> fast-forward cleanly!
                    if !dry_run {
                        let _ = fs::write(&dst, &their_data);
                        #[cfg(unix)]
                        apply_exec_if_needed(&dst, rel, &exec_paths);
                    }
                    check_upstream_markers(rel, &their_data, &mut upstream_markers);
                    clean_updated += 1;
                    continue;
                }
                // Both modified -> true 3-way merge via `git merge-file`!
                let base_f = tmp_dir.join("base");
                let their_f = tmp_dir.join("theirs");
                let _ = fs::create_dir_all(&tmp_dir);
                let _ = fs::write(&base_f, &base_data);
                let _ = fs::write(&their_f, &their_data);
                let mut margs = vec![
                    "merge-file",
                    "-L", "HEAD",
                    "-L", "CLO-BASE",
                    "-L", "CLO-TARGET",
                ];
                if dry_run {
                    margs.push("-p");
                }
                let dst_s = dst.to_string_lossy().into_owned();
                let base_s = base_f.to_string_lossy().into_owned();
                let their_s = their_f.to_string_lossy().into_owned();
                margs.push(&dst_s);
                margs.push(&base_s);
                margs.push(&their_s);
                let (rc, _, _) = run_cmd("git", &margs, &ctx.repo, None);
                if rc == 0 {
                    merged_clean += 1;
                } else {
                    conflicts.push(format!("{local_sub}/{rel}"));
                }
            }
            _ => {}
        }
    }

    println!(
        "  result: {} fast-forward, {} 3-way clean, {} added, {} deleted, {} already-same, {} CONFLICT(S)",
        clean_updated,
        merged_clean,
        clean_added,
        clean_deleted,
        skipped_same,
        conflicts.len()
    );
    for c in &conflicts {
        println!("  !! CONFLICT  {c}");
    }
    if !upstream_markers.is_empty() {
        println!("  !! UPSTREAM STRAY CONFLICT MARKERS ({} — committed by upstream itself!):", upstream_markers.len());
        for m in &upstream_markers {
            println!("     {m}");
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
    if conflicts.is_empty() && upstream_markers.is_empty() { 0 } else { 1 }
}

fn bare_git_bytes(bare: &Path, args: &[&str]) -> (i32, Vec<u8>, String) {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("--git-dir").arg(".").args(args).current_dir(bare);
    match cmd.output() {
        Ok(o) => (
            o.status.code().unwrap_or(-1),
            o.stdout,
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (-1, Vec::new(), e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manifest_xml_parser() {
        let xml = r#"<manifest>
  <refs>
    <image name="DISPLAY.LA.5.0.R1" project="techpack/display/manifest" server="https://x" tag="AU_087" targets="dummy"/>
  </refs>
  <project remote="clo-la" name="platform/vendor/opensource/dataipa" path="vendor/qcom/opensource/dataipa" revision="5f995860e234" upstream="refs/heads/data-kernel.lnx.4.0.r1-rel"/>
</manifest>"#;
        let m = parse_manifest_xml(xml);
        assert_eq!(m.refs["DISPLAY.LA.5.0.R1"].tag, "AU_087");
        let p = &m.projects["vendor/qcom/opensource/dataipa"];
        assert_eq!(p.revision, "5f995860e234");
        assert_eq!(p.upstream, "data-kernel.lnx.4.0.r1-rel");
        assert!(!p.is_aosp());
        assert_eq!(
            p.fetch_url(),
            "https://git.codelinaro.org/clo/la/platform/vendor/opensource/dataipa.git"
        );
    }

    #[test]
    fn test_aosp_default_xml_multiline_and_inheritance() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <!-- Multi-line AOSP remote and default -->
  <remote  name="aosp"
           fetch=".."
           review="https://android-review.googlesource.com/" />
  <remote  name="vendor-custom"
           fetch="https://github.com/Yasvara/"
           revision="refs/heads/yasvara-17.2" />
  <default revision="refs/tags/android-17.0.0_r2"
           remote="aosp"
           sync-j="4" />
  <project path="frameworks/base" name="platform/frameworks/base" groups="pdk" />
  <project path="bionic" name="platform/bionic" groups="pdk" />
  <project path="vendor/yasvara" name="android_vendor_yasvara" remote="vendor-custom" />
  <project path="external/pinned" name="platform/external/pinned" revision="refs/tags/android-15.0.0_r1" />
</manifest>"#;
        let m = parse_manifest_xml(xml);
        assert!(m.is_aosp);
        assert_eq!(m.kind, UpstreamKind::Aosp);
        assert_eq!(m.default_revision, "refs/tags/android-17.0.0_r2");

        let fwb = &m.projects["frameworks/base"];
        assert!(fwb.is_aosp());
        assert_eq!(fwb.revision, "refs/tags/android-17.0.0_r2");
        assert_eq!(fwb.remote_fetch, "https://android.googlesource.com");
        assert_eq!(fwb.fetch_url(), "https://android.googlesource.com/platform/frameworks/base");

        // Remote revision inheritance
        let vy = &m.projects["vendor/yasvara"];
        assert_eq!(vy.revision, "refs/heads/yasvara-17.2");
        assert_eq!(vy.kind, UpstreamKind::Custom);
        assert_eq!(vy.fetch_url(), "https://github.com/Yasvara/android_vendor_yasvara");

        // Explicit project revision overrides default
        let pin = &m.projects["external/pinned"];
        assert_eq!(pin.revision, "refs/tags/android-15.0.0_r1");
        assert_eq!(pin.fetch_url(), "https://android.googlesource.com/platform/external/pinned");
    }

    #[test]
    fn test_xml_attr_boundary_safety() {
        let tag = r#"<project dest-name="wrong" name="platform/bionic" path="bionic" />"#;
        assert_eq!(extract_xml_attr(tag, "name").as_deref(), Some("platform/bionic"));
        assert_eq!(extract_xml_attr(tag, "dest-name").as_deref(), Some("wrong"));
    }
}
