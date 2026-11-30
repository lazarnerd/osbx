//! Windows image layers (WCOW-style) for kit content layered onto Windows VM templates.
//!
//! A `windows/amd64` OCI image's layer is a tar whose paths are relative to the system drive
//! (`C:\`). Two layouts are accepted:
//!
//! * **WCOW** (what Windows Docker produces): file content under `Files/` (`Files/Program
//!   Files/...`), registry deltas under `Hives/`, and for base layers a `UtilityVM/`. Only
//!   `Files/` is applied; `Hives/` deltas are reported and skipped (configure the registry from
//!   a `lifecycle@1` install hook instead) and `UtilityVM/` is ignored.
//! * **Plain** (what a Linux `docker buildx build --platform windows/amd64` of a `FROM scratch`
//!   + `COPY` stage produces): paths directly relative to `C:\` (`Program Files/...`).
//!
//! OCI whiteouts work as for Linux layers: `.wh.<name>` deletes `<name>` from the layers below,
//! `.wh..wh..opq` empties its directory. [`prepare_layer`] rewrites a layer into a plain tar the
//! guest agent extracts at `C:\` and lists the deletions to apply before it.

use std::fs::File;
use std::io::{self, BufWriter};
use std::path::Path;

/// What applying one layer to the guest means.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsLayer {
    /// Guest paths (`C:\...`) to delete before extracting.
    pub remove: Vec<String>,
    /// Guest directories (`C:\...`) whose contents to delete before extracting.
    pub opaque: Vec<String>,
    /// `Hives/` registry delta files that were not applied.
    pub skipped_hives: Vec<String>,
    /// Entries written to the rewritten tar.
    pub entries: usize,
}

/// Where a layer member lands, relative to `C:\` with `/` separators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// A path to apply.
    Path(String),
    /// A registry hive delta (`Hives/...`).
    Hive(String),
    /// Nothing to apply (`Files/` and `Hives/` themselves, `UtilityVM/...`, `.`).
    Ignored,
}

fn strip_prefix_ci<'a>(p: &'a str, prefix: &str) -> Option<&'a str> {
    (p.len() >= prefix.len() && p[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &p[prefix.len()..])
}

/// Map a layer member path onto the guest's system drive.
pub fn member(raw: &str) -> Member {
    let p = raw.replace('\\', "/");
    let p = p
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if p.is_empty() || p == "." {
        return Member::Ignored;
    }
    for top in ["Files", "Hives", "UtilityVM"] {
        if p.eq_ignore_ascii_case(top) {
            return Member::Ignored;
        }
    }
    if let Some(rest) = strip_prefix_ci(p, "Files/") {
        return clean(rest).map_or(Member::Ignored, Member::Path);
    }
    if let Some(rest) = strip_prefix_ci(p, "Hives/") {
        return Member::Hive(rest.to_owned());
    }
    if strip_prefix_ci(p, "UtilityVM/").is_some() {
        return Member::Ignored;
    }
    clean(p).map_or(Member::Ignored, Member::Path)
}

/// No `..`, no drive letters or colons (alternate data streams), no empty components.
fn clean(p: &str) -> Option<String> {
    let ok = !p.is_empty()
        && p.split('/')
            .all(|c| !c.is_empty() && c != ".." && c != "." && !c.contains(':'));
    ok.then(|| p.to_owned())
}

/// `C:\` + a relative member path.
pub fn guest_path(rel: &str) -> String {
    format!("C:\\{}", rel.replace('/', "\\"))
}

/// The guest path (relative to `C:\`) of the layer member `raw` if it applies to the guest
/// (see [`member`]); for searching image files.
pub fn guest_rel(raw: &str) -> Option<String> {
    match member(raw) {
        Member::Path(p) => Some(p),
        _ => None,
    }
}

/// Rewrite the layer blob into a plain tar at `out` (paths relative to `C:\`, no whiteout
/// markers, hives or special files) and collect the deletions it implies.
pub fn prepare_layer(blob: &Path, media_type: &str, out: &Path) -> io::Result<WindowsLayer> {
    let mut ar = tar::Archive::new(crate::layer::open(blob, media_type)?);
    let mut w = tar::Builder::new(BufWriter::with_capacity(1 << 20, File::create(out)?));
    w.mode(tar::HeaderMode::Deterministic);
    let mut res = WindowsLayer::default();
    for e in ar.entries()? {
        let mut e = e?;
        let raw = e.path()?.to_string_lossy().into_owned();
        let rel = match member(&raw) {
            Member::Path(p) => p,
            Member::Hive(h) => {
                if e.header().entry_type().is_file() {
                    res.skipped_hives.push(h);
                }
                continue;
            }
            Member::Ignored => continue,
        };
        let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
        if let Some(hidden) = name.strip_prefix(".wh.") {
            if hidden == ".wh..opq" {
                res.opaque.push(if dir.is_empty() {
                    "C:\\".into()
                } else {
                    guest_path(dir)
                });
            } else if dir.is_empty() {
                res.remove.push(guest_path(hidden));
            } else {
                res.remove.push(guest_path(&format!("{dir}/{hidden}")));
            }
            continue;
        }
        let ty = e.header().entry_type();
        let mut h = tar::Header::new_gnu();
        h.set_mtime(e.header().mtime().unwrap_or(0));
        h.set_uid(0);
        h.set_gid(0);
        if ty.is_dir() {
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            w.append_data(&mut h, &rel, io::empty())?;
        } else if ty.is_file() {
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(0o644);
            h.set_size(e.header().size()?);
            w.append_data(&mut h, &rel, &mut e)?;
        } else if ty.is_hard_link() || ty.is_symlink() {
            let Some(target) = e.link_name()? else {
                continue;
            };
            let target = target.to_string_lossy().into_owned();
            let target = if ty.is_hard_link() {
                // hard links name another member of the archive
                match member(&target) {
                    Member::Path(t) => t,
                    _ => continue,
                }
            } else {
                target.replace('/', "\\")
            };
            h.set_entry_type(if ty.is_hard_link() {
                tar::EntryType::Link
            } else {
                tar::EntryType::Symlink
            });
            h.set_mode(0o777);
            h.set_size(0);
            w.append_link(&mut h, &rel, &target)?;
        } else {
            // devices, FIFOs: nothing on NTFS
            continue;
        }
        res.entries += 1;
    }
    w.into_inner()?.into_inner().map_err(|e| e.into_error())?;
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_mapping() {
        assert_eq!(
            member("Files/Program Files/osbx/x.exe"),
            Member::Path("Program Files/osbx/x.exe".into())
        );
        assert_eq!(
            member("files/ProgramData/a"),
            Member::Path("ProgramData/a".into())
        );
        assert_eq!(
            member("./Program Files/y"),
            Member::Path("Program Files/y".into())
        );
        assert_eq!(member("Files"), Member::Ignored);
        assert_eq!(member("Files/"), Member::Ignored);
        assert_eq!(
            member("Hives/Software_Delta"),
            Member::Hive("Software_Delta".into())
        );
        assert_eq!(member("UtilityVM/Files/x"), Member::Ignored);
        assert_eq!(member("Files/../evil"), Member::Ignored);
        assert_eq!(member("Files/a:stream"), Member::Ignored);
        assert_eq!(guest_path("Program Files/osbx"), r"C:\Program Files\osbx");
    }

    fn tar_of(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (p, data) in entries {
            let mut h = tar::Header::new_gnu();
            match data {
                Some(d) => {
                    h.set_entry_type(tar::EntryType::Regular);
                    h.set_size(d.len() as u64);
                    h.set_mode(0o644);
                    b.append_data(&mut h, p, *d).unwrap();
                }
                None => {
                    h.set_entry_type(tar::EntryType::Directory);
                    h.set_size(0);
                    h.set_mode(0o755);
                    b.append_data(&mut h, p, io::empty()).unwrap();
                }
            }
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn prepare_wcow_and_plain_layers() {
        let dir = std::env::temp_dir().join(format!("osbx-wcow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let long = format!("Files/Program Files/{}tool.exe", "deep/".repeat(30));
        let blob = dir.join("layer.tar");
        std::fs::write(
            &blob,
            tar_of(&[
                ("Files", None),
                ("Files/Program Files/osbx", None),
                ("Files/Program Files/osbx/a.txt", Some(b"hello")),
                (&long, Some(b"MZ")),
                ("Files/Program Files/old/.wh.gone.dll", Some(b"")),
                ("Files/ProgramData/cache/.wh..wh..opq", Some(b"")),
                ("Hives", None),
                ("Hives/Software_Delta", Some(b"regf")),
            ]),
        )
        .unwrap();
        let out = dir.join("out.tar");
        let l = prepare_layer(&blob, "", &out).unwrap();
        assert_eq!(l.remove, vec![r"C:\Program Files\old\gone.dll".to_owned()]);
        assert_eq!(l.opaque, vec![r"C:\ProgramData\cache".to_owned()]);
        assert_eq!(l.skipped_hives, vec!["Software_Delta".to_owned()]);
        assert_eq!(l.entries, 3);
        let mut names = Vec::new();
        let mut ar = tar::Archive::new(File::open(&out).unwrap());
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().into_owned();
            if p.ends_with("a.txt") {
                let mut s = String::new();
                io::Read::read_to_string(&mut e, &mut s).unwrap();
                assert_eq!(s, "hello");
            }
            names.push(p);
        }
        assert_eq!(names[0], "Program Files/osbx");
        assert_eq!(names[1], "Program Files/osbx/a.txt");
        assert_eq!(names[2], long.trim_start_matches("Files/"));

        // a plain layer (no Files/ prefix) maps straight onto C:\
        std::fs::write(&blob, tar_of(&[("ProgramData/x/kit.yaml", Some(b"k"))])).unwrap();
        let l = prepare_layer(&blob, "", &out).unwrap();
        assert_eq!(l.entries, 1);
        assert!(l.remove.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
