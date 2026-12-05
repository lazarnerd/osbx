//! Dockerfile parsing for Windows VM builds (`osbx windows build`).
//!
//! The syntax is Docker's (parser directives, escape character, line continuations, JSON and
//! shell forms, `$VAR` / `${VAR:-default}` substitution); [`crate::winbuild`] gives the
//! instructions VM meaning. Nothing here talks to a VM.

use std::collections::BTreeMap;

/// Arguments of one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Args {
    /// `["a", "b"]` (exec form).
    Json(Vec<String>),
    /// Everything after the flags, as written (shell form).
    Text(String),
}

/// One instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// 1-based line where it starts.
    pub line: usize,
    /// Upper-case keyword (`RUN`, `COPY`, ...).
    pub cmd: String,
    /// `--name=value` flags before the arguments (`--from`, `--platform`, ...).
    pub flags: Vec<(String, String)>,
    /// The arguments.
    pub args: Args,
}

impl Instruction {
    /// A flag's value.
    pub fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The arguments as one string (JSON form joined with spaces).
    pub fn text(&self) -> String {
        match &self.args {
            Args::Json(v) => v.join(" "),
            Args::Text(t) => t.clone(),
        }
    }

    /// A canonical rendering, for build cache keys.
    pub fn canonical(&self) -> String {
        let flags: Vec<String> = self
            .flags
            .iter()
            .map(|(k, v)| format!("--{k}={v}"))
            .collect();
        let args = match &self.args {
            Args::Json(v) => serde_json::to_string(v).unwrap_or_default(),
            Args::Text(t) => t.clone(),
        };
        format!("{} {} {}", self.cmd, flags.join(" "), args)
    }
}

/// A parsed Dockerfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dockerfile {
    /// The escape character (`\` by default, often `` ` `` in Windows Dockerfiles).
    pub escape: char,
    /// All instructions in order.
    pub instructions: Vec<Instruction>,
}

/// Flags each instruction accepts.
fn takes_flags(cmd: &str) -> bool {
    matches!(cmd, "FROM" | "COPY" | "ADD" | "RUN" | "HEALTHCHECK")
}

/// Parse Dockerfile source.
pub fn parse(src: &str) -> Result<Dockerfile, String> {
    let mut escape = '\\';
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    // parser directives: leading `# key=value` comments
    while i < lines.len() {
        let l = lines[i].trim();
        let Some(rest) = l.strip_prefix('#') else {
            break;
        };
        let Some((k, v)) = rest.split_once('=') else {
            break;
        };
        let k = k.trim().to_ascii_lowercase();
        if k.contains(char::is_whitespace) {
            break;
        }
        match k.as_str() {
            "escape" => {
                let v = v.trim();
                escape = match v {
                    "\\" => '\\',
                    "`" => '`',
                    _ => return Err(format!("line {}: invalid escape {v:?}", i + 1)),
                };
            }
            "syntax" | "check" => {}
            _ => break,
        }
        i += 1;
    }
    let mut instructions = Vec::new();
    while i < lines.len() {
        let start = i;
        let first = lines[i].trim_start();
        i += 1;
        if first.is_empty() || first.starts_with('#') {
            continue;
        }
        // join continuation lines (comment and empty lines inside are dropped)
        let mut logical = String::new();
        let mut cur = first.to_owned();
        loop {
            let t = cur.trim_end();
            if let Some(body) = t.strip_suffix(escape) {
                logical.push_str(body);
                // find the next non-comment line
                let mut next = None;
                while i < lines.len() {
                    let l = lines[i];
                    i += 1;
                    if l.trim_start().starts_with('#') || l.trim().is_empty() {
                        continue;
                    }
                    // leading whitespace of a continuation line is kept, as in Docker
                    next = Some(l.to_owned());
                    break;
                }
                match next {
                    Some(n) => cur = n,
                    None => break,
                }
            } else {
                logical.push_str(t);
                break;
            }
        }
        let logical = logical.trim().to_owned();
        let (word, rest) = logical
            .split_once(char::is_whitespace)
            .unwrap_or((logical.as_str(), ""));
        let cmd = word.to_ascii_uppercase();
        let mut rest = rest.trim_start().to_owned();
        let mut flags = Vec::new();
        if takes_flags(&cmd) {
            while let Some(f) = rest.strip_prefix("--") {
                let (tok, after) = f.split_once(char::is_whitespace).unwrap_or((f, ""));
                let (k, v) = tok.split_once('=').unwrap_or((tok, "true"));
                flags.push((k.to_owned(), v.to_owned()));
                rest = after.trim_start().to_owned();
            }
        }
        let args = if rest.starts_with('[') {
            match serde_json::from_str::<Vec<String>>(&rest) {
                Ok(v) => Args::Json(v),
                Err(_) => Args::Text(rest),
            }
        } else {
            Args::Text(rest)
        };
        instructions.push(Instruction {
            line: start + 1,
            cmd,
            flags,
            args,
        });
    }
    Ok(Dockerfile {
        escape,
        instructions,
    })
}

/// Substitute `$NAME`, `${NAME}`, `${NAME:-default}` and `${NAME:+alternative}` from `vars`;
/// the escape character before `$` keeps it literal. Unknown names expand to nothing.
pub fn expand(s: &str, vars: &BTreeMap<String, String>, escape: char) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    while i < chars.len() {
        let c = chars[i];
        if c == escape && chars.get(i + 1) == Some(&'$') {
            out.push('$');
            i += 2;
            continue;
        }
        if c != '$' {
            out.push(c);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            let Some(end) = chars[i + 2..].iter().position(|&c| c == '}') else {
                out.push(c);
                i += 1;
                continue;
            };
            let inner: String = chars[i + 2..i + 2 + end].iter().collect();
            i += end + 3;
            let (name, op) = match inner.find(":-").or_else(|| inner.find(":+")) {
                Some(p) => (&inner[..p], Some((&inner[p..p + 2], &inner[p + 2..]))),
                None => (inner.as_str(), None),
            };
            let val = vars.get(name).filter(|v| !v.is_empty());
            match op {
                Some((":-", word)) => match val {
                    Some(v) => out.push_str(v),
                    None => out.push_str(&expand(word, vars, escape)),
                },
                Some((_, word)) => {
                    if val.is_some() {
                        out.push_str(&expand(word, vars, escape));
                    }
                }
                None => out.push_str(val.map_or("", String::as_str)),
            }
            continue;
        }
        let len = chars[i + 1..].iter().take_while(|&&c| name_char(c)).count();
        if len == 0 {
            out.push('$');
            i += 1;
            continue;
        }
        let name: String = chars[i + 1..i + 1 + len].iter().collect();
        out.push_str(vars.get(&name).map_or("", String::as_str));
        i += len + 1;
    }
    out
}

/// Variable names `s` references (for deciding whether outside values are needed).
pub fn refs(s: &str, escape: char) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == escape && chars.get(i + 1) == Some(&'$') {
            i += 2;
            continue;
        }
        if chars[i] == '$' {
            let braced = chars.get(i + 1) == Some(&'{');
            let start = i + 1 + usize::from(braced);
            let len = chars[start..].iter().take_while(|&&c| name_char(c)).count();
            if len > 0 {
                let n: String = chars[start..start + len].iter().collect();
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            i = start + len;
            continue;
        }
        i += 1;
    }
    out
}

/// Split shell-form words, honoring `"..."` and `'...'` quotes and the escape character.
pub fn words(s: &str, escape: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut have = false;
    let mut quote: Option<char> = None;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == escape => {
                if let Some(&n) = it.peek()
                    && (n == '"' || n == escape)
                {
                    cur.push(n);
                    it.next();
                } else {
                    cur.push(c);
                }
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                have = true;
            }
            None if c == escape && escape != '\\' => {
                if let Some(n) = it.next() {
                    cur.push(n);
                    have = true;
                }
            }
            None if c.is_whitespace() => {
                if have || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            None => {
                cur.push(c);
                have = true;
            }
        }
    }
    if have || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `KEY=VALUE ...` pairs (`ENV`, `LABEL`), or the legacy `ENV KEY VALUE` form.
pub fn pairs(s: &str, escape: char) -> Result<Vec<(String, String)>, String> {
    let w = words(s, escape);
    if w.is_empty() {
        return Err("expected KEY=VALUE".into());
    }
    if !w[0].contains('=') {
        // legacy: first word is the key, the rest of the line the value
        let key = w[0].clone();
        let value = s.trim_start()[s.trim_start().find(char::is_whitespace).unwrap_or(s.len())..]
            .trim()
            .to_owned();
        return Ok(vec![(key, value)]);
    }
    w.into_iter()
        .map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .ok_or_else(|| format!("{kv:?}: expected KEY=VALUE"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_directives_continuations_and_forms() {
        let src = "# escape=`\n# syntax=docker/dockerfile:1\nARG BASE=win\nFROM ${BASE} AS build\n\
                   # comment\nSHELL [\"powershell\", \"-Command\"]\nRUN Write-Host a; `\n  # inner comment\n  Write-Host b\n\
                   COPY --from=tools --chown=x C:\\src\\ C:\\dst\\\nENV A=1 B=\"two words\"\nCMD [\"cmd.exe\"]\n";
        let d = parse(src).unwrap();
        assert_eq!(d.escape, '`');
        let cmds: Vec<&str> = d.instructions.iter().map(|i| i.cmd.as_str()).collect();
        assert_eq!(cmds, ["ARG", "FROM", "SHELL", "RUN", "COPY", "ENV", "CMD"]);
        assert_eq!(d.instructions[1].line, 4);
        assert_eq!(
            d.instructions[2].args,
            Args::Json(vec!["powershell".into(), "-Command".into()])
        );
        assert_eq!(d.instructions[3].text(), "Write-Host a;   Write-Host b");
        let copy = &d.instructions[4];
        assert_eq!(copy.flag("from"), Some("tools"));
        assert_eq!(copy.flag("chown"), Some("x"));
        assert_eq!(copy.text(), r"C:\src\ C:\dst\");
        assert_eq!(
            pairs(&d.instructions[5].text(), d.escape).unwrap(),
            vec![("A".into(), "1".into()), ("B".into(), "two words".into())]
        );
        assert_eq!(
            pairs("PATH C:\\bin;C:\\x", '`').unwrap(),
            vec![("PATH".into(), "C:\\bin;C:\\x".into())]
        );
    }

    #[test]
    fn default_escape_continuation() {
        let d = parse("FROM t\nRUN echo a \\\n    && echo b\n").unwrap();
        assert_eq!(d.escape, '\\');
        assert_eq!(d.instructions[1].text(), "echo a     && echo b");
    }

    #[test]
    fn expands_variables() {
        let vars: BTreeMap<String, String> = [("A", "x"), ("EMPTY", "")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(expand("$A-${A}", &vars, '\\'), "x-x");
        assert_eq!(expand("${NOPE:-d$A}", &vars, '\\'), "dx");
        assert_eq!(expand("${EMPTY:-d}", &vars, '\\'), "d");
        assert_eq!(expand("${A:+set}${NOPE:+no}", &vars, '\\'), "set");
        assert_eq!(expand(r"\$A", &vars, '\\'), "$A");
        assert_eq!(expand("`$A C:\\$A", &vars, '`'), "$A C:\\x");
        assert_eq!(expand("cost $ 5 $5", &vars, '\\'), "cost $ 5 ");
        assert_eq!(refs("$A ${B:-$C} `$D", '`'), ["A", "B", "C"]);
    }

    #[test]
    fn splits_words() {
        assert_eq!(
            words(r#"a "b c" 'd e' f"#, '\\'),
            vec!["a", "b c", "d e", "f"]
        );
        assert_eq!(words(r"C:\a\b C:\c", '`'), vec![r"C:\a\b", r"C:\c"]);
        assert_eq!(
            words(r#""C:\Program Files\x" y"#, '`'),
            vec![r"C:\Program Files\x", "y"]
        );
    }
}
