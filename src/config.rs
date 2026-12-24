use std::{
    fs,
    path::{Path, PathBuf},
};

const DEEPEST: usize = 8;

#[derive(Debug, Default)]
struct Block {
    patterns: Vec<String>,
    options: Vec<(String, String)>,
}

#[derive(Debug, Default)]
pub struct SshConfig {
    blocks: Vec<Block>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub host: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
    pub identity_agent: Option<String>,
    pub identities_only: bool,
    pub proxy_jump: Option<String>,
}

impl SshConfig {
    pub fn load(home: &Path) -> Self {
        let mut config = Self {
            blocks: vec![Block {
                patterns: vec!["*".into()],
                options: Vec::new(),
            }],
        };
        config.read(home, &home.join(".ssh/config"), 0);
        config
    }

    fn read(&mut self, home: &Path, path: &Path, depth: usize) {
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let split = line
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(line.len());
            let (key, rest) = line.split_at(split);
            let rest = rest.trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            let values = words(rest);
            let Some(first) = values.first() else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "host" => self.blocks.push(Block {
                    patterns: values,
                    options: Vec::new(),
                }),
                "match" => self.blocks.push(Block {
                    patterns: if values.len() == 1 && first.eq_ignore_ascii_case("all") {
                        vec!["*".into()]
                    } else {
                        Vec::new()
                    },
                    options: Vec::new(),
                }),
                "include" if depth < DEEPEST => {
                    let patterns = self
                        .blocks
                        .last()
                        .map(|block| block.patterns.clone())
                        .unwrap_or_default();
                    for value in &values {
                        for found in included(home, value) {
                            self.read(home, &found, depth + 1);
                        }
                    }
                    self.blocks.push(Block {
                        patterns,
                        options: Vec::new(),
                    });
                }
                key => {
                    if let Some(block) = self.blocks.last_mut() {
                        block.options.push((key.to_string(), first.clone()));
                    }
                }
            }
        }
    }

    pub fn aliases(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for pattern in self.blocks.iter().flat_map(|block| &block.patterns) {
            if !pattern.starts_with('!')
                && !pattern.contains(['*', '?'])
                && !found.contains(pattern)
            {
                found.push(pattern.clone());
            }
        }
        found
    }

    pub fn lookup(&self, alias: &str) -> Entry {
        let mut entry = Entry::default();
        let mut identities_only = None;
        let applying = self.blocks.iter().filter(|block| applies(block, alias));
        for (key, value) in applying.flat_map(|block| &block.options) {
            let value = value.clone();
            match key.as_str() {
                "hostname" => {
                    entry.host.get_or_insert_with(|| value.replace("%h", alias));
                }
                "user" => {
                    entry.user.get_or_insert(value);
                }
                "port" => entry.port = entry.port.or_else(|| value.parse().ok()),
                "identityfile" => {
                    if !entry.identity_files.contains(&value) {
                        entry.identity_files.push(value);
                    }
                }
                "identityagent" => {
                    entry.identity_agent.get_or_insert(value);
                }
                "identitiesonly" => {
                    identities_only.get_or_insert(value.eq_ignore_ascii_case("yes"));
                }
                "proxyjump" => {
                    entry.proxy_jump.get_or_insert(value);
                }
                _ => {}
            }
        }
        entry.identities_only = identities_only.unwrap_or(false);
        entry
    }
}

fn applies(block: &Block, alias: &str) -> bool {
    let mut found = false;
    for pattern in &block.patterns {
        match pattern.strip_prefix('!') {
            Some(without) if matches(without, alias) => return false,
            Some(_) => {}
            None => found |= matches(pattern, alias),
        }
    }
    found
}

pub(crate) fn matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((at, taken)) = star {
            p = at + 1;
            t = taken + 1;
            star = Some((at, taken + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '#' if !quoted && !started => break,
            c if c.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

pub(crate) fn expand(text: &str, home: &Path, host: &str, user: &str) -> PathBuf {
    let home_text = home.to_string_lossy();
    let mut filled = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        filled.push_str(&rest[..at]);
        let mut after = rest[at + 1..].chars();
        match after.next() {
            Some('d') => filled.push_str(&home_text),
            Some('h') => filled.push_str(host),
            Some('r') => filled.push_str(user),
            Some('%') => filled.push('%'),
            Some(other) => {
                filled.push('%');
                filled.push(other);
            }
            None => filled.push('%'),
        }
        rest = after.as_str();
    }
    filled.push_str(rest);
    match filled.strip_prefix("~/") {
        Some(below) => home.join(below),
        None => PathBuf::from(filled),
    }
}

fn included(home: &Path, value: &str) -> Vec<PathBuf> {
    let mut path = expand(value, home, "", "");
    if path.is_relative() {
        path = home.join(".ssh").join(path);
    }
    let name = path.file_name().map(|name| name.to_string_lossy());
    let Some(name) = name.filter(|name| name.contains(['*', '?'])) else {
        return vec![path];
    };
    let Some(Ok(entries)) = path.parent().map(fs::read_dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            !file.starts_with('.') && matches(&name, &file)
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(files: &[(&str, &str)]) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let home = std::env::temp_dir().join(format!(
            "pulse-ssh-config-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&home);
        for (name, text) in files {
            let path = home.join(".ssh").join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        home
    }

    #[test]
    fn the_first_value_wins() {
        let home = home(&[
            (
                "config",
                "# servers\nInclude conf.d/*\n\nHost web web-old\n  HostName=10.0.0.5\n  User deploy\n  Port 2222\n  IdentityFile ~/.ssh/web\n  ProxyJump bastion\n\nHost *.internal !db.internal\n  User internal\n\nHost *\n  User everyone\n  IdentityFile \"~/.ssh/id with space\"\n  IdentityAgent none\n",
            ),
            (
                "conf.d/one",
                "Host one\n  HostName %h.example.com\n  IdentitiesOnly yes\n",
            ),
        ]);
        let config = SshConfig::load(&home);
        assert_eq!(config.aliases(), ["one", "web", "web-old"]);
        let web = config.lookup("web");
        assert_eq!(web.host.as_deref(), Some("10.0.0.5"));
        assert_eq!(web.user.as_deref(), Some("deploy"));
        assert_eq!(web.port, Some(2222));
        assert_eq!(web.identity_files, ["~/.ssh/web", "~/.ssh/id with space"]);
        assert_eq!(web.proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(web.identity_agent.as_deref(), Some("none"));
        assert!(!web.identities_only);
        let one = config.lookup("one");
        assert_eq!(one.host.as_deref(), Some("one.example.com"));
        assert!(one.identities_only);
        assert_eq!(one.user.as_deref(), Some("everyone"));
        assert_eq!(
            config.lookup("a.internal").user.as_deref(),
            Some("internal")
        );
        assert_eq!(
            config.lookup("db.internal").user.as_deref(),
            Some("everyone")
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn paths_are_filled_in() {
        let home = Path::new("/home/me");
        assert_eq!(
            expand("~/.ssh/%r@%h", home, "web", "deploy"),
            Path::new("/home/me/.ssh/deploy@web")
        );
        assert_eq!(expand("%d/key%%", home, "", ""), Path::new("/home/me/key%"));
    }
}
