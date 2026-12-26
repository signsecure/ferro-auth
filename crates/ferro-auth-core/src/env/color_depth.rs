//! Terminal color detection, following Node.js's `tty.getColorDepth`.

use std::sync::LazyLock;

use regex::Regex;

use super::Env;

const COLORS_2: u8 = 1;
const COLORS_16: u8 = 4;
const COLORS_256: u8 = 8;
const COLORS_16M: u8 = 24;

const TERM_ENVS: &[(&str, u8)] = &[
    ("eterm", COLORS_16),
    ("cons25", COLORS_16),
    ("console", COLORS_16),
    ("cygwin", COLORS_16),
    ("dtterm", COLORS_16),
    ("gnome", COLORS_16),
    ("hurd", COLORS_16),
    ("jfbterm", COLORS_16),
    ("konsole", COLORS_16),
    ("kterm", COLORS_16),
    ("mlterm", COLORS_16),
    ("mosh", COLORS_16M),
    ("putty", COLORS_16),
    ("st", COLORS_16),
    ("rxvt-unicode-24bit", COLORS_16M),
    ("terminator", COLORS_16M),
    ("xterm-kitty", COLORS_16M),
];

const CI_ENVS: &[(&str, u8)] = &[
    ("APPVEYOR", COLORS_256),
    ("BUILDKITE", COLORS_256),
    ("CIRCLECI", COLORS_16M),
    ("DRONE", COLORS_256),
    ("GITEA_ACTIONS", COLORS_16M),
    ("GITHUB_ACTIONS", COLORS_16M),
    ("GITLAB_CI", COLORS_256),
    ("TRAVIS", COLORS_256),
];

static TERM_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("ansi|color|linux|direct|^con[0-9]*x[0-9]|^rxvt|^screen|^xterm|^vt100|^vt220")
        .expect("the pattern is valid")
});
static TEAMCITY_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(9\.(0*[1-9][0-9]*)\.|[0-9]{2,}\.)").expect("the pattern is valid")
});
static ITERM_LEGACY_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-2]\.").expect("the pattern is valid"));

/// The color depth of the process's terminal, in bits: 1, 4, 8, or 24.
pub fn color_depth() -> u8 {
    color_depth_of(&Env::process())
}

/// The color depth the given environment describes.
pub fn color_depth_of(env: &Env) -> u8 {
    let get = |key| env.get(key).unwrap_or_default();

    if let Some(force) = env.get("FORCE_COLOR") {
        return match force.as_str() {
            "" | "1" | "true" => COLORS_16,
            "2" => COLORS_256,
            "3" => COLORS_16M,
            _ => COLORS_2,
        };
    }
    let term = get("TERM");
    if !get("NODE_DISABLE_COLORS").is_empty() || !get("NO_COLOR").is_empty() || term == "dumb" {
        return COLORS_2;
    }
    if !get("TMUX").is_empty() {
        return COLORS_16M;
    }
    // Azure DevOps
    if env.contains("TF_BUILD") && env.contains("AGENT_NAME") {
        return COLORS_16;
    }
    if env.contains("CI") {
        if let Some((_, colors)) = CI_ENVS.iter().find(|(name, _)| env.contains(name)) {
            return *colors;
        }
        return if get("CI_NAME") == "codeship" {
            COLORS_256
        } else {
            COLORS_2
        };
    }
    if env.contains("TEAMCITY_VERSION") {
        return if TEAMCITY_PATTERN.is_match(&get("TEAMCITY_VERSION")) {
            COLORS_16
        } else {
            COLORS_2
        };
    }
    match get("TERM_PROGRAM").as_str() {
        "iTerm.app" => {
            let version = get("TERM_PROGRAM_VERSION");
            return if version.is_empty() || ITERM_LEGACY_PATTERN.is_match(&version) {
                COLORS_256
            } else {
                COLORS_16M
            };
        }
        "HyperTerm" | "MacTerm" => return COLORS_16M,
        "Apple_Terminal" => return COLORS_256,
        _ => {}
    }
    let color_term = get("COLORTERM");
    if matches!(color_term.as_str(), "truecolor" | "24bit") {
        return COLORS_16M;
    }
    if !term.is_empty() {
        if term.contains("truecolor") {
            return COLORS_16M;
        }
        if term.starts_with("xterm-256") {
            return COLORS_256;
        }
        let term = term.to_lowercase();
        if let Some((_, colors)) = TERM_ENVS.iter().find(|(name, _)| *name == term) {
            return *colors;
        }
        if TERM_PATTERN.is_match(&term) {
            return COLORS_16;
        }
    }
    if color_term.is_empty() {
        COLORS_2
    } else {
        COLORS_16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_environment() {
        let depth = |vars: &[(&str, &str)]| color_depth_of(&Env::from_vars(vars.iter().copied()));
        assert_eq!(depth(&[]), COLORS_2);
        assert_eq!(
            depth(&[("FORCE_COLOR", "3"), ("NO_COLOR", "1")]),
            COLORS_16M
        );
        assert_eq!(depth(&[("NO_COLOR", "1"), ("TERM", "xterm")]), COLORS_2);
        assert_eq!(depth(&[("TERM", "xterm-256color")]), COLORS_256);
        assert_eq!(depth(&[("TERM", "xterm")]), COLORS_16);
        assert_eq!(depth(&[("COLORTERM", "truecolor")]), COLORS_16M);
        assert_eq!(depth(&[("CI", "1"), ("GITHUB_ACTIONS", "1")]), COLORS_16M);
        assert_eq!(depth(&[("CI", "1")]), COLORS_2);
        assert_eq!(depth(&[("TEAMCITY_VERSION", "9.1.0")]), COLORS_16);
    }
}
