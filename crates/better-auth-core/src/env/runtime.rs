/// The JavaScript runtimes Better Auth distinguishes, by their WinterTC keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeName {
    /// Cloudflare Workers.
    Workerd,
    /// Deno.
    Deno,
    /// Bun.
    Bun,
    /// Node.js.
    Node,
}

impl RuntimeName {
    /// The runtime key, such as `workerd`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workerd => "workerd",
            Self::Deno => "deno",
            Self::Bun => "bun",
            Self::Node => "node",
        }
    }
}

/// The signals a host runtime exposes about itself.
///
/// A native binary runs in none of these runtimes. The probe is for builds
/// embedded in one, such as WebAssembly on Cloudflare Workers, whose glue code
/// can read these values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeProbe<'a> {
    /// `navigator.userAgent`.
    pub user_agent: Option<&'a str>,
    /// Whether the `Deno` global exists.
    pub has_deno_global: bool,
    /// Whether the `Bun` global exists.
    pub has_bun_global: bool,
    /// `process.versions.node`.
    pub node_version: Option<&'a str>,
}

impl RuntimeProbe<'_> {
    /// Whether the host is Cloudflare Workers.
    pub fn is_workerd(&self) -> bool {
        self.user_agent == Some("Cloudflare-Workers")
    }

    /// Whether the host is Node.js or compatible with it, as the others are.
    pub fn is_node(&self) -> bool {
        self.node_version.is_some_and(|version| !version.is_empty())
    }

    /// The runtime, or `None` for one Better Auth does not detect.
    pub fn runtime_name(&self) -> Option<RuntimeName> {
        // Each of these also reports a Node.js version, so Node.js comes last.
        if self.is_workerd() {
            Some(RuntimeName::Workerd)
        } else if self.has_deno_global {
            Some(RuntimeName::Deno)
        } else if self.has_bun_global {
            Some(RuntimeName::Bun)
        } else if self.is_node() {
            Some(RuntimeName::Node)
        } else {
            None
        }
    }
}

/// The JavaScript runtime of the current process, which is `None` for a native
/// binary.
pub fn runtime_name() -> Option<RuntimeName> {
    RuntimeProbe::default().runtime_name()
}

/// Whether the current process runs on Cloudflare Workers.
pub fn is_workerd() -> bool {
    runtime_name() == Some(RuntimeName::Workerd)
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/env/runtime.test.ts`.

    use super::*;

    #[test]
    fn detects_workers_before_the_node_version_that_nodejs_compat_reports() {
        let probe = RuntimeProbe {
            user_agent: Some("Cloudflare-Workers"),
            node_version: Some("22.19.0"),
            ..Default::default()
        };
        assert!(probe.is_node());
        assert!(probe.is_workerd());
        assert_eq!(probe.runtime_name(), Some(RuntimeName::Workerd));
    }

    #[test]
    fn detects_bun_before_the_node_version_it_reports() {
        let probe = RuntimeProbe {
            has_bun_global: true,
            node_version: Some("24.3.0"),
            ..Default::default()
        };
        assert_eq!(probe.runtime_name(), Some(RuntimeName::Bun));
    }

    #[test]
    fn detects_deno_before_the_node_version_it_reports() {
        let probe = RuntimeProbe {
            has_deno_global: true,
            node_version: Some("24.3.0"),
            ..Default::default()
        };
        assert_eq!(probe.runtime_name(), Some(RuntimeName::Deno));
    }

    #[test]
    fn returns_none_for_a_runtime_it_does_not_detect() {
        assert_eq!(RuntimeProbe::default().runtime_name(), None);
        assert_eq!(runtime_name(), None);
    }
}
