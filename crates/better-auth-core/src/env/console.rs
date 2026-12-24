//! The process's console, which tests can capture.

/// Where a console line goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    Out,
    Error,
}

/// Writes one line to standard output or standard error.
pub(crate) fn write(stream: Stream, line: &str) {
    #[cfg(test)]
    if capture::record(stream, line) {
        return;
    }
    match stream {
        Stream::Out => println!("{line}"),
        Stream::Error => eprintln!("{line}"),
    }
}

#[cfg(test)]
pub(crate) mod capture {
    use std::cell::RefCell;

    use super::Stream;

    thread_local! {
        static LINES: RefCell<Option<Vec<(Stream, String)>>> = const { RefCell::new(None) };
    }

    pub(super) fn record(stream: Stream, line: &str) -> bool {
        LINES.with_borrow_mut(|lines| match lines {
            Some(lines) => {
                lines.push((stream, line.to_owned()));
                true
            }
            None => false,
        })
    }

    /// Captures the current thread's console output until it is dropped.
    pub(crate) struct Capture(());

    impl Capture {
        pub(crate) fn start() -> Self {
            LINES.set(Some(Vec::new()));
            Self(())
        }

        pub(crate) fn lines(&self) -> Vec<(Stream, String)> {
            LINES.with_borrow(|lines| lines.clone().unwrap_or_default())
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            LINES.set(None);
        }
    }
}
