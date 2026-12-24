//! Bounded traversal of error sources.

use std::collections::HashSet;
use std::error::Error as StdError;

/// How many errors of a chain are visited.
pub(crate) const MAX_ERROR_DEPTH: usize = 64;

/// Why a traversal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainEnd {
    /// There are more errors to visit.
    Open,
    /// The last error has no source.
    Root,
    /// The source of the last error was visited before.
    Cycle,
    /// The chain is longer than [`MAX_ERROR_DEPTH`].
    TooDeep,
}

/// An error followed by its sources.
///
/// Nothing stops a foreign `source()` from returning the error itself or one
/// that leads back to it, so the traversal remembers what it visited.
///
/// Errors are told apart by address and type. The address alone does not
/// identify one, since a wrapper starts at the same address as its first field.
/// The depth limit covers sources that are generated on the fly.
pub(crate) struct ErrorChain<'a> {
    next: Option<&'a (dyn StdError + 'static)>,
    visited: HashSet<*const (dyn StdError + 'static)>,
    end: ChainEnd,
}

impl<'a> ErrorChain<'a> {
    pub(crate) fn new(error: &'a (dyn StdError + 'static)) -> Self {
        Self {
            next: Some(error),
            visited: HashSet::new(),
            end: ChainEnd::Open,
        }
    }

    /// Why the traversal ended. Known as soon as the last error is returned.
    pub(crate) fn end(&self) -> ChainEnd {
        self.end
    }
}

impl<'a> Iterator for ErrorChain<'a> {
    type Item = &'a (dyn StdError + 'static);

    fn next(&mut self) -> Option<Self::Item> {
        let error = self.next.take()?;
        self.visited.insert(std::ptr::from_ref(error));
        match error.source() {
            None => self.end = ChainEnd::Root,
            Some(source) if self.visited.contains(&std::ptr::from_ref(source)) => {
                self.end = ChainEnd::Cycle;
            }
            Some(_) if self.visited.len() >= MAX_ERROR_DEPTH => self.end = ChainEnd::TooDeep,
            source => self.next = source,
        }
        Some(error)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::*;
    use crate::test_utils::CyclicError;

    #[derive(Debug)]
    struct Leaf;

    impl fmt::Display for Leaf {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("leaf")
        }
    }

    impl StdError for Leaf {}

    /// Starts at the same address as its source.
    #[derive(Debug)]
    struct Wrapper<E>(E);

    impl<E> fmt::Display for Wrapper<E> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("wrapper")
        }
    }

    impl<E: StdError + 'static> StdError for Wrapper<E> {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn visits_a_source_stored_at_the_address_of_its_wrapper() {
        let error = Wrapper(Wrapper(Leaf));
        let mut chain = ErrorChain::new(&error);
        let messages: Vec<_> = chain.by_ref().map(ToString::to_string).collect();
        assert_eq!(messages, ["wrapper", "wrapper", "leaf"]);
        assert_eq!(chain.end(), ChainEnd::Root);
    }

    #[test]
    fn stops_at_an_error_that_is_its_own_source() {
        let error = CyclicError::new("boom");
        let mut chain = ErrorChain::new(&error);
        // The first pointer may carry another copy of the same vtable.
        assert!(chain.by_ref().count() <= 2);
        assert_eq!(chain.end(), ChainEnd::Cycle);
    }

    #[test]
    fn stops_at_the_depth_limit() {
        let mut error: Box<dyn StdError + Send + Sync> = Box::new(Leaf);
        for _ in 0..MAX_ERROR_DEPTH {
            error = Box::new(crate::error::BetterAuthError::with_cause(
                "outer",
                error.into(),
            ));
        }
        let mut chain = ErrorChain::new(error.as_ref());
        assert_eq!(chain.by_ref().count(), MAX_ERROR_DEPTH);
        assert_eq!(chain.end(), ChainEnd::TooDeep);
    }
}
