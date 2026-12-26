//! Environment variables, runtime detection, and logging.

mod color_depth;
pub(crate) mod console;
mod env_impl;
mod logger;
mod runtime;

pub use color_depth::{color_depth, color_depth_of};
pub use env_impl::{
    Env, boolean_env_var, env_var, env_var_or, is_development, is_production, is_test, node_env,
    vars,
};
pub use logger::{
    LOG_LEVELS, LogArg, LogHandler, LogLevel, Logger, LoggerOptions, create_logger, logger,
    should_publish_log, tty_colors,
};
pub use runtime::{RuntimeName, RuntimeProbe, is_workerd, runtime_name};
