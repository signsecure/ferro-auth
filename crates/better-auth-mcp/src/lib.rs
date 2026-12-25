//! Better Auth Model Context Protocol (MCP) OAuth integration (`@better-auth/mcp`).
//!
//! [`mcp`] makes the server an authorization server for an MCP resource.
//! [`require_mcp_auth`] protects an MCP endpoint in the same process, and
//! [`create_mcp_protected_request_handler`] one that runs elsewhere.

mod handler;
mod plugin;
mod require_mcp_auth;

pub use handler::{
    McpDpopOptions, McpProtectedRequestHandlerOptions, McpRemoteVerify, ProtectedRequestHandler,
    create_mcp_protected_request_handler, validate_mcp_resource,
};
pub use plugin::{McpOptions, mcp};
pub use require_mcp_auth::{RequireMcpAuthOptions, require_mcp_auth};
