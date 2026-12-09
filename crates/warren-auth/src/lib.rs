//! Management API authentication: static tokens, local Argon2id users, HMAC bearer sessions,
//! login lockout, and OpenID Connect (PKCE + JWKS) login.

pub mod auth;
pub mod oidc;
