// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Thin wrappers over the few raw Linux system calls rSandBox needs.
//!
//! This is the only crate in rSandBox where `unsafe` is allowed. Each public
//! function wraps exactly one system call and says why the call is sound.
//! Every other crate carries `#![forbid(unsafe_code)]`.
//!
//! rSandBox is for Linux, and this crate is the reason: it has no code for
//! any other system.

#![warn(clippy::missing_safety_doc, clippy::undocumented_unsafe_blocks)]

// rSandBox is for Linux: this crate has no code for any other system, and
// says so rather than build something that cannot work.
#[cfg(not(target_os = "linux"))]
compile_error!("rSandBox is for Linux, and has no code for any other system");

#[cfg(target_os = "linux")]
pub mod linux;
