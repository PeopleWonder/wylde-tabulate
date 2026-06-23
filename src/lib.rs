//! wylde-tabulate — standalone "any file -> spreadsheet" service.
//!
//! One job: a user hands in a file (CSV, JSON, XML, an existing workbook,
//! a PDF, a Word doc, a scan, free text) and gets back a spreadsheet
//! (`.xlsx` / `.csv`) with the data extracted into it.
//!
//! Surface: an **action-verb pipe** (`service`) on `\\.\pipe\wylde-tabulate`
//! for Core / the harness / other consumers. (A loopback drop-zone iframe
//! UI, mirroring `wylde-images`, is a later phase — see README.)
//!
//! The extraction work is split into tiers (`engine`): deterministic
//! pure-Rust parsers for structured/semi-structured inputs, and a
//! **brokered**-LLM path (`inference`, via the `wylde-ollama` pipe — never
//! direct Ollama) for unstructured inputs. The whole engine is **stubbed**
//! in this scaffold; `tabulate.extract` returns `not_implemented` until the
//! v1 input scope is locked.
//!
//! Removable sibling Service — Core works with or without it. See README.

pub mod config;
pub mod engine;
pub mod inference;
pub mod probe;
pub mod safety;
pub mod service;

pub use service::{install, reset_for_tests, stop};
