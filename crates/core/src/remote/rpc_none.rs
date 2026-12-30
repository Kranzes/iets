//! The `connect+` backend on a platform without sockets: URLs are recognized
//! and opening the backend fails.

use crate::build::backend::Backend;
use crate::error::{Error, Result};
use crate::remote::worker::Options;

const PREFIX: &str = "connect+";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcConfig {
    url: String,
}

impl RpcConfig {
    pub fn parse(raw: &str) -> Option<Result<Self>> {
        if !raw.starts_with(PREFIX) {
            return None;
        }
        Some(Ok(Self {
            url: raw.split('?').next().unwrap_or(raw).to_string(),
        }))
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn store_url(&self) -> String {
        self.url.clone()
    }
}

pub fn open(cfg: &RpcConfig, _options: &Options) -> Result<Box<dyn Backend>> {
    Err(Error::Usage(format!(
        "cannot open '{}': this platform has no network",
        cfg.url()
    )))
}
