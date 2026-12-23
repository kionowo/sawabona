//! IP Whitelisting
//!
//! Manages IP address whitelisting for access control.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::str::FromStr;
use thiserror::Error;

/// IP whitelist errors
#[derive(Error, Debug)]
pub enum IpWhitelistError {
    #[error("Invalid IP address: {0}")]
    InvalidIpAddress(String),
    #[error("IP not whitelisted")]
    IpNotWhitelisted,
    #[error("Whitelist is empty")]
    EmptyWhitelist,
}

pub type IpWhitelistResult<T> = Result<T, IpWhitelistError>;

/// IP Whitelist manager
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpWhitelist {
    /// List of whitelisted IP addresses
    pub ips: Vec<String>,
    /// Enable/disable whitelist
    pub enabled: bool,
}

impl IpWhitelist {
    /// Create a new IP whitelist
    pub fn new(enabled: bool) -> Self {
        Self {
            ips: Vec::new(),
            enabled,
        }
    }

    /// Add an IP address to the whitelist
    pub fn add_ip(&mut self, ip: &str) -> IpWhitelistResult<()> {
        // Validate IP address
        IpAddr::from_str(ip).map_err(|_| IpWhitelistError::InvalidIpAddress(ip.to_string()))?;

        if !self.ips.contains(&ip.to_string()) {
            self.ips.push(ip.to_string());
        }

        Ok(())
    }

    /// Remove an IP address from the whitelist
    pub fn remove_ip(&mut self, ip: &str) -> IpWhitelistResult<()> {
        if let Some(pos) = self.ips.iter().position(|x| x == ip) {
            self.ips.remove(pos);
            Ok(())
        } else {
            Err(IpWhitelistError::IpNotWhitelisted)
        }
    }

    /// Check if an IP address is whitelisted
    pub fn is_whitelisted(&self, ip: &str) -> IpWhitelistResult<bool> {
        if !self.enabled {
            return Ok(true);
        }

        if self.ips.is_empty() {
            return Err(IpWhitelistError::EmptyWhitelist);
        }

        // Validate IP address
        IpAddr::from_str(ip).map_err(|_| IpWhitelistError::InvalidIpAddress(ip.to_string()))?;

        Ok(self.ips.contains(&ip.to_string()))
    }

    /// Get all whitelisted IPs
    pub fn get_ips(&self) -> Vec<String> {
        self.ips.clone()
    }

    /// Clear all whitelisted IPs
    pub fn clear(&mut self) {
        self.ips.clear();
    }

    /// Enable whitelist
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable whitelist
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Check if whitelist is enabled
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_whitelist() {
        let whitelist = IpWhitelist::new(true);
        assert!(whitelist.is_enabled());
        assert!(whitelist.ips.is_empty());
    }

    #[test]
    fn test_add_ip() {
        let mut whitelist = IpWhitelist::new(true);
        assert!(whitelist.add_ip("192.168.1.1").is_ok());
        assert_eq!(whitelist.ips.len(), 1);
    }

    #[test]
    fn test_invalid_ip() {
        let mut whitelist = IpWhitelist::new(true);
        assert!(whitelist.add_ip("invalid.ip").is_err());
    }

    #[test]
    fn test_is_whitelisted() {
        let mut whitelist = IpWhitelist::new(true);
        whitelist.add_ip("192.168.1.1").unwrap();

        assert!(whitelist.is_whitelisted("192.168.1.1").unwrap());
        assert!(!whitelist.is_whitelisted("192.168.1.2").unwrap());
    }

    #[test]
    fn test_disabled_whitelist() {
        let mut whitelist = IpWhitelist::new(false);
        whitelist.add_ip("192.168.1.1").unwrap();

        // When disabled, all IPs are allowed
        assert!(whitelist.is_whitelisted("192.168.1.2").unwrap());
    }

    #[test]
    fn test_remove_ip() {
        let mut whitelist = IpWhitelist::new(true);
        whitelist.add_ip("192.168.1.1").unwrap();
        assert!(whitelist.remove_ip("192.168.1.1").is_ok());
        assert_eq!(whitelist.ips.len(), 0);
    }

    #[test]
    fn test_clear_whitelist() {
        let mut whitelist = IpWhitelist::new(true);
        whitelist.add_ip("192.168.1.1").unwrap();
        whitelist.add_ip("192.168.1.2").unwrap();
        whitelist.clear();
        assert!(whitelist.ips.is_empty());
    }
}
