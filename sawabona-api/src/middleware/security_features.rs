//! Security features middleware for integrating IP whitelist, TOTP, and monitoring

use actix_web::HttpRequest;
use sawabona_core::config::SecurityFeatureConfig;
use sawabona_core::security::{
    IpWhitelist, SecurityEvent, SecurityEventType, SecurityMonitor, TotpManager,
};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// Security context extracted from request
#[derive(Debug, Clone)]
pub struct SecurityContext {
    /// Client IP address
    pub ip_address: String,
    /// Device fingerprint (from User-Agent and other headers)
    pub device_fingerprint: String,
    /// TOTP code (if present)
    pub totp_code: Option<String>,
}

impl SecurityContext {
    /// Extract security context from an HTTP request.
    ///
    /// The client IP is resolved through the same trusted-proxy-aware path as
    /// rate limiting (see [`crate::middleware::client_ip::resolve_client_ip`])
    /// so IP-whitelist checks, security monitoring, and rate limiting all agree
    /// on one client-IP source. `X-Forwarded-For` is trusted only when the
    /// direct peer is a configured trusted proxy; otherwise the peer address is
    /// used verbatim.
    pub fn from_request(req: &HttpRequest, trusted_proxies: &[String]) -> Self {
        // Extract IP address (trusted-proxy-aware; never a spoofable header alone)
        let ip_address =
            crate::middleware::client_ip::client_ip_of(req, trusted_proxies).to_string();

        // Extract device fingerprint from User-Agent
        let user_agent = req
            .headers()
            .get("User-Agent")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("unknown");

        let device_fingerprint = user_agent.to_string();

        // Extract TOTP code from X-TOTP-Code header
        let totp_code = req
            .headers()
            .get("X-TOTP-Code")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        SecurityContext {
            ip_address,
            device_fingerprint,
            totp_code,
        }
    }
}

/// Validate security features based on configuration
pub struct SecurityValidator {
    config: Arc<SecurityFeatureConfig>,
    ip_whitelist: Option<Arc<IpWhitelist>>,
    totp_manager: Option<Arc<TotpManager>>,
    security_monitor: Option<Arc<Mutex<SecurityMonitor>>>,
}

impl SecurityValidator {
    /// Create a new security validator
    pub fn new(
        config: Arc<SecurityFeatureConfig>,
        ip_whitelist: Option<Arc<IpWhitelist>>,
        totp_manager: Option<Arc<TotpManager>>,
        security_monitor: Option<Arc<Mutex<SecurityMonitor>>>,
    ) -> Self {
        SecurityValidator {
            config,
            ip_whitelist,
            totp_manager,
            security_monitor,
        }
    }

    /// Validate security context
    pub async fn validate(&self, context: &SecurityContext) -> Result<(), String> {
        // Check IP whitelist if enabled
        if self.config.enable_ip_whitelist {
            if let Some(whitelist) = &self.ip_whitelist {
                match whitelist.is_whitelisted(&context.ip_address) {
                    Ok(true) => {
                        info!("IP {} whitelisted", context.ip_address);
                    }
                    Ok(false) => {
                        warn!("IP {} not whitelisted", context.ip_address);
                        if let Some(monitor) = &self.security_monitor {
                            let event = SecurityEvent::new(
                                SecurityEventType::IpMismatch,
                                None,
                                context.ip_address.clone(),
                                "IP not in whitelist".to_string(),
                            );
                            if let Ok(mut m) = monitor.lock() {
                                let _ = m.log_event(event);
                            }
                        }
                        return Err("IP address not whitelisted".to_string());
                    }
                    Err(e) => {
                        warn!("IP whitelist check error: {:?}", e);
                        return Err(format!("IP whitelist check failed: {:?}", e));
                    }
                }
            }
        }

        // Verify TOTP if enabled
        if self.config.enable_totp {
            if let Some(code) = &context.totp_code {
                if let Some(manager) = &self.totp_manager {
                    match manager.verify_code(code) {
                        Ok(valid) if valid => {
                            info!("TOTP verified for IP {}", context.ip_address);
                        }
                        _ => {
                            warn!("TOTP verification failed for IP {}", context.ip_address);
                            if let Some(monitor) = &self.security_monitor {
                                let event = SecurityEvent::new(
                                    SecurityEventType::SuspiciousActivity,
                                    None,
                                    context.ip_address.clone(),
                                    "Invalid TOTP code".to_string(),
                                );
                                if let Ok(mut m) = monitor.lock() {
                                    let _ = m.log_event(event);
                                }
                            }
                            return Err("TOTP verification failed".to_string());
                        }
                    }
                }
            } else {
                return Err("TOTP code required but not provided".to_string());
            }
        }

        Ok(())
    }
}
