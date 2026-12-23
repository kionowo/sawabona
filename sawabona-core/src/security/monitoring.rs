//! Security Monitoring and Attack Detection
//!
//! Monitors security events and detects potential attacks.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

pub const MAX_RETAINED_EVENTS: usize = 4096;
const MAX_TRACKED_LOGIN_IPS: usize = 4096;
use thiserror::Error;

/// Monitoring errors
#[derive(Error, Debug)]
pub enum MonitoringError {
    #[error("Attack detected: {0}")]
    AttackDetected(String),
    #[error("Rate limit exceeded")]
    RateLimitExceeded,
    #[error("Suspicious activity")]
    SuspiciousActivity,
}

pub type MonitoringResult<T> = Result<T, MonitoringError>;

/// Security event types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecurityEventType {
    FailedLogin,
    SuccessfulLogin,
    InvalidToken,
    IpMismatch,
    DeviceMismatch,
    CertificatePinningFailure,
    RateLimitExceeded,
    SuspiciousActivity,
}

/// Security event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Event type
    pub event_type: SecurityEventType,
    /// User ID
    pub user_id: Option<String>,
    /// IP address
    pub ip_address: String,
    /// Timestamp
    pub timestamp: i64,
    /// Details
    pub details: String,
}

impl SecurityEvent {
    /// Create a new security event
    pub fn new(
        event_type: SecurityEventType,
        user_id: Option<String>,
        ip_address: String,
        details: String,
    ) -> Self {
        Self {
            event_type,
            user_id,
            ip_address,
            timestamp: chrono::Utc::now().timestamp(),
            details,
        }
    }
}

/// Attack Detector
pub struct AttackDetector {
    /// Failed login attempts per IP
    failed_logins: HashMap<String, Vec<i64>>,
    /// Failed login threshold
    failed_login_threshold: usize,
    /// Time window for failed logins (seconds)
    time_window: i64,
}

impl AttackDetector {
    /// Create a new attack detector
    pub fn new(failed_login_threshold: usize, time_window: i64) -> Self {
        Self {
            failed_logins: HashMap::new(),
            failed_login_threshold,
            time_window,
        }
    }

    /// Record a failed login attempt
    pub fn record_failed_login(&mut self, ip: &str) -> MonitoringResult<()> {
        let now = chrono::Utc::now().timestamp();
        self.failed_logins.retain(|_, times| {
            times.retain(|&time| now - time < self.time_window);
            !times.is_empty()
        });
        if !self.failed_logins.contains_key(ip) && self.failed_logins.len() >= MAX_TRACKED_LOGIN_IPS
        {
            return Err(MonitoringError::RateLimitExceeded);
        }
        let entry = self.failed_logins.entry(ip.to_string()).or_default();

        // Remove old attempts outside time window
        entry.retain(|&t| now - t < self.time_window);

        if entry.len() < self.failed_login_threshold.max(1) {
            entry.push(now);
        }

        if entry.len() >= self.failed_login_threshold {
            return Err(MonitoringError::AttackDetected(format!(
                "Brute force attack detected from {}",
                ip
            )));
        }

        Ok(())
    }

    /// Check if IP is under attack
    pub fn is_ip_under_attack(&self, ip: &str) -> bool {
        if let Some(attempts) = self.failed_logins.get(ip) {
            let now = chrono::Utc::now().timestamp();
            let recent_attempts = attempts
                .iter()
                .filter(|&&t| now - t < self.time_window)
                .count();
            recent_attempts >= self.failed_login_threshold
        } else {
            false
        }
    }

    /// Reset failed login attempts for IP
    pub fn reset_failed_logins(&mut self, ip: &str) {
        self.failed_logins.remove(ip);
    }
}

/// Security Monitor
pub struct SecurityMonitor {
    /// Security events
    events: VecDeque<SecurityEvent>,
    /// Attack detector
    attack_detector: AttackDetector,
}

impl SecurityMonitor {
    /// Create a new security monitor
    pub fn new(failed_login_threshold: usize, time_window: i64) -> Self {
        Self {
            events: VecDeque::with_capacity(MAX_RETAINED_EVENTS),
            attack_detector: AttackDetector::new(failed_login_threshold, time_window),
        }
    }

    /// Log a security event
    pub fn log_event(&mut self, event: SecurityEvent) -> MonitoringResult<()> {
        if self.events.len() == MAX_RETAINED_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
        Ok(())
    }

    /// Record failed login
    pub fn record_failed_login(&mut self, ip: &str) -> MonitoringResult<()> {
        self.attack_detector.record_failed_login(ip)
    }

    /// Get events for user
    pub fn get_user_events(&self, user_id: &str) -> Vec<SecurityEvent> {
        self.events
            .iter()
            .filter(|e| e.user_id.as_deref() == Some(user_id))
            .cloned()
            .collect()
    }

    /// Get events for IP
    pub fn get_ip_events(&self, ip: &str) -> Vec<SecurityEvent> {
        self.events
            .iter()
            .filter(|e| e.ip_address == ip)
            .cloned()
            .collect()
    }

    /// Check if IP is under attack
    pub fn is_ip_under_attack(&self, ip: &str) -> bool {
        self.attack_detector.is_ip_under_attack(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_and_failed_login_tracking_are_bounded() {
        let mut monitor = SecurityMonitor::new(5, 300);
        for i in 0..MAX_RETAINED_EVENTS * 3 {
            monitor
                .log_event(SecurityEvent::new(
                    SecurityEventType::InvalidToken,
                    None,
                    "review-ip".into(),
                    i.to_string(),
                ))
                .unwrap();
        }
        let events = monitor.get_ip_events("review-ip");
        assert_eq!(events.len(), MAX_RETAINED_EVENTS);
        assert_eq!(
            events.last().unwrap().details,
            (MAX_RETAINED_EVENTS * 3 - 1).to_string()
        );
        for _ in 0..10000 {
            let _ = monitor.record_failed_login("review-ip");
        }
        assert_eq!(monitor.attack_detector.failed_logins["review-ip"].len(), 5);
        for i in 0..MAX_TRACKED_LOGIN_IPS + 20 {
            let _ = monitor.record_failed_login(&format!("ip-{i}"));
        }
        assert!(monitor.attack_detector.failed_logins.len() <= MAX_TRACKED_LOGIN_IPS);
    }

    #[test]
    fn test_security_event() {
        let event = SecurityEvent::new(
            SecurityEventType::FailedLogin,
            Some("user123".to_string()),
            "192.168.1.1".to_string(),
            "Invalid password".to_string(),
        );

        assert_eq!(event.event_type, SecurityEventType::FailedLogin);
        assert_eq!(event.user_id, Some("user123".to_string()));
    }

    #[test]
    fn test_attack_detector() {
        let mut detector = AttackDetector::new(3, 60);

        assert!(detector.record_failed_login("192.168.1.1").is_ok());
        assert!(detector.record_failed_login("192.168.1.1").is_ok());
        assert!(detector.record_failed_login("192.168.1.1").is_err());
    }

    #[test]
    fn test_is_ip_under_attack() {
        let mut detector = AttackDetector::new(3, 60);

        detector.record_failed_login("192.168.1.1").ok();
        detector.record_failed_login("192.168.1.1").ok();
        let _ = detector.record_failed_login("192.168.1.1");

        assert!(detector.is_ip_under_attack("192.168.1.1"));
    }

    #[test]
    fn test_security_monitor() {
        let mut monitor = SecurityMonitor::new(3, 60);

        let event = SecurityEvent::new(
            SecurityEventType::FailedLogin,
            Some("user123".to_string()),
            "192.168.1.1".to_string(),
            "Invalid password".to_string(),
        );

        assert!(monitor.log_event(event).is_ok());
        assert_eq!(monitor.get_user_events("user123").len(), 1);
    }
}
