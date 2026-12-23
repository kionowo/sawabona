//! Utility functions for CLI commands

use chrono::Duration;
use comfy_table::Table;
use inquire::{Confirm, Select, Text};
use owo_colors::OwoColorize;
use sawabona_core::error::Error;

/// Format a duration for display
#[allow(dead_code)]
pub fn format_duration(duration: Duration) -> String {
    let days = duration.num_days();
    let hours = duration.num_hours() % 24;
    let minutes = duration.num_minutes() % 60;

    if days > 0 {
        format!("{}d {}h", days, hours)
    } else if hours > 0 {
        format!("{}h {}m", hours, minutes)
    } else {
        format!("{}m", minutes)
    }
}

/// Format currency (cents to dollars)
pub fn format_currency(cents: i64) -> String {
    let dollars = cents as f64 / 100.0;
    format!("${:.2}", dollars)
}

/// Apply color to status text
pub fn colorize_status(status: &str) -> String {
    match status.to_lowercase().as_str() {
        "active" | "ok" | "healthy" => status.green().to_string(),
        "inactive" | "expired" | "suspended" => status.red().to_string(),
        "pending" | "warning" => status.yellow().to_string(),
        _ => status.to_string(),
    }
}

/// True when there is a person on the other end of stdin.
///
/// A prompt in a script does not ask anybody anything — it fails with
/// "The input device is not a TTY", which reads like a broken command rather
/// than a missing flag. Callers use this to take a documented default instead,
/// or to name the flag that was needed (2026-08-06).
pub fn is_interactive() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// Confirm an action with the user
pub fn confirm_action(prompt: &str) -> Result<bool, Error> {
    Confirm::new(prompt)
        .with_default(false)
        .prompt()
        .map_err(|e| Error::internal(format!("Prompt error: {}", e)))
}

/// Get text input from user
pub fn get_input(prompt: &str) -> Result<String, Error> {
    Text::new(prompt)
        .prompt()
        .map_err(|e| Error::internal(format!("Prompt error: {}", e)))
}

/// A whole number typed at a prompt: blank means `default`, anything that is
/// not a number is refused with the field's name.
///
/// `parse().unwrap_or(default)` read a typo as the default — "1O" activations
/// became 1, "-5" days a licence that expired before it was issued — and said
/// nothing.
pub fn parse_number_or<T: std::str::FromStr>(
    input: &str,
    default: T,
    field: &str,
) -> Result<T, Error> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    trimmed.parse().map_err(|_| {
        Error::ValidationError(format!("{field} must be a whole number, got {trimmed:?}"))
    })
}

/// An optional whole number typed at a prompt: skipped or blank means none,
/// anything that is not a number is refused. `.ok()` read a typo in an
/// API-call cap as "no cap".
pub fn parse_optional_number<T: std::str::FromStr>(
    input: Option<String>,
    field: &str,
) -> Result<Option<T>, Error> {
    match input.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => text.parse().map(Some).map_err(|_| {
            Error::ValidationError(format!("{field} must be a whole number, got {text:?}"))
        }),
    }
}

/// Get optional text input from user. A blank answer is `None`.
///
/// `prompt_skippable` answers `None` only to Esc; Enter on an empty line gives
/// `Some("")`. Every caller read that as a value: an empty licence-key code
/// refused `product create`, and "leave empty to skip" on `update` renamed a
/// product to nothing.
pub fn get_optional_input(prompt: &str) -> Result<Option<String>, Error> {
    Text::new(prompt)
        .prompt_skippable()
        .map(blank_is_none)
        .map_err(|e| Error::internal(format!("Prompt error: {}", e)))
}

fn blank_is_none(answer: Option<String>) -> Option<String> {
    answer.filter(|text| !text.trim().is_empty())
}

/// Select from a list of options
pub fn select_from_list(prompt: &str, items: &[&str]) -> Result<usize, Error> {
    let options: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    let selected = Select::new(prompt, options)
        .prompt()
        .map_err(|e| Error::internal(format!("Prompt error: {}", e)))?;

    // Find the index of the selected option
    let index = items.iter().position(|&item| item == selected).unwrap_or(0);
    Ok(index)
}

/// Create a formatted table with headers
pub fn create_table(headers: Vec<&str>) -> Table {
    let mut table = Table::new();
    table.set_header(headers);
    table
}

/// Print success message
pub fn print_success(msg: &str) {
    println!("{}", format!("✓ {}", msg).green());
}

/// Print error message
pub fn print_error(msg: &str) {
    println!("{}", format!("✗ {}", msg).red());
}

/// Print warning message
#[allow(dead_code)]
pub fn print_warning(msg: &str) {
    println!("{}", format!("⚠ {}", msg).yellow());
}

/// Print info message
pub fn print_info(msg: &str) {
    println!("{}", format!("ℹ {}", msg).blue());
}

#[cfg(test)]
mod numeric_input_tests {
    use super::*;
    use sawabona_core::services::catalog;

    #[test]
    fn a_blank_answer_takes_the_default_and_a_typo_is_refused() {
        assert_eq!(parse_number_or::<i32>("", 1, "max_activations").unwrap(), 1);
        assert_eq!(
            parse_number_or::<i64>(" 30 ", 365, "duration_days").unwrap(),
            30
        );
        for typo in ["abc", "1O", "3.5", "-"] {
            assert!(
                parse_number_or::<i32>(typo, 1, "max_activations").is_err(),
                "{typo}"
            );
        }
        assert_eq!(
            parse_optional_number::<i64>(None, "max_api_calls").unwrap(),
            None
        );
        assert_eq!(
            parse_optional_number::<i64>(Some("  ".into()), "max_api_calls").unwrap(),
            None
        );
        assert!(parse_optional_number::<i64>(Some("10k".into()), "max_api_calls").is_err());
    }

    #[test]
    fn a_blank_text_answer_is_no_answer() {
        assert_eq!(blank_is_none(Some(String::new())), None);
        assert_eq!(blank_is_none(Some("  ".into())), None);
        assert_eq!(blank_is_none(None), None);
        assert_eq!(blank_is_none(Some("orc".into())), Some("orc".into()));
    }

    #[test]
    fn a_negative_number_that_parses_is_refused_by_the_same_rule_as_the_api() {
        let activations: i32 = parse_number_or("-5", 1, "max_activations").unwrap();
        let days: i64 = parse_number_or("0", 365, "duration_days").unwrap();
        assert!(catalog::validate_license_numbers(activations, 365).is_err());
        assert!(catalog::validate_license_numbers(1, days).is_err());
        let price: i64 = parse_number_or("-100", 0, "price_monthly").unwrap();
        assert!(catalog::validate_plan_numbers(price, None, None, None, None).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_duration_days_hours() {
        assert_eq!(format_duration(Duration::hours(50)), "2d 2h");
    }

    #[test]
    fn test_format_duration_hours_minutes() {
        assert_eq!(format_duration(Duration::minutes(125)), "2h 5m");
    }

    #[test]
    fn test_format_duration_minutes_only() {
        assert_eq!(format_duration(Duration::minutes(45)), "45m");
    }

    #[test]
    fn test_format_duration_zero() {
        assert_eq!(format_duration(Duration::zero()), "0m");
    }

    #[test]
    fn test_format_currency_standard() {
        assert_eq!(format_currency(1999), "$19.99");
    }

    #[test]
    fn test_format_currency_zero() {
        assert_eq!(format_currency(0), "$0.00");
    }

    #[test]
    fn test_format_currency_cents_only() {
        assert_eq!(format_currency(50), "$0.50");
    }

    #[test]
    fn test_format_currency_large() {
        assert_eq!(format_currency(100000), "$1000.00");
    }

    #[test]
    fn test_colorize_status_active() {
        let result = colorize_status("active");
        assert!(!result.is_empty());
    }

    #[test]
    fn test_colorize_status_expired() {
        let result = colorize_status("expired");
        assert!(!result.is_empty());
    }

    #[test]
    fn test_colorize_status_pending() {
        let result = colorize_status("pending");
        assert!(!result.is_empty());
    }

    #[test]
    fn test_colorize_status_unknown() {
        // Unknown status should return as-is (no color applied by match)
        let result = colorize_status("custom_status");
        assert_eq!(result, "custom_status");
    }
}
