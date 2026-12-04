/// ACME order management
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// ACME order
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Order {
    /// Order status
    pub status: OrderStatus,

    /// Expiration timestamp (UTC; RFC 3339 on the wire)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::rfc3339::option"
    )]
    pub expires: Option<OffsetDateTime>,

    /// List of identifier objects
    pub identifiers: Vec<Identifier>,

    /// Authorization URLs
    pub authorizations: Vec<String>,

    /// Finalize URL
    pub finalize: String,

    /// Certificate URL (available when status is valid)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

/// Order status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    /// Order is pending authorization
    Pending,
    /// Order is ready for finalization
    Ready,
    /// Order is processing
    Processing,
    /// Order is valid and certificate is available
    Valid,
    /// Order is invalid
    Invalid,
}

/// Domain identifier
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identifier {
    /// Identifier type (usually "dns")
    #[serde(rename = "type")]
    pub id_type: String,

    /// Identifier value (domain name)
    pub value: String,
}

impl Identifier {
    /// Create a DNS identifier
    pub fn dns(domain: impl Into<String>) -> Self {
        Self {
            id_type: "dns".to_string(),
            value: domain.into(),
        }
    }
}

/// Order creation request
#[derive(Debug, Clone, Serialize)]
pub struct OrderCreate {
    /// List of identifiers to order
    pub identifiers: Vec<Identifier>,

    /// Optional: Not before timestamp (sent in UTC as RFC 3339)
    #[serde(
        rename = "notBefore",
        skip_serializing_if = "Option::is_none",
        with = "crate::rfc3339::option"
    )]
    pub not_before: Option<OffsetDateTime>,

    /// Optional: Not after timestamp (sent in UTC as RFC 3339)
    #[serde(
        rename = "notAfter",
        skip_serializing_if = "Option::is_none",
        with = "crate::rfc3339::option"
    )]
    pub not_after: Option<OffsetDateTime>,
}

impl OrderCreate {
    /// Create a new order for domains
    pub fn new(domains: Vec<String>) -> Self {
        Self {
            identifiers: domains.into_iter().map(Identifier::dns).collect(),
            not_before: None,
            not_after: None,
        }
    }

    /// Set not before timestamp
    pub fn with_not_before(mut self, timestamp: OffsetDateTime) -> Self {
        self.not_before = Some(timestamp);
        self
    }

    /// Set not after timestamp
    pub fn with_not_after(mut self, timestamp: OffsetDateTime) -> Self {
        self.not_after = Some(timestamp);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identifier_dns() {
        let identifier = Identifier::dns("example.com");
        assert_eq!(identifier.id_type, "dns");
        assert_eq!(identifier.value, "example.com");
    }

    #[test]
    fn test_order_create() {
        let order = OrderCreate::new(vec![
            "example.com".to_string(),
            "www.example.com".to_string(),
        ]);

        assert_eq!(order.identifiers.len(), 2);
        assert_eq!(order.identifiers[0].value, "example.com");
        assert_eq!(order.identifiers[1].value, "www.example.com");
    }

    /// `notBefore`/`notAfter` are sent byte-for-byte as the chrono-based
    /// release sent them (UTC, `Z`, 0/3/6/9 fraction digits).
    #[test]
    fn order_create_wire_format_is_pinned() {
        let order = OrderCreate::new(vec!["example.com".to_string()])
            .with_not_before(time::macros::datetime!(2026-01-02 03:04:05 UTC))
            .with_not_after(time::macros::datetime!(2026-04-02 05:04:05.12 +02:00));
        assert_eq!(
            serde_json::to_string(&order).unwrap(),
            r#"{"identifiers":[{"type":"dns","value":"example.com"}],"notBefore":"2026-01-02T03:04:05Z","notAfter":"2026-04-02T03:04:05.120Z"}"#
        );

        let bare = OrderCreate::new(vec!["example.com".to_string()]);
        assert_eq!(
            serde_json::to_string(&bare).unwrap(),
            r#"{"identifiers":[{"type":"dns","value":"example.com"}]}"#
        );
    }

    #[test]
    fn order_expires_round_trips_and_accepts_server_offsets() {
        let json = r#"{"status":"pending","expires":"2026-01-09T05:04:05.5+02:00","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":["https://ca/authz/1"],"finalize":"https://ca/finalize/1"}"#;
        let order: Order = serde_json::from_str(json).unwrap();
        let expires = order.expires.unwrap();
        assert_eq!(expires, time::macros::datetime!(2026-01-09 03:04:05.5 UTC));
        assert!(expires.offset().is_utc());
        assert_eq!(
            serde_json::to_string(&order).unwrap(),
            r#"{"status":"pending","expires":"2026-01-09T03:04:05.500Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":["https://ca/authz/1"],"finalize":"https://ca/finalize/1"}"#
        );

        // `expires` is optional in RFC 8555 responses.
        let json = r#"{"status":"valid","identifiers":[],"authorizations":[],"finalize":"f","certificate":"c"}"#;
        let order: Order = serde_json::from_str(json).unwrap();
        assert!(order.expires.is_none());
    }

    #[test]
    fn test_order_status_serialization() {
        let status = OrderStatus::Valid;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"valid\"");
    }
}
