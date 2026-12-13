use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::net::IpAddr;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Deserialize)]
#[serde(tag = "profile", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Request {
    Crowdsec { payload: Action },
}

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum Action {
    ConsumeLogs {
        #[serde(deserialize_with = "record_id")]
        batch_id: String,
        entries: Vec<LogEvent>,
    },
    Evaluate {
        #[serde(deserialize_with = "record_id")]
        proxy_host_id: String,
        #[serde(deserialize_with = "address")]
        client_address: IpAddr,
    },
}

/// The broker-projected access event. Identifiers and addresses are sensitive
/// and deliberately lack a debug representation.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogEvent {
    #[serde(deserialize_with = "record_id")]
    pub proxy_host_id: String,
    #[serde(deserialize_with = "timestamp")]
    pub observed_at: String,
    #[serde(deserialize_with = "address")]
    pub client_address: IpAddr,
    #[serde(deserialize_with = "http_status")]
    pub status: u16,
}

pub(crate) fn valid_record_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn record_id<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let value = String::deserialize(input)?;
    if valid_record_id(&value) {
        Ok(value)
    } else {
        Err(de::Error::custom("invalid record ID"))
    }
}

fn timestamp<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let value = String::deserialize(input)?;
    let bytes = value.as_bytes();
    if bytes.len() == 24
        && bytes[10] == b'T'
        && matches!(bytes[17], b'0'..=b'5')
        && bytes[19] == b'.'
        && bytes[20..23].iter().all(u8::is_ascii_digit)
        && bytes[23] == b'Z'
        && OffsetDateTime::parse(&value, &Rfc3339).is_ok()
    {
        Ok(value)
    } else {
        Err(de::Error::custom("invalid timestamp"))
    }
}

fn address<'de, D: Deserializer<'de>>(input: D) -> Result<IpAddr, D::Error> {
    IpAddr::deserialize(input).map(|address| address.to_canonical())
}

fn http_status<'de, D: Deserializer<'de>>(input: D) -> Result<u16, D::Error> {
    let value = f64::deserialize(input)?;
    if (100.0..=599.0).contains(&value) && value.fract() == 0.0 {
        Ok(value as u16)
    } else {
        Err(de::Error::custom("invalid HTTP status"))
    }
}

#[derive(Serialize)]
pub struct ProviderResult {
    profile: &'static str,
    payload: ResultPayload,
}

impl ProviderResult {
    /// Return only the payload from the SDK callback. The runtime supplies the profile envelope.
    pub fn payload(&self) -> impl Serialize + '_ {
        &self.payload
    }

    pub(crate) fn consumed(batch_id: String, processed: bool) -> Self {
        Self {
            profile: "crowdsec",
            payload: ResultPayload::ConsumeLogs {
                batch_id,
                outcome: if processed {
                    LogOutcome::Processed
                } else {
                    LogOutcome::Unavailable
                },
            },
        }
    }

    pub(crate) fn evaluated(decision: Decision) -> Self {
        Self {
            profile: "crowdsec",
            payload: ResultPayload::Evaluate { decision },
        }
    }
}

#[derive(Serialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ResultPayload {
    ConsumeLogs {
        batch_id: String,
        outcome: LogOutcome,
    },
    Evaluate {
        decision: Decision,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum LogOutcome {
    Processed,
    Unavailable,
}

pub(crate) enum Decision {
    Allow,
    Deny,
    Unavailable { cached_block: bool },
}

impl Serialize for Decision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DecisionWire {
            outcome: &'static str,
            allowed: bool,
            cached_block: bool,
        }

        let (outcome, allowed, cached_block) = match *self {
            Self::Allow => ("allow", true, false),
            Self::Deny => ("deny", false, true),
            Self::Unavailable { cached_block } => ("unavailable", false, cached_block),
        };
        DecisionWire {
            outcome,
            allowed,
            cached_block,
        }
        .serialize(serializer)
    }
}
