use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub(super) struct ZoneDto {
    pub(super) id: i64,
    pub(super) name: String,
    pub(super) soa_mname: String,
    pub(super) soa_rname: String,
    pub(super) soa_serial: i64,
    pub(super) soa_refresh: i64,
    pub(super) soa_retry: i64,
    pub(super) soa_expire: i64,
    pub(super) soa_minimum: i64,
    pub(super) soa_ttl: i32,
    pub(super) active: bool,
    pub(super) revision: i64,
    pub(super) etag: String,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) load_state: Option<crate::auth::database::ZoneLoadStatus>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub(super) struct RecordDto {
    pub(super) id: i64,
    pub(super) zone_id: i64,
    pub(super) name: String,
    pub(super) rtype: String,
    pub(super) rclass: String,
    pub(super) ttl: i32,
    pub(super) rdata: String,
    pub(super) active: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ZoneExportDocument {
    pub(super) format: &'static str,
    pub(super) version: u8,
    pub(super) exported_at: String,
    pub(super) zone: ZoneExportMetadata,
    pub(super) records: Vec<ZoneExportRecord>,
}

#[derive(Debug, Serialize)]
pub(super) struct ZoneExportMetadata {
    pub(super) name: String,
    pub(super) active: bool,
    pub(super) soa: ZoneExportSoa,
}

#[derive(Debug, Serialize)]
pub(super) struct ZoneExportSoa {
    pub(super) mname: String,
    pub(super) rname: String,
    pub(super) serial: i64,
    pub(super) refresh: i64,
    pub(super) retry: i64,
    pub(super) expire: i64,
    pub(super) minimum: i64,
    pub(super) ttl: i32,
}

#[derive(Debug, Serialize)]
pub(super) struct ZoneExportRecord {
    pub(super) name: String,
    pub(super) rtype: String,
    pub(super) rtype_code: u16,
    pub(super) rclass: String,
    pub(super) ttl: i32,
    pub(super) rdata: String,
    pub(super) active: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateZone {
    pub(super) name: String,
    pub(super) soa_mname: String,
    pub(super) soa_rname: String,
    #[serde(default = "default_serial")]
    pub(super) soa_serial: i64,
    #[serde(default = "default_refresh")]
    pub(super) soa_refresh: i64,
    #[serde(default = "default_retry")]
    pub(super) soa_retry: i64,
    #[serde(default = "default_expire")]
    pub(super) soa_expire: i64,
    #[serde(default = "default_minimum")]
    pub(super) soa_minimum: i64,
    #[serde(default = "default_ttl")]
    pub(super) soa_ttl: i32,
    #[serde(default = "default_zone_active")]
    pub(super) active: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateZone {
    pub(super) soa_mname: Option<String>,
    pub(super) soa_rname: Option<String>,
    pub(super) soa_serial: Option<i64>,
    pub(super) soa_refresh: Option<i64>,
    pub(super) soa_retry: Option<i64>,
    pub(super) soa_expire: Option<i64>,
    pub(super) soa_minimum: Option<i64>,
    pub(super) soa_ttl: Option<i32>,
    pub(super) active: Option<bool>,
}

impl UpdateZone {
    pub(super) fn is_empty(&self) -> bool {
        self.soa_mname.is_none()
            && self.soa_rname.is_none()
            && self.soa_serial.is_none()
            && self.soa_refresh.is_none()
            && self.soa_retry.is_none()
            && self.soa_expire.is_none()
            && self.soa_minimum.is_none()
            && self.soa_ttl.is_none()
            && self.active.is_none()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteQuery {
    pub(super) confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateRecord {
    pub(super) name: String,
    #[serde(alias = "type")]
    pub(super) rtype: String,
    #[serde(default = "default_class")]
    pub(super) rclass: String,
    #[serde(default = "default_ttl")]
    pub(super) ttl: i32,
    pub(super) rdata: String,
    #[serde(default = "default_record_active")]
    pub(super) active: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateRecord {
    pub(super) name: Option<String>,
    #[serde(alias = "type")]
    pub(super) rtype: Option<String>,
    pub(super) rclass: Option<String>,
    pub(super) ttl: Option<i32>,
    pub(super) rdata: Option<String>,
    pub(super) active: Option<bool>,
}

impl UpdateRecord {
    pub(super) fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.rtype.is_none()
            && self.rclass.is_none()
            && self.ttl.is_none()
            && self.rdata.is_none()
            && self.active.is_none()
    }
}

fn default_serial() -> i64 {
    1
}
fn default_refresh() -> i64 {
    3600
}
fn default_retry() -> i64 {
    900
}
fn default_expire() -> i64 {
    604800
}
fn default_minimum() -> i64 {
    300
}
fn default_ttl() -> i32 {
    3600
}
fn default_zone_active() -> bool {
    false
}
fn default_record_active() -> bool {
    true
}
fn default_class() -> String {
    "IN".into()
}

#[cfg(test)]
mod tests {
    use super::{CreateRecord, CreateZone, UpdateRecord, UpdateZone};
    use serde_json::json;

    #[test]
    fn write_bodies_reject_unknown_fields_instead_of_dropping_them() {
        let zone = json!({"name": "example.test.", "soa_mname": "ns1.example.test.", "soa_rname": "hostmaster.example.test."});
        let record = json!({"name": "www.example.test.", "rtype": "A", "rdata": "192.0.2.1"});
        assert!(serde_json::from_value::<CreateZone>(zone.clone()).is_ok());
        assert!(serde_json::from_value::<CreateRecord>(record.clone()).is_ok());
        assert!(serde_json::from_value::<UpdateZone>(json!({"active": true})).is_ok());
        assert!(serde_json::from_value::<UpdateRecord>(json!({"ttl": 60})).is_ok());
        assert!(
            serde_json::from_value::<CreateRecord>(
                json!({"name": "a.example.test.", "type": "A", "rdata": "192.0.2.1"})
            )
            .is_ok()
        );

        let with = |mut value: serde_json::Value, key: &str| {
            value[key] = json!(1);
            value
        };
        assert!(serde_json::from_value::<CreateZone>(with(zone, "soa_serail")).is_err());
        assert!(serde_json::from_value::<CreateRecord>(with(record, "zone_id")).is_err());
        assert!(serde_json::from_value::<UpdateZone>(json!({"actve": false})).is_err());
        assert!(serde_json::from_value::<UpdateRecord>(json!({"ttl": 60, "zone_id": 7})).is_err());
    }
}
