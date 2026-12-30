use super::ApiState;
use crate::auth::database::{DatabaseSyncHealth, DatabaseSyncSnapshot};
use crate::runtime::{ComponentHealth, ListenerSnapshot, RpzHealthSnapshot};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::PgPool;

/// Authenticated readiness. The process answering is ready by definition;
/// database and DNS listener readiness are reported separately. A database
/// outage or failed DNS listener returns 503 with per-component state;
/// underlying database error details stay in the server log.
pub(super) async fn health(State(state): State<ApiState>) -> Response {
    let warnings = state.health_warnings.borrow().clone();
    readiness(
        &state.pool,
        &state.component_health,
        &state.db_sync_health,
        &warnings,
    )
    .await
}

async fn readiness(
    pool: &PgPool,
    component_health: &ComponentHealth,
    db_sync_health: &DatabaseSyncHealth,
    warnings: &[String],
) -> Response {
    // Reachable is not enough after a start from the snapshot: the database
    // counts once its schema is verified and the catalog reconciled.
    let database_ok = !db_sync_health.awaiting_database()
        && match sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(pool)
            .await
        {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(
                    cause = %super::error::internal_cause(&error),
                    "health: database is not ready"
                );
                false
            }
        };
    let listeners_state = component_health.listeners_status();
    let listener_details = component_health.listener_snapshots();
    let zone_sync = db_sync_health.snapshot();
    let rpz = component_health.rpz_snapshot();
    let listeners_ok = listeners_state == "ok";

    if database_ok && listeners_ok {
        Json(health_payload_with_listeners(
            "ok",
            "ok",
            &listener_details,
            &zone_sync,
            &rpz,
            warnings,
        ))
        .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(health_payload_with_listeners(
                if database_ok { "ok" } else { "unavailable" },
                listeners_state,
                &listener_details,
                &zone_sync,
                &rpz,
                warnings,
            )),
        )
            .into_response()
    }
}

fn health_payload_with_listeners(
    database: &str,
    listeners: &str,
    listener_details: &[ListenerSnapshot],
    zone_sync: &DatabaseSyncSnapshot,
    rpz: &RpzHealthSnapshot,
    warnings: &[String],
) -> Value {
    let overall = if database == "ok" && listeners == "ok" {
        "ok"
    } else {
        "unavailable"
    };
    json!({
        "status": overall,
        "process": "ok",
        "database": database,
        "listeners": listeners,
        "listener_details": listener_details,
        "zone_sync": zone_sync,
        "rpz": rpz,
        "warnings": warnings,
    })
}

#[cfg(test)]
fn health_payload(warnings: &[String]) -> Value {
    health_payload_with_listeners(
        "ok",
        "ok",
        &[],
        &DatabaseSyncSnapshot {
            listener_connected: true,
            errored_zones: 0,
            catalog_source: "database",
            snapshot_confirmed_at_unix_ms: None,
        },
        &RpzHealthSnapshot::default(),
        warnings,
    )
}

#[cfg(test)]
mod tests {
    use super::{health_payload, health_payload_with_listeners, readiness};
    use crate::auth::database::{DatabaseSyncHealth, DatabaseSyncSnapshot};
    use crate::runtime::{ComponentHealth, RpzHealthSnapshot};
    use axum::http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    #[test]
    fn health_payload_persistently_surfaces_explicit_open_recursion() {
        let warnings = vec![
            "Recursive DNS is open to all IPv4 sources".to_string(),
            "Recursive DNS is open to all IPv6 sources".to_string(),
        ];
        let first = health_payload(&warnings);
        let second = health_payload(&warnings);
        assert_eq!(first["status"], "ok");
        assert_eq!(first["listeners"], "ok");
        assert_eq!(first["warnings"], second["warnings"]);
        assert_eq!(first["warnings"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn health_payload_reports_no_warnings_for_restricted_recursion() {
        let payload = health_payload(&[]);
        assert_eq!(payload["status"], "ok");
        assert_eq!(payload["listeners"], "ok");
        assert_eq!(payload["warnings"], serde_json::json!([]));
    }

    #[test]
    fn health_payload_degrades_when_listeners_are_unavailable() {
        let health = ComponentHealth::new();
        let id = health.register_listener(
            "udp",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)),
        );
        health.mark_failed(id, "bind lost");
        let payload = health_payload_with_listeners(
            "ok",
            health.listeners_status(),
            &health.listener_snapshots(),
            &DatabaseSyncSnapshot {
                listener_connected: true,
                errored_zones: 0,
                catalog_source: "database",
                snapshot_confirmed_at_unix_ms: None,
            },
            &RpzHealthSnapshot::default(),
            &[],
        );
        assert_eq!(payload["status"], "unavailable");
        assert_eq!(payload["process"], "ok");
        assert_eq!(payload["database"], "ok");
        assert_eq!(payload["listeners"], "unavailable");
        assert_eq!(payload["listener_details"][0]["transport"], "udp");
        assert_eq!(payload["listener_details"][0]["state"], "unavailable");
    }

    #[tokio::test]
    async fn database_outage_is_reported_separately_from_process_readiness_without_secrets() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy("postgres://health-user:health-secret-pw@127.0.0.1:1/health-db")
            .unwrap();
        let component_health = ComponentHealth::new();
        let udp_id = component_health.register_listener(
            "udp",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)),
        );
        component_health.mark_ready(udp_id);
        let db_sync_health = DatabaseSyncHealth::new();
        let warnings = vec!["Recursive DNS is open to all IPv4 sources".to_string()];

        let response = readiness(&pool, &component_health, &db_sync_health, &warnings).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        for secret in [
            "health-secret-pw",
            "health-user",
            "health-db",
            "127.0.0.1:1",
        ] {
            assert!(!text.contains(secret), "health body leaks {secret}: {text}");
        }
        let payload: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(payload["status"], "unavailable");
        assert_eq!(payload["process"], "ok");
        assert_eq!(payload["database"], "unavailable");
        assert_eq!(payload["listeners"], "ok");
        assert_eq!(payload["rpz"]["status"], "ok");
        assert_eq!(payload["warnings"], serde_json::json!(warnings));
    }

    #[test]
    fn health_payload_surfaces_rpz_reload_failure_without_dropping_lkg_readiness() {
        let component_health = ComponentHealth::new();
        component_health.record_rpz_reload_ok();
        component_health.record_rpz_reload_error("policy.rpz: syntax error on line 4");
        let rpz = component_health.rpz_snapshot();
        let payload = health_payload_with_listeners(
            "ok",
            "ok",
            &[],
            &DatabaseSyncSnapshot {
                listener_connected: true,
                errored_zones: 0,
                catalog_source: "database",
                snapshot_confirmed_at_unix_ms: None,
            },
            &rpz,
            &[],
        );
        assert_eq!(payload["status"], "ok");
        assert_eq!(payload["rpz"]["status"], "degraded");
        assert_eq!(
            payload["rpz"]["last_reload_error"],
            "policy.rpz: syntax error on line 4"
        );
        assert!(
            payload["rpz"]["last_reload_ok_at_unix_ms"]
                .as_u64()
                .is_some()
        );
        assert!(
            payload["rpz"]["last_reload_error_at_unix_ms"]
                .as_u64()
                .is_some()
        );
    }
}
