//! The sample Compose stack must not publish a port beyond loopback.
//!
//! Behind Docker's NAT every client reaches rDNS from the Compose network
//! gateway, which the sample recursion ACL (deploy/rdns.toml) allows so the
//! host can resolve. The ACL therefore cannot tell a LAN or VPN client from
//! the host, and a port published on all interfaces is an open resolver for
//! every network that reaches the machine (REC-009).

const COMPOSE: &str = include_str!("../docker-compose.yml");
const COMPOSE_HTTPS: &str = include_str!("../docker-compose.https.yml");
const DEPLOY_RDNS_TOML: &str = include_str!("../deploy/rdns.toml");
const DOCKERFILE: &str = include_str!("../Dockerfile");
const UI_DOCKERFILE: &str = include_str!("../ui/Dockerfile");
const UI_NGINX_CONF: &str = include_str!("../ui/nginx.conf");

#[derive(Debug, Default)]
struct ServiceConfig {
    name: String,
    image: Option<String>,
    cap_drop: Vec<String>,
    security_opt: Vec<String>,
    read_only: Option<bool>,
    mem_limit: Option<String>,
    pids_limit: Option<String>,
}

fn parse_services(compose: &str) -> Vec<ServiceConfig> {
    let mut services = Vec::new();
    let mut current_service: Option<ServiceConfig> = None;
    let mut in_services = false;
    let mut current_list: Option<&'static str> = None;

    for line in compose.lines() {
        let line_without_comment = if let Some(idx) = line.find('#') {
            &line[..idx]
        } else {
            line
        };
        let trimmed = line_without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if indent == 0 {
            if trimmed == "services:" {
                in_services = true;
                continue;
            } else {
                in_services = false;
                if let Some(s) = current_service.take() {
                    services.push(s);
                }
                continue;
            }
        }

        if !in_services {
            continue;
        }

        if indent == 2 && trimmed.ends_with(':') {
            if let Some(s) = current_service.take() {
                services.push(s);
            }
            let name = trimmed.trim_end_matches(':').to_string();
            current_service = Some(ServiceConfig {
                name,
                ..Default::default()
            });
            current_list = None;
            continue;
        }

        if let Some(ref mut s) = current_service
            && indent >= 4
        {
            if let Some(stripped) = trimmed.strip_prefix("- ") {
                let item = stripped
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                match current_list {
                    Some("cap_drop") => s.cap_drop.push(item),
                    Some("security_opt") => s.security_opt.push(item),
                    _ => {}
                }
                continue;
            }
            current_list = None;
            if trimmed == "cap_drop:" || trimmed.starts_with("cap_drop: ") {
                if trimmed.contains('[') && trimmed.contains(']') {
                    let inner = trimmed
                        .split('[')
                        .nth(1)
                        .and_then(|s| s.split(']').next())
                        .unwrap_or("");
                    for item in inner.split(',') {
                        let item = item.trim().trim_matches('"').trim_matches('\'');
                        if !item.is_empty() {
                            s.cap_drop.push(item.to_string());
                        }
                    }
                } else {
                    current_list = Some("cap_drop");
                }
            } else if trimmed == "security_opt:" || trimmed.starts_with("security_opt: ") {
                if trimmed.contains('[') && trimmed.contains(']') {
                    let inner = trimmed
                        .split('[')
                        .nth(1)
                        .and_then(|s| s.split(']').next())
                        .unwrap_or("");
                    for item in inner.split(',') {
                        let item = item.trim().trim_matches('"').trim_matches('\'');
                        if !item.is_empty() {
                            s.security_opt.push(item.to_string());
                        }
                    }
                } else {
                    current_list = Some("security_opt");
                }
            } else if let Some(stripped) = trimmed.strip_prefix("image:") {
                let val = stripped.trim().trim_matches('"').trim_matches('\'');
                s.image = Some(val.to_string());
            } else if let Some(stripped) = trimmed.strip_prefix("read_only:") {
                let val = stripped.trim();
                s.read_only = Some(val == "true");
            } else if let Some(stripped) = trimmed.strip_prefix("mem_limit:") {
                let val = stripped.trim().trim_matches('"').trim_matches('\'');
                s.mem_limit = Some(val.to_string());
            } else if let Some(stripped) = trimmed.strip_prefix("pids_limit:") {
                let val = stripped.trim().trim_matches('"').trim_matches('\'');
                s.pids_limit = Some(val.to_string());
            }
        }
    }
    if let Some(s) = current_service.take() {
        services.push(s);
    }
    services
}

/// Every entry of every `ports:` list, as written.
fn published_ports(compose: &str) -> Vec<String> {
    let mut ports = Vec::new();
    let mut list_indent: Option<usize> = None;
    for line in compose.lines() {
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        if let Some(base) = list_indent {
            if indent > base && text.starts_with("- ") {
                ports.push(
                    text[2..]
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_string(),
                );
                continue;
            }
            list_indent = None;
        }
        if text == "ports:" || text.starts_with("ports: ") {
            assert_eq!(text, "ports:", "ports must be a block list: {line}");
            list_indent = Some(indent);
        }
    }
    ports
}

#[test]
fn compose_publishes_every_port_on_loopback_only() {
    let ports = published_ports(COMPOSE);
    assert!(
        ports.iter().any(|port| port.ends_with(":53/udp")),
        "the sample stack publishes DNS: {ports:?}"
    );
    for port in &ports {
        assert!(
            port.starts_with("127.0.0.1:") || port.starts_with("[::1]:"),
            "docker-compose.yml publishes {port} beyond loopback"
        );
    }
}

#[test]
fn the_port_reader_sees_every_form_of_a_published_port() {
    let sample = "services:\n  a:\n    ports:\n      - \"53:53/udp\"\n      - '127.0.0.1:8081:80'\n    expose:\n      - \"8080\"\n  b:\n    ports:\n      - 9153:9153\n";
    assert_eq!(
        published_ports(sample),
        ["53:53/udp", "127.0.0.1:8081:80", "9153:9153"]
    );
}

fn parse_mem_limit_default_bytes(val: &str) -> u64 {
    let raw = if let Some(idx) = val.find(":-") {
        let after = &val[idx + 2..];
        after.trim_end_matches('}')
    } else {
        val
    };
    let raw = raw.trim();
    if let Some(num) = raw.strip_suffix(['g', 'G']) {
        num.parse::<u64>().expect("parse g") * 1024 * 1024 * 1024
    } else if let Some(num) = raw.strip_suffix(['m', 'M']) {
        num.parse::<u64>().expect("parse m") * 1024 * 1024
    } else if let Some(num) = raw.strip_suffix(['k', 'K']) {
        num.parse::<u64>().expect("parse k") * 1024
    } else {
        raw.parse::<u64>().expect("parse raw bytes")
    }
}

fn parse_cache_max_bytes(toml: &str) -> u64 {
    for line in toml.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(stripped) = line.strip_prefix("max_bytes") {
            let val = stripped.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            let val = val.trim();
            if let Ok(bytes) = val.parse::<u64>() {
                return bytes;
            }
        }
    }
    panic!("max_bytes not found in deploy/rdns.toml");
}

fn assert_services_are_hardened(services: &[ServiceConfig]) {
    for s in services {
        assert!(
            s.cap_drop.iter().any(|c| c == "ALL"),
            "service {} must drop ALL capabilities (cap_drop: [ALL]), found {:?}",
            s.name,
            s.cap_drop
        );
        assert!(
            s.security_opt
                .iter()
                .any(|opt| opt == "no-new-privileges:true"),
            "service {} must set security_opt: [\"no-new-privileges:true\"], found {:?}",
            s.name,
            s.security_opt
        );
        assert_eq!(
            s.read_only,
            Some(true),
            "service {} must have read_only: true",
            s.name
        );
        assert!(
            s.mem_limit.is_some(),
            "service {} must specify mem_limit",
            s.name
        );
        assert!(
            s.pids_limit.is_some(),
            "service {} must specify pids_limit",
            s.name
        );
        if let Some(ref image) = s.image {
            assert!(
                image.contains("@sha256:"),
                "service {} image {image} must be pinned by digest (@sha256:)",
                s.name
            );
        }
    }
}

/// The HTTPS override adds one hardened service, and publishes only port 443,
/// on loopback unless the operator chooses an address.
#[test]
fn https_override_is_hardened_and_publishes_only_https() {
    let services = parse_services(COMPOSE_HTTPS);
    assert_eq!(services.len(), 1, "{services:?}");
    assert!(
        services[0].image.is_some(),
        "the proxy image must be pinned"
    );
    assert_services_are_hardened(&services);
    assert_eq!(
        published_ports(COMPOSE_HTTPS),
        ["${RDNS_UI_BIND:-127.0.0.1}:443:443/tcp"]
    );
    assert!(
        COMPOSE_HTTPS.contains("${RDNS_UI_HOST:?"),
        "the override must refuse to start without a host name"
    );
}

#[test]
fn t3_compose_and_builds_are_hardened() {
    let services = parse_services(COMPOSE);
    assert!(
        services.len() >= 3,
        "expected at least 3 services in docker-compose.yml, found {}",
        services.len()
    );

    assert_services_are_hardened(&services);

    // Dockerfile uses `cargo build --locked`
    assert!(
        DOCKERFILE.contains("cargo build --release --locked")
            || DOCKERFILE.contains("cargo build --locked"),
        "Dockerfile must build with --locked"
    );

    // ui/Dockerfile sets a non-root USER and does not listen on port 80
    assert!(
        UI_DOCKERFILE.lines().any(|line| {
            let t = line.trim();
            t.starts_with("USER ") && t != "USER root" && t != "USER 0"
        }),
        "ui/Dockerfile must set a non-root USER"
    );
    assert!(
        !UI_DOCKERFILE.lines().any(|line| line.trim() == "EXPOSE 80"),
        "ui/Dockerfile must not expose port 80"
    );
    assert!(
        !UI_NGINX_CONF.contains("listen 80;"),
        "ui/nginx.conf must not listen on port 80"
    );

    // rdns mem_limit default must be at least twice cache.max_bytes
    let cache_max_bytes = parse_cache_max_bytes(DEPLOY_RDNS_TOML);
    let rdns = services
        .iter()
        .find(|s| s.name == "rdns")
        .expect("rdns service in compose");
    let rdns_mem = rdns
        .mem_limit
        .as_deref()
        .expect("rdns mem_limit must be set");
    let rdns_mem_bytes = parse_mem_limit_default_bytes(rdns_mem);
    assert!(
        rdns_mem_bytes >= 2 * cache_max_bytes,
        "rdns default mem_limit ({rdns_mem_bytes} bytes from {rdns_mem}) must be at least twice cache.max_bytes ({cache_max_bytes} bytes)"
    );
}

#[test]
fn t5_database_roles_and_compose_privileges() {
    // 1. Only db-init and postgres see POSTGRES_PASSWORD
    let mut current_service = String::new();
    let mut service_lines: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();

    for line in COMPOSE.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 2 && trimmed.ends_with(':') {
            current_service = trimmed.trim_end_matches(':').to_string();
            continue;
        }
        if !current_service.is_empty() && indent >= 4 {
            service_lines
                .entry(current_service.clone())
                .or_default()
                .push(trimmed.to_string());
        }
    }

    for (svc, lines) in &service_lines {
        let has_postgres_password = lines.iter().any(|l| l.contains("POSTGRES_PASSWORD"));
        if svc == "db-init" || svc == "postgres" {
            assert!(
                has_postgres_password,
                "service {svc} must have POSTGRES_PASSWORD"
            );
        } else {
            assert!(
                !has_postgres_password,
                "service {svc} must not see POSTGRES_PASSWORD, but found in lines: {lines:?}"
            );
        }
    }

    // 2. rdns uses a URL with rdns_app role
    let rdns_lines = service_lines.get("rdns").expect("rdns service exists");
    let rdns_db_url_line = rdns_lines
        .iter()
        .find(|l| l.contains("RDNS_DATABASE_URL"))
        .expect("rdns service must define RDNS_DATABASE_URL");
    assert!(
        rdns_db_url_line.contains("postgres://rdns_app:"),
        "rdns must connect using the rdns_app role, found: {rdns_db_url_line}"
    );

    // 3. Dependency chain: rdns -> rdns-migrate -> db-init
    let rdns_text = rdns_lines.join("\n");
    assert!(
        rdns_text.contains("rdns-migrate:")
            && rdns_text.contains("condition: service_completed_successfully"),
        "rdns must depend on rdns-migrate with condition service_completed_successfully"
    );

    let migrate_lines = service_lines
        .get("rdns-migrate")
        .expect("rdns-migrate service exists");
    let migrate_text = migrate_lines.join("\n");
    assert!(
        migrate_text.contains("db-init:")
            && migrate_text.contains("condition: service_completed_successfully"),
        "rdns-migrate must depend on db-init with condition service_completed_successfully"
    );

    // 4. Variables use ${VAR:?...} form
    assert!(
        COMPOSE.contains("${RDNS_APP_PASSWORD:?"),
        "RDNS_APP_PASSWORD must use mandatory syntax ${{RDNS_APP_PASSWORD:?...}}"
    );
    assert!(
        COMPOSE.contains("${RDNS_MIGRATE_PASSWORD:?"),
        "RDNS_MIGRATE_PASSWORD must use mandatory syntax ${{RDNS_MIGRATE_PASSWORD:?...}}"
    );
}

const HELM_DEPLOYMENT: &str = include_str!("../deploy/helm/rdns/templates/deployment.yaml");
const HELM_MIGRATE_JOB: &str = include_str!("../deploy/helm/rdns/templates/migrate-job.yaml");
const HELM_VALUES: &str = include_str!("../deploy/helm/rdns/values.yaml");

/// The server never migrates, so the chart must run `rdns --migrate-only` as a
/// hook before install and upgrade, from a Secret the server pods never mount,
/// in a pod that no Service, NetworkPolicy or PodDisruptionBudget selects.
#[test]
fn helm_migration_job_runs_before_the_server_and_keeps_its_secret_apart() {
    for needle in [
        "kind: Job",
        "helm.sh/hook: pre-install,pre-upgrade",
        "- \"--migrate-only\"",
        "name: RDNS_MIGRATE_DATABASE_URL",
        "key: RDNS_MIGRATE_DATABASE_URL",
        ".Values.migrations.existingSecret",
        "automountServiceAccountToken: false",
        "restartPolicy: Never",
        "app.kubernetes.io/name: {{ include \"rdns.name\" . }}-migrate",
    ] {
        assert!(
            HELM_MIGRATE_JOB.contains(needle),
            "migrate-job.yaml must contain `{needle}`"
        );
    }
    // The pod template must not carry the server's selector labels.
    assert!(
        !HELM_MIGRATE_JOB.contains("rdns.selectorLabels"),
        "the migration pod must not use the server's selector labels"
    );
    // Only the Job sees the schema owner's credential.
    for needle in ["RDNS_MIGRATE", "migrations.existingSecret"] {
        assert!(
            !HELM_DEPLOYMENT.contains(needle),
            "deployment.yaml must not reference `{needle}`"
        );
    }
    assert!(
        HELM_VALUES.contains(
            "migrations:\n  enabled: true\n  existingSecret: \"rdns-migrate-credentials\""
        ),
        "values.yaml must enable the migration Job with its own Secret by default"
    );
}
