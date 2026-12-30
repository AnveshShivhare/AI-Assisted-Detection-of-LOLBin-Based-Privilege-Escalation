#!/usr/bin/env bash
# Runs a single-node Wazuh 4.14 (indexer, manager and dashboard) in rootless podman on this host,
# as systemd user services that start at boot. The manager reads data/siem_alerts.json itself,
# read-only, so no Wazuh agent is needed. Only the Wazuh dashboard is published, on 127.0.0.1.
#
# Usage, as your own user (not sudo):
#   bash deploy/install_wazuh.sh              install or update, and start
#   bash deploy/install_wazuh.sh --check      are alerts reaching Wazuh, and do the rules fire?
#   bash deploy/install_wazuh.sh --dashboard  load Priv-Esc Monitor (after the first alert)
#   bash deploy/install_wazuh.sh --uninstall  stop and remove the services; keep Wazuh's data
#   bash deploy/install_wazuh.sh --purge      also delete Wazuh's data, certificates and passwords
#   bash deploy/install_wazuh.sh --print      show the units, change nothing
#
# LOTL_WAZUH_PORT sets the dashboard port (default 5601), LOTL_WAZUH_HEAP the indexer's Java heap
# (default 512m). Adapted from wazuh-docker v4.14.12, single-node (GPLv2).
set -euo pipefail

VERSION=4.14.12
REGISTRY=docker.io/wazuh
NAME=lotl-wazuh
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RULES=$REPO/siem_integration/wazuh/local_rules.xml
SAVED_OBJECTS=$REPO/siem_integration/wazuh/priv_esc_monitor.ndjson
TEMPLATE=$REPO/siem_integration/wazuh/lotl_alerts_template.json
ALERTS=$REPO/data/siem_alerts.json
STATE=${XDG_DATA_HOME:-$HOME/.local/share}/$NAME
UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd
PORT=${LOTL_WAZUH_PORT:-5601}
HEAP=${LOTL_WAZUH_HEAP:-512m}
DASHBOARD=https://127.0.0.1:$PORT
SERVICES=("$NAME-indexer" "$NAME-manager" "$NAME-dashboard")
VOLUMES=(indexer-data dashboard-config dashboard-custom api-configuration etc logs queue
  var-multigroups integrations active-response agentless wodles filebeat-etc filebeat-var)

fail() { echo "$*" >&2; exit 1; }

mode=install
case ${1:-} in
  '') ;;
  --check | --dashboard | --uninstall | --purge | --print) mode=${1#--} ;;
  *) fail "Unknown option '$1'. See the top of this script." ;;
esac
((EUID != 0)) || fail "Run this as your own user, not with sudo: Wazuh runs in rootless podman."
[[ $STATE != *' '* ]] || fail "The path $STATE contains a space, which the certificates cannot hold."
[[ $PORT =~ ^[0-9]+$ ]] && ((PORT >= 1024)) || fail "LOTL_WAZUH_PORT must be 1024 or more."
[[ $HEAP =~ ^[0-9]+[mg]$ ]] || fail "LOTL_WAZUH_HEAP must look like 512m or 1g."

# ---- The units ----

network_unit() {
  cat <<EOF
[Unit]
Description=Private network for the LotL detector's Wazuh

[Network]
NetworkName=$NAME
EOF
}

# The settings every container shares. $1 is the short name, $2 its memory limit.
container_head() {
  cat <<EOF
[Container]
Image=$REGISTRY/wazuh-$1:$VERSION
ContainerName=$NAME-$1
HostName=wazuh.$1
Network=$NAME.network
NetworkAlias=wazuh.$1
PodmanArgs=--memory=$2
EOF
}

service_tail() {
  cat <<EOF

[Service]
Restart=always
RestartSec=10
TimeoutStartSec=300

[Install]
WantedBy=default.target
EOF
}

indexer_unit() {
  local certs=/usr/share/wazuh-indexer/config/certs
  cat <<EOF
[Unit]
Description=Wazuh indexer for the LotL detector
EOF
  container_head indexer 1536m
  cat <<EOF
Environment="OPENSEARCH_JAVA_OPTS=-Xms$HEAP -Xmx$HEAP"
Ulimit=nofile=65536:65536
Volume=$NAME-indexer-data:/var/lib/wazuh-indexer
Volume=$STATE/certs/root-ca.pem:$certs/root-ca.pem:ro,z
Volume=$STATE/certs/wazuh.indexer.pem:$certs/wazuh.indexer.pem:ro,z
Volume=$STATE/certs/wazuh.indexer-key.pem:$certs/wazuh.indexer.key:ro,z
Volume=$STATE/certs/admin.pem:$certs/admin.pem:ro,z
Volume=$STATE/certs/admin-key.pem:$certs/admin-key.pem:ro,z
Volume=$STATE/config/opensearch.yml:/usr/share/wazuh-indexer/config/opensearch.yml:ro,z
Volume=$STATE/config/internal_users.yml:/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml:ro,z
EOF
  service_tail
}

manager_unit() {
  cat <<EOF
[Unit]
Description=Wazuh manager for the LotL detector: reads data/siem_alerts.json
Wants=$NAME-indexer.service
After=$NAME-indexer.service
EOF
  container_head manager 1024m
  cat <<EOF
EnvironmentFile=$STATE/manager.env
Ulimit=nofile=524288:524288
Volume=$NAME-api-configuration:/var/ossec/api/configuration
Volume=$NAME-etc:/var/ossec/etc
Volume=$NAME-logs:/var/ossec/logs
Volume=$NAME-queue:/var/ossec/queue
Volume=$NAME-var-multigroups:/var/ossec/var/multigroups
Volume=$NAME-integrations:/var/ossec/integrations
Volume=$NAME-active-response:/var/ossec/active-response/bin
Volume=$NAME-agentless:/var/ossec/agentless
Volume=$NAME-wodles:/var/ossec/wodles
Volume=$NAME-filebeat-etc:/etc/filebeat
Volume=$NAME-filebeat-var:/var/lib/filebeat
Volume=$STATE/certs/root-ca.pem:/etc/ssl/root-ca.pem:ro,z
Volume=$STATE/certs/wazuh.manager.pem:/etc/ssl/filebeat.pem:ro,z
Volume=$STATE/certs/wazuh.manager-key.pem:/etc/ssl/filebeat.key:ro,z
Volume=$STATE/config/ossec.conf:/wazuh-config-mount/etc/ossec.conf:ro,z
Volume=$RULES:/wazuh-config-mount/etc/rules/lotl_rules.xml:ro,z
Volume=$STATE/config/start.sh:/entrypoint-scripts/lotl-start.sh:ro,z
# The detector's alerts, read-only. Wazuh cannot change or delete them.
Volume=$ALERTS:/var/lotl/siem_alerts.json:ro,z
EOF
  service_tail
}

dashboard_unit() {
  local certs=/usr/share/wazuh-dashboard/certs
  cat <<EOF
[Unit]
Description=Wazuh dashboard for the LotL detector, on $DASHBOARD
Requires=$NAME-indexer.service
After=$NAME-indexer.service $NAME-manager.service
EOF
  container_head dashboard 1024m
  cat <<EOF
EnvironmentFile=$STATE/dashboard.env
# This machine only. The detector's own dashboard has no login, and this one's links lead there.
PublishPort=127.0.0.1:$PORT:5601
Volume=$NAME-dashboard-config:/usr/share/wazuh-dashboard/data/wazuh/config
Volume=$NAME-dashboard-custom:/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom
Volume=$STATE/certs/root-ca.pem:$certs/root-ca.pem:ro,z
Volume=$STATE/certs/wazuh.dashboard.pem:$certs/wazuh-dashboard.pem:ro,z
Volume=$STATE/certs/wazuh.dashboard-key.pem:$certs/wazuh-dashboard-key.pem:ro,z
Volume=$STATE/config/opensearch_dashboards.yml:/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml:ro,z
Volume=$STATE/config/wazuh.yml:/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml:ro,z
EOF
  service_tail
}

if [[ $mode == print ]]; then
  for unit in network indexer manager dashboard; do
    echo "# ---- $unit"
    "${unit}_unit"
  done
  exit 0
fi

# ---- Talking to the running dashboard. The password goes to curl on stdin, never in argv. ----

load_secrets() {
  [[ -f $STATE/secrets.env ]] || fail "Wazuh is not installed yet. Run: bash deploy/install_wazuh.sh"
  # shellcheck source=/dev/null
  source "$STATE/secrets.env"
}

# api METHOD PATH [curl options...]: sets BODY, and CODE to the HTTP status (000 for no answer).
# It sets them in this shell, so call it directly, not inside $(...).
api() {
  local method=$1 path=$2 out
  shift 2
  out=$(printf 'user = "admin:%s"\n' "$ADMIN_PASSWORD" |
    curl -s -K - --cacert "$STATE/certs/root-ca.pem" -X "$method" -H 'osd-xsrf: true' \
      -w '\n%{http_code}' "$@" "$DASHBOARD$path") || out=$'\n000'
  CODE=${out##*$'\n'}
  BODY=${out%$'\n'*}
}

wait_for_dashboard() {
  local i
  for ((i = 0; i < 90; i++)); do
    api GET /api/status
    [[ $CODE == 200 ]] && return 0
    sleep 5
  done
  return 1
}

# Sets COUNT to the number of LotL alerts in the index, or -1 when the dashboard does not answer.
count_lotl_alerts() {
  COUNT=-1
  api POST '/api/console/proxy?path=wazuh-alerts-*/_count&method=POST' \
    -H 'Content-Type: application/json' -d '{"query":{"term":{"rule.groups":"lolbin_privesc"}}}'
  [[ $CODE == 200 ]] || return 0
  COUNT=$(node -e 'console.log(JSON.parse(process.argv[1]).count ?? -1)' "$BODY")
}

load_dashboard() {
  local pattern exists merged
  # The Wazuh app makes this index pattern when someone first opens it; until then, make it here.
  api GET '/api/saved_objects/index-pattern/wazuh-alerts-*'
  pattern=$BODY exists=$CODE
  api GET '/api/index_patterns/_fields_for_wildcard?pattern=wazuh-alerts-*&meta_fields=_source&meta_fields=_id&meta_fields=_type&meta_fields=_index&meta_fields=_score'
  [[ $CODE == 200 ]] || fail "The Wazuh dashboard did not list the alert fields ($CODE)."
  # Refreshes the field list, as the "refresh" button does, and makes the alert links clickable.
  merged=$(node -e '
    const [pattern, fields, exists] = process.argv.slice(1);
    const old = exists === "200" ? JSON.parse(pattern).attributes : { title: "wazuh-alerts-*", timeFieldName: "timestamp" };
    const formats = JSON.parse(old.fieldFormatMap || "{}");
    formats["data.console_url"] = { id: "url" };
    const attributes = { ...old, fields: JSON.stringify(JSON.parse(fields).fields), fieldFormatMap: JSON.stringify(formats) };
    console.log(JSON.stringify({ attributes }));
  ' "$pattern" "$BODY" "$exists")
  if [[ $exists == 200 ]]; then
    api PUT '/api/saved_objects/index-pattern/wazuh-alerts-*' -H 'Content-Type: application/json' -d "$merged"
  else
    api POST '/api/saved_objects/index-pattern/wazuh-alerts-*' -H 'Content-Type: application/json' -d "$merged"
  fi
  [[ $CODE == 200 ]] || fail "Could not save the wazuh-alerts-* index pattern ($CODE): $BODY"
  api POST '/api/saved_objects/_import?overwrite=true' -F "file=@$SAVED_OBJECTS"
  [[ $CODE == 200 && $BODY == *'"success":true'* ]] || fail "The dashboard import failed ($CODE): $BODY"
  echo "Priv-Esc Monitor is loaded: $DASHBOARD (menu > Dashboards > Priv-Esc Monitor)."
}

# ---- Modes that need no install step ----

if [[ $mode == uninstall || $mode == purge ]]; then
  for service in "${SERVICES[@]}" "$NAME-network"; do systemctl --user stop "$service.service" 2>/dev/null || :; done
  rm -f "$UNITS/$NAME.network"
  for service in "${SERVICES[@]}"; do rm -f "$UNITS/$service.container"; done
  systemctl --user daemon-reload
  podman network rm "$NAME" >/dev/null 2>&1 || :
  if [[ $mode == purge ]]; then
    for volume in "${VOLUMES[@]}"; do podman volume rm "$NAME-$volume" >/dev/null 2>&1 || :; done
    rm -rf "$STATE"
    echo "Removed Wazuh, its data, certificates and passwords. The images stay; remove them with podman rmi."
  else
    echo "Removed the Wazuh services. Its data stays, so a new install keeps the alerts and passwords."
  fi
  exit 0
fi

if [[ $mode == check ]]; then
  load_secrets
  for service in "${SERVICES[@]}"; do
    printf '%-24s %s\n' "$service" "$(systemctl --user is-active "$service.service" || :)"
  done
  if [[ -s $ALERTS ]]; then
    result=$(tail -n 1 "$ALERTS" | podman exec -i "$NAME-manager" /var/ossec/bin/wazuh-logtest 2>&1 || :)
    rule=$(grep -oE "id: '10050[12]'" <<<"$result" | tail -n 1 || :)
    if [[ -n $rule ]]; then echo "Rules:                   the last alert matches rule ${rule#id: }"; else
      echo "Rules:                   the last alert matched no LotL rule. wazuh-logtest said:"
      echo "$result" | tail -n 15
    fi
  else
    echo "Rules:                   no alert in $ALERTS yet to test them with"
  fi
  count_lotl_alerts
  if ((COUNT >= 0)); then echo "Indexed LotL alerts:     $COUNT"; else
    echo "Indexed LotL alerts:     the dashboard did not answer at $DASHBOARD"
  fi
  exit 0
fi

if [[ $mode == dashboard ]]; then
  load_secrets
  wait_for_dashboard || fail "The Wazuh dashboard does not answer at $DASHBOARD."
  count_lotl_alerts
  ((COUNT > 0)) ||
    fail "No LotL alert has reached Wazuh yet, so it does not know their fields. Run a command on the VM, then try again."
  load_dashboard
  exit 0
fi

# ---- Install ----

command -v podman >/dev/null || fail "podman is not installed."
command -v openssl >/dev/null || fail "openssl is not installed."
command -v node >/dev/null || fail "Node.js is not on PATH."
[[ -x /usr/libexec/podman/quadlet || -x /usr/lib/podman/quadlet ]] || fail "This podman has no Quadlet support (podman 4.4 or newer)."
(($(sysctl -n vm.max_map_count) >= 262144)) ||
  fail "The indexer needs vm.max_map_count of 262144 or more: sudo sysctl -w vm.max_map_count=262144"
[[ -f $RULES && -f $SAVED_OBJECTS && -f $TEMPLATE ]] || fail "siem_integration/wazuh/ is incomplete."

for image in indexer manager dashboard; do
  podman image exists "$REGISTRY/wazuh-$image:$VERSION" || {
    echo "Downloading wazuh-$image $VERSION..."
    podman pull -q "$REGISTRY/wazuh-$image:$VERSION" >/dev/null
  }
done

install -d -m 0700 "$STATE" "$STATE/certs" "$STATE/config"
# The file is mounted into the manager, so it must exist before the manager starts.
mkdir -p "$(dirname "$ALERTS")"
[[ -e $ALERTS ]] || : >"$ALERTS"

# Passwords: made once, kept across reinstalls, never printed. The indexer stores them at its
# first start, so changing them later needs securityadmin; --purge and a new install is simpler.
secret() { printf 'Lw%s.9Z' "$(od -An -tx1 -N18 /dev/urandom | tr -d ' \n')"; }
if [[ ! -f $STATE/secrets.env ]]; then
  (umask 077 && printf 'ADMIN_PASSWORD=%s\nKIBANASERVER_PASSWORD=%s\nAPI_PASSWORD=%s\n' \
    "$(secret)" "$(secret)" "$(secret)" >"$STATE/secrets.env")
  echo "Made new Wazuh passwords in $STATE/secrets.env."
fi
load_secrets

# Certificates, with the subjects that wazuh-docker's opensearch.yml expects.
if [[ ! -f $STATE/certs/root-ca.pem ]]; then
  (
    cd "$STATE/certs"
    umask 077
    subject='/C=US/L=California/O=Wazuh/OU=Wazuh'
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout root-ca.key -out root-ca.pem \
      -subj "$subject/CN=root-ca" -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    for name in admin wazuh.indexer wazuh.manager wazuh.dashboard; do
      san="DNS:$name"
      [[ $name != wazuh.dashboard ]] || san+=",DNS:localhost,IP:127.0.0.1"
      openssl req -newkey rsa:2048 -nodes -keyout "$name-key.pem" -subj "$subject/CN=$name" 2>/dev/null |
        openssl x509 -req -CA root-ca.pem -CAkey root-ca.key -days 3650 -out "$name.pem" 2>/dev/null \
          -extfile <(printf '%s\n' basicConstraints=CA:FALSE keyUsage=critical,digitalSignature,keyEncipherment \
            extendedKeyUsage=serverAuth,clientAuth "subjectAltName=$san" subjectKeyIdentifier=hash authorityKeyIdentifier=keyid)
    done
    rm -f root-ca.key
  )
  echo "Made new certificates in $STATE/certs."
fi
# The containers read these as another user. The folder above stays private to you.
chmod 0644 "$STATE"/certs/*.pem

# Bcrypt hashes for the indexer's users, made by the indexer's own tool. The passwords reach it
# through the environment, not the command line.
bcrypt_hash() {
  PASSWORD=$1 podman run --rm -e PASSWORD --entrypoint /bin/bash "$REGISTRY/wazuh-indexer:$VERSION" \
    -c 'OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env PASSWORD' |
    grep -E '^\$2[aby]\$' | tail -n 1
}
admin_hash=$(bcrypt_hash "$ADMIN_PASSWORD")
kibanaserver_hash=$(bcrypt_hash "$KIBANASERVER_PASSWORD")
[[ -n $admin_hash && -n $kibanaserver_hash ]] || fail "The indexer's hash tool gave no hash."

(
  umask 077
  cd "$STATE/config"
  # Only these two users: the demo users that ship with Wazuh have published passwords.
  cat >internal_users.yml <<EOF
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$admin_hash"
  reserved: true
  backend_roles:
  - "admin"
  description: "Administrator"

kibanaserver:
  hash: "$kibanaserver_hash"
  reserved: true
  description: "The Wazuh dashboard's own connection"
EOF

  cat >opensearch.yml <<'EOF'
network.host: "0.0.0.0"
node.name: "wazuh.indexer"
cluster.name: "wazuh-cluster"
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
compatibility.override_main_response_version: true
plugins.security.ssl.http.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.pem
plugins.security.ssl.http.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.key
plugins.security.ssl.http.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/root-ca.pem
plugins.security.ssl.transport.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.pem
plugins.security.ssl.transport.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.key
plugins.security.ssl.transport.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/root-ca.pem
plugins.security.ssl.http.enabled: true
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.transport.resolve_hostname: false
plugins.security.ssl.http.enabled_ciphers:
  - "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
  - "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
  - "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
  - "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
plugins.security.ssl.http.enabled_protocols:
  - "TLSv1.2"
plugins.security.authcz.admin_dn:
- "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.check_snapshot_restore_write_privileges: true
plugins.security.enable_snapshot_restore_privilege: true
plugins.security.nodes_dn:
- "CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.restapi.roles_enabled:
- "all_access"
- "security_rest_api_access"
plugins.security.system_indices.enabled: true
plugins.security.system_indices.indices: [".opendistro-alerting-config", ".opendistro-alerting-alert*", ".opendistro-anomaly-results*", ".opendistro-anomaly-detector*", ".opendistro-anomaly-checkpoints", ".opendistro-anomaly-detection-state", ".opendistro-reports-*", ".opendistro-notifications-*", ".opendistro-notebooks", ".opensearch-observability", ".opendistro-asynchronous-search-response*", ".replication-metadata-store"]
plugins.security.allow_default_init_securityindex: true
cluster.routing.allocation.disk.threshold_enabled: false
EOF

  cat >opensearch_dashboards.yml <<'EOF'
server.host: 0.0.0.0
server.port: 5601
opensearch.hosts: https://wazuh.indexer:9200
opensearch.ssl.verificationMode: certificate
opensearch.requestHeadersWhitelist: ["securitytenant","Authorization"]
opensearch_security.multitenancy.enabled: false
opensearch_security.readonly_mode.roles: ["kibana_read_only"]
server.ssl.enabled: true
server.ssl.key: "/usr/share/wazuh-dashboard/certs/wazuh-dashboard-key.pem"
server.ssl.certificate: "/usr/share/wazuh-dashboard/certs/wazuh-dashboard.pem"
opensearch.ssl.certificateAuthorities: ["/usr/share/wazuh-dashboard/certs/root-ca.pem"]
uiSettings.overrides.defaultRoute: /app/wz-home
opensearch_security.cookie.ttl: 900000
opensearch_security.session.ttl: 900000
opensearch_security.session.keepalive: true
EOF

  # The dashboard's entrypoint adds its own host entry unless it finds this id, as wazuh-docker's does.
  cat >wazuh.yml <<EOF
hosts:
  - 1513629884013:
      url: "https://wazuh.manager"
      port: 55000
      username: wazuh-wui
      password: "$API_PASSWORD"
      run_as: true
EOF

  # The manager watches only the detector's alerts. Its own scans would only inspect the container.
  cat >ossec.conf <<'EOF'
<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
    <alerts_log>yes</alerts_log>
    <logall>no</logall>
    <logall_json>no</logall_json>
    <email_notification>no</email_notification>
    <agents_disconnection_time>10m</agents_disconnection_time>
    <agents_disconnection_alert_time>0</agents_disconnection_alert_time>
  </global>

  <alerts>
    <log_alert_level>3</log_alert_level>
    <email_alert_level>12</email_alert_level>
  </alerts>

  <logging>
    <log_format>plain</log_format>
  </logging>

  <remote>
    <connection>secure</connection>
    <port>1514</port>
    <protocol>tcp</protocol>
    <queue_size>131072</queue_size>
  </remote>

  <rootcheck>
    <disabled>yes</disabled>
  </rootcheck>

  <wodle name="cis-cat">
    <disabled>yes</disabled>
  </wodle>

  <wodle name="osquery">
    <disabled>yes</disabled>
  </wodle>

  <wodle name="syscollector">
    <disabled>yes</disabled>
  </wodle>

  <sca>
    <enabled>no</enabled>
  </sca>

  <vulnerability-detection>
    <enabled>no</enabled>
    <index-status>no</index-status>
  </vulnerability-detection>

  <indexer>
    <enabled>yes</enabled>
    <hosts>
      <host>https://wazuh.indexer:9200</host>
    </hosts>
    <ssl>
      <certificate_authorities>
        <ca>/etc/ssl/root-ca.pem</ca>
      </certificate_authorities>
      <certificate>/etc/ssl/filebeat.pem</certificate>
      <key>/etc/ssl/filebeat.key</key>
    </ssl>
  </indexer>

  <syscheck>
    <disabled>yes</disabled>
  </syscheck>

  <!-- The LotL detector's alerts, one JSON object per line. Lines written while Wazuh was
       stopped are read when it starts again. -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/lotl/siem_alerts.json</location>
    <only-future-events>no</only-future-events>
  </localfile>

  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <rule_exclude>0215-policy_rules.xml</rule_exclude>
    <list>etc/lists/audit-keys</list>
    <list>etc/lists/amazon/aws-eventnames</list>
    <list>etc/lists/security-eventchannel</list>
    <list>etc/lists/malicious-ioc/malicious-ip</list>
    <list>etc/lists/malicious-ioc/malicious-domains</list>
    <list>etc/lists/malicious-ioc/malware-hashes</list>
    <decoder_dir>etc/decoders</decoder_dir>
    <rule_dir>etc/rules</rule_dir>
  </ruleset>

  <rule_test>
    <enabled>yes</enabled>
    <threads>1</threads>
    <max_sessions>64</max_sessions>
    <session_timeout>15m</session_timeout>
  </rule_test>

  <auth>
    <disabled>yes</disabled>
  </auth>

  <cluster>
    <name>wazuh</name>
    <node_name>node01</node_name>
    <node_type>master</node_type>
    <key>LOTL_CLUSTER_KEY</key>
    <port>1516</port>
    <bind_addr>0.0.0.0</bind_addr>
    <nodes>
      <node>wazuh.manager</node>
    </nodes>
    <hidden>no</hidden>
    <disabled>yes</disabled>
  </cluster>
</ossec_config>
EOF
  sed -i "s/LOTL_CLUSTER_KEY/$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')/" ossec.conf

  # The manager runs this at every start, before Wazuh and filebeat. It carries the index template
  # from siem_integration/wazuh/, and the same mappings alone for indexes that already exist.
  {
    printf 'template=%q\n' "$(node -e 'console.log(JSON.stringify(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))))' "$TEMPLATE")"
    printf 'fields=%q\n' "$(node -e 'console.log(JSON.stringify(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).mappings))' "$TEMPLATE")"
  } >start.sh
  cat >>start.sh <<'EOF'

# 1. Wazuh starts a new file at its end. The first time, set the position to the start, so the
#    alerts written before Wazuh existed are read too. The hash is the SHA-1 of the bytes before
#    that position, here none. After that Wazuh keeps its own position, so nothing is read twice.
status=/var/ossec/queue/logcollector/file_status.json
file=/var/lotl/siem_alerts.json
if ! grep -qF "\"$file\"" "$status" 2>/dev/null; then
  mkdir -p "${status%/*}"
  printf '{"files":[{"path":"%s","hash":"da39a3ee5e6b4b0d3255bfef95601890afd80709","offset":"0"}]}\n' "$file" >"$status"
  chown root:wazuh "$status"
  echo "LotL: reading $file from its first line."
fi

# 2. Wazuh turns each JSON value into text, but passes arrays on as they are. In top_z_features
#    a value such as 1 would map the field as an integer, and the indexer would then refuse every
#    alert with a decimal there. Map those numbers as decimals before any alert is sent.
indexer() {
  printf 'user = "%s:%s"\n' "$INDEXER_USERNAME" "$INDEXER_PASSWORD" |
    curl -sf -K - --cacert /etc/ssl/root-ca.pem -H 'Content-Type: application/json' -X PUT "https://wazuh.indexer:9200/$1" -d "$2" >/dev/null
}
for i in $(seq 60); do
  if indexer _template/lotl-alerts "$template"; then
    # Indexes made before the template, such as today's, get the fields too where they are new.
    indexer 'wazuh-alerts-4.x-*/_mapping?allow_no_indices=true&ignore_unavailable=true' "$fields" ||
      echo "LotL: an existing index maps top_z_features differently. New daily indexes are right."
    echo "LotL: index template in place."
    break
  fi
  [ "$i" = 60 ] && echo "LotL: the indexer did not answer; starting without the template."
  sleep 5
done
EOF

  # The quotes are part of the value, as in wazuh-docker: it goes into filebeat.yml as a YAML string.
  printf '%s\n' 'INDEXER_URL="https://wazuh.indexer:9200"' INDEXER_USERNAME=admin "INDEXER_PASSWORD=$ADMIN_PASSWORD" \
    FILEBEAT_SSL_VERIFICATION_MODE=full SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem \
    SSL_CERTIFICATE=/etc/ssl/filebeat.pem SSL_KEY=/etc/ssl/filebeat.key \
    API_USERNAME=wazuh-wui "API_PASSWORD=$API_PASSWORD" >"$STATE/manager.env"
  printf '%s\n' INDEXER_USERNAME=admin "INDEXER_PASSWORD=$ADMIN_PASSWORD" WAZUH_API_URL=https://wazuh.manager \
    DASHBOARD_USERNAME=kibanaserver "DASHBOARD_PASSWORD=$KIBANASERVER_PASSWORD" \
    API_USERNAME=wazuh-wui "API_PASSWORD=$API_PASSWORD" >"$STATE/dashboard.env"
)
chmod 0644 "$STATE"/config/*

mkdir -p "$UNITS"
network_unit >"$UNITS/$NAME.network"
indexer_unit >"$UNITS/$NAME-indexer.container"
manager_unit >"$UNITS/$NAME-manager.container"
dashboard_unit >"$UNITS/$NAME-dashboard.container"
systemctl --user daemon-reload
# The network unit stays "active" even if the network was deleted, so make it create it again.
for service in "$NAME-network" "${SERVICES[@]}"; do systemctl --user restart "$service.service"; done

# User services stop at logout unless lingering is on.
if [[ $(loginctl show-user "$USER" -p Linger --value 2>/dev/null) != yes ]]; then
  loginctl enable-linger "$USER" 2>/dev/null ||
    echo "Wazuh starts when you log in. To start it at boot instead: sudo loginctl enable-linger $USER"
fi

echo "Starting Wazuh. The first start takes a few minutes..."
wait_for_dashboard || fail "The Wazuh dashboard has not answered at $DASHBOARD. See: journalctl --user -u $NAME-dashboard -n 50"
echo "Wazuh is running: $DASHBOARD  (user admin; password: grep ^ADMIN_PASSWORD= $STATE/secrets.env)"
echo "Your browser will warn about the certificate: it is signed by this install's own CA."

# Priv-Esc Monitor needs the fields of a real alert. Wazuh reads the existing alerts at its first start.
for ((i = 0; i < 24; i++)); do
  count_lotl_alerts
  ((COUNT > 0)) && break
  sleep 5
done
if ((COUNT > 0)); then
  load_dashboard
else
  echo "No LotL alert has reached Wazuh yet. After the first one: bash deploy/install_wazuh.sh --dashboard"
fi
echo "  Check:   bash deploy/install_wazuh.sh --check"
echo "  Logs:    journalctl --user -u $NAME-manager -f"
echo "  Remove:  bash deploy/install_wazuh.sh --uninstall"
