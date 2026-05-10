#!/usr/bin/env bash
set -euo pipefail

: "${CF_API_KEY:?Set CF_API_KEY}"
: "${CF_EMAIL:?Set CF_EMAIL}"
: "${ZONE_NAME:=example.com}"
: "${RECORD_NAMES:=security.example.com cve.example.com}"
: "${LOG_FILE:=/var/log/home-services-ddns.log}"

CURRENT_IP="$(curl -fsS http://ipv4.icanhazip.com | tr -d '[:space:]')"

ZONE_ID="$(
  curl -fsS -X GET "https://api.cloudflare.com/client/v4/zones?name=${ZONE_NAME}" \
    -H "X-Auth-Email: ${CF_EMAIL}" \
    -H "X-Auth-Key: ${CF_API_KEY}" \
    -H "Content-Type: application/json" | jq -r '.result[0].id'
)"

if [ -z "${ZONE_ID}" ] || [ "${ZONE_ID}" = "null" ]; then
  echo "$(date): Zone ID not found for ${ZONE_NAME}" >> "${LOG_FILE}"
  exit 1
fi

update_dns_record() {
  local record_name="$1"
  local record_id dns_ip response

  echo "$(date): checking ${record_name}" >> "${LOG_FILE}"

  record_id="$(
    curl -fsS -X GET "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records?type=A&name=${record_name}" \
      -H "X-Auth-Email: ${CF_EMAIL}" \
      -H "X-Auth-Key: ${CF_API_KEY}" \
      -H "Content-Type: application/json" | jq -r '.result[0].id'
  )"

  if [ -z "${record_id}" ] || [ "${record_id}" = "null" ]; then
    echo "$(date): record ID not found for ${record_name}" >> "${LOG_FILE}"
    return
  fi

  dns_ip="$(
    curl -fsS -X GET "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records/${record_id}" \
      -H "X-Auth-Email: ${CF_EMAIL}" \
      -H "X-Auth-Key: ${CF_API_KEY}" \
      -H "Content-Type: application/json" | jq -r '.result.content'
  )"

  if [ "${CURRENT_IP}" = "${dns_ip}" ]; then
    echo "$(date): ${record_name} already points to ${CURRENT_IP}" >> "${LOG_FILE}"
    return
  fi

  response="$(
    curl -fsS -X PUT "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records/${record_id}" \
      -H "X-Auth-Email: ${CF_EMAIL}" \
      -H "X-Auth-Key: ${CF_API_KEY}" \
      -H "Content-Type: application/json" \
      --data "{\"type\":\"A\",\"name\":\"${record_name}\",\"content\":\"${CURRENT_IP}\",\"ttl\":1,\"proxied\":true}"
  )"

  if [ "$(echo "${response}" | jq -r '.success')" = "true" ]; then
    echo "$(date): updated ${record_name} to ${CURRENT_IP}" >> "${LOG_FILE}"
  else
    echo "$(date): failed to update ${record_name}: ${response}" >> "${LOG_FILE}"
  fi
}

for name in ${RECORD_NAMES}; do
  update_dns_record "${name}"
done
