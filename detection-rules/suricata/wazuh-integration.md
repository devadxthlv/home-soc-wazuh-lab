# Suricata → Wazuh integration (Phase 2, not yet done)

This is the piece that closes the loop between what's validated locally
today and an actual Wazuh alert: pointing a Wazuh **agent** at Suricata's
`eve.json` so the manager can ingest and rule on it.

**Status: documented, not applied.** The Wazuh manager in this lab is
offline, so there is no agent to configure and nothing here has been
tested end to end. This file exists so Phase 2 is a five-minute config
change instead of a research task.

## Why Wazuh needs this at all

`detection-rules/suricata/local.rules` is the actual scan detector - it
inspects live network traffic and decides what's a scan. Wazuh never
re-implements that logic (see the note in `local.rules` and in the
top-level README: **no host-log Wazuh rule pretends to catch the network
scan directly**). Wazuh's only job on this side is to read the alerts
Suricata already decided on, out of `eve.json`, and let them flow into
the same dashboard/alerting pipeline as every other rule in this repo.

## The `<localfile>` block

On the monitored endpoint (the machine actually running Suricata - see
the topology note in `local.rules`; this is normally the monitored host
itself or wherever Suricata sits, not the manager), add to the Wazuh
agent's `ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
</ossec_config>
```

Notes:

- `log_format` is `json`, not `syslog` - `eve.json` is newline-delimited
  JSON, and Wazuh's JSON log format reads each line as a structured event
  without needing a custom decoder to parse it field-by-field.
- `location` should point at Suricata's real configured `eve.json` path
  (its default `default-log-dir` in `suricata.yaml`, typically
  `/var/log/suricata/eve.json` on this distro) - **not** the
  `/tmp/suricata-validation/eve.json` scratch path used for the local
  loopback validation described in the repo README, which was a
  throwaway directory for that one test run.
- Restart the agent after editing (`systemctl restart wazuh-agent`) for
  it to pick up the new `<localfile>` block.

## What happens after that (still Phase 2, still undone)

Once the manager is online and this block is in place:

1. Every line Suricata writes to `eve.json` - not just alerts, also flow,
   dns, http, tls, etc. records - arrives at the manager as a JSON event.
2. Wazuh's stock ruleset does **not** ship dedicated Suricata/eve.json
   rules out of the box (unlike auditd, which has a real decoder - see
   `detection-rules/wazuh/local_rules.xml` rules `100050`-`100052`).
   Closing the loop fully would mean either:
   - filtering in Wazuh on `data.event_type: alert` and `data.alert.signature_id`
     (our SIDs `1000001`/`1000002`) with a small custom rule, similar in
     spirit to the auditd `audit.key` rules, or
   - just relying on the alert already being visible/searchable in the
     Wazuh indexer as a raw JSON document, without a dedicated rule.
3. Neither of those is built here. Deliberately - writing a Wazuh rule
   against a `signature_id` field that has never actually round-tripped
   through a live agent+manager pair would be exactly the kind of
   unvalidated claim this repo's honesty posture is built to avoid. It's
   a small, well-scoped follow-up once the manager is back and an agent
   exists to test it against for real.

## Recap of what IS validated vs. NOT

| Piece | Status |
|---|---|
| `local.rules` detects an nmap-style SYN scan | **Validated locally** - see repo README, real `eve.json`/`fast.log` alert from a live loopback scan |
| Suricata running on the actual monitored endpoint in real topology | Not done - this lab validated on loopback on the attacker/lab box itself, see the topology note in `local.rules` |
| Wazuh agent `<localfile>` reading `eve.json` | Documented above, **not applied** - no agent/manager available |
| A Wazuh rule matching Suricata's alert JSON | **Not written** - would be unvalidated guesswork without a live pipeline to test against |
