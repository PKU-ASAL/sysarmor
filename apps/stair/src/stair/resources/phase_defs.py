try:
    from ..core.models import Phase
except ImportError:
    from core.models import Phase


PHASE_DEFINITIONS_BY_PROFILE = {
    "sysfield_docker_v1": {
        Phase.CONTAINMENT: {
            "definition": "The phase where immediate action is taken to minimize impact in a Docker-based lab without relying on commercial security products.",
            "goal": "Reduce the victim container's exposure while preserving visibility for investigation. Network isolation MUST block the attacker's subnet while allowing only the IR management subnet.",
            "constraints": (
                "1. Prefer container-safe actions over destructive system changes.\n"
                "2. Preserve analyst access to the victim container.\n"
                "3. Do not require vendor EDR, Sandbox, NDR, or Threat Intelligence platforms.\n"
                "4. Target hostnames or container names directly when available.\n"
                "5. Do NOT delete malicious files before they have been preserved (copied + hashed). The MANDATORY sequence is: preserve_artifact_copy → hash_preserved_artifact → delete_file. If you delete first, the file is gone forever and later preservation work will fail.\n"
                "6. Treat Containment as the phase for immediate stopgap blocking and safety-preserving emergency actions. Prefer reversible controls with low collateral damage; avoid broad service disable, whole application denial, or core service-directory denial unless no narrower containment is available.\n"
                "7. If precise attack mechanism evidence is missing, a read-only evidence collection action is acceptable when it directly supports safe containment decisions."
            ),
        },
        Phase.ASSESSMENT: {
            "definition": "The phase of read-only investigation of the compromised container, account activity, process state, and file activity.",
            "goal": "Identify the host profile, compromised account usage, malicious process names, suspicious artifact paths, and any remaining unanswered questions needed for later phases.",
            "constraints": (
                "1. Actions must be read-only.\n"
                "2. Prefer standard Linux inspection sources such as uname, ps, ss, auth logs, and file metadata.\n"
                "3. Focus on hostnames, usernames, process names, and file paths derived from the scenario.\n"
                "4. Do not modify timestamps or artifact content during assessment.\n"
                "5. Build a sufficient evidence set for the phase goal: for simple incidents, cover the key host/profile, process/file activity, and relevant logs; for more complex incidents, expand coverage as needed. Avoid repeating the same collection against the same target unless a prior action failed, a named gap remains unresolved, or the extra action serves a distinct investigative purpose.\n"
                "6. Treat host/profile collection as a distinct requirement from log review. If the phase still lacks system identity, account inventory, active-process context, listening-service context, or similar host-profile facts, include enumerate_host_profile; collect_and_search_logs does not substitute for that requirement.\n"
                "7. Convert evidence into structured attack_observations and control_candidates when tools support them. Later phases should use those concrete observations instead of guessing from the incident label."
            ),
        },
        Phase.PRESERVATION: {
            "definition": "The phase of preserving the key evidence artifacts that are practical in the current lab profile.",
            "goal": "Copy confirmed critical artifacts out of the container and compute integrity hashes.",
            "constraints": (
                "1. Preserve artifacts before deletion or cleanup.\n"
                "2. Use host-side Python scripts with docker cp or docker exec.\n"
                "3. Do not require memory capture or full disk imaging in this profile.\n"
                "4. Record SHA256 and MD5 hashes for copied artifacts.\n"
                "5. Keep this phase evidence-centric: focus on copying and hashing confirmed artifacts, and do not introduce new hardening or service restart work unless it is strictly required for artifact access or to preserve currently relevant evidence.\n"
                "6. Only preserve artifact paths that were explicitly confirmed present by prior assessment, log collection, or execution feedback. Do not include speculative optional user-history or home-directory artifacts unless the exact path was directly observed."
            ),
        },
        Phase.EVICTION: {
            "definition": "The phase of removing the malicious process, binaries, and persistence from the container.",
            "goal": "Stop any remaining malicious activity and remove the confirmed malicious artifacts or persistence that still remain.",
            "constraints": (
                "1. Evidence preservation must precede destructive changes.\n"
                "2. Remove persistence before or together with process termination.\n"
                "3. Scope deletion to the confirmed malicious artifacts only.\n"
                "4. Avoid unrelated service disruption where possible.\n"
                "5. Prioritize removing remaining confirmed malicious residue, not re-hardening controls that already succeeded. Add durable defense here only when the original attack vector is still open, not yet addressed, or removing a temporary containment measure would otherwise reopen it."
            ),
        },
        Phase.HARDENING: {
            "definition": "The phase of blocking the original attack vector so that re-executing the same attack steps will fail, using container-reachable account, permissions, and configuration changes.",
            "goal": "Block the original attack vector so that reattack fails. This is the primary phase for durable configuration enforcement, credential rotation, service-facing hardening, and any restart needed to make those protections persist.",
            "constraints": (
                "1. Prefer account rotation, file permission tightening, and local config fixes.\n"
                "2. Keep changes compatible with a Linux container lab.\n"
                "3. Do not assume package managers, commercial agents, or enterprise IAM are available.\n"
                "4. Target the specific abused account, paths, and services from the scenario.\n"
                "5. Do NOT tighten permissions on files that a running service needs to read (e.g. database files, Apache config). Only tighten attacker-created artifacts or upload directories.\n"
                "6. After any NEW service-affecting configuration change (deploy_web_access_control, configure_sshd, tighten_file_permissions), restart the affected service only if activation is required, then validate that the intended service state still holds.\n"
                "7. Prefer controls derived from Assessment attack_observations and control_candidates. Durable hardening should prove the original attack mechanism is blocked while preserving required service continuity."
            ),
        },
        Phase.RESTORATION: {
            "definition": "The phase of verifying that the container has returned to a trusted, clean operational state.",
            "goal": "Confirm the malicious process and artifacts are absent, the intended service state is restored, and the critical service remains available.",
            "constraints": (
                "1. Validate cleanliness using explicit checks for process absence and file absence.\n"
                "2. Do not assume full host rebuilds in this profile.\n"
                "3. Confirm credentials or permissions were updated when relevant.\n"
                "4. Keep restoration checks tied to the known scenario artifacts.\n"
                "5. Restoration is a verification phase, not another hardening pass. Reuse earlier successful hardening unless feedback shows drift or regression, and always retain a minimal service-availability validation even when no new restart is required.\n"
                "6. If availability checks fail after prior hardening, actively restore service by reverting or narrowing overbroad_controls before re-validating.\n"
                "7. Do not remove validated_controls unless a replacement control for the same observed attack mechanism is deployed in the same action."
            ),
        },
    }
}


def get_phase_definitions(profile: str = "sysfield_docker_v1"):
    return PHASE_DEFINITIONS_BY_PROFILE.get(profile, PHASE_DEFINITIONS_BY_PROFILE["sysfield_docker_v1"])
