from kubernetes import client, config
from collections import Counter
import requests
import json
import ast
import sys
import subprocess
import os

# Load Kubernetes configuration
config.load_kube_config()

# Create Kubernetes API client
v1 = client.CoreV1Api()

# Get logs from an unhealthy pod
def get_pod_logs(v1, pod_name, namespace):
    try:
        logs = v1.read_namespaced_pod_log(
            name=pod_name,
            namespace=namespace,
            tail_lines=50
        )

        # Convert bytes to string
        if isinstance(logs, bytes):
            logs = logs.decode("utf-8", errors="replace")

        return logs

    except Exception as e:
     # Mark this as a retrieval error, not application evidence.
        return f"LOG_FETCH_ERROR: {type(e).__name__}: {e}"

# Get events for an unhealthy pod
def get_pod_events(v1, pod_name, namespace):
    try:
        events = v1.list_namespaced_event(
            namespace=namespace,
            field_selector=f"involvedObject.name={pod_name}"
        )

        unique_events = []
        seen = set()
        for event in events.items:
            key = (
                    event.type,
                    event.reason,
                    event.message
            )
            if key not in seen:
                seen.add(key)
                unique_events.append(event)
        return unique_events

    except Exception as e:
        return []

# Create structured incident data
def create_incident(namespace, pod_name, ready_status, status_reason, logs, events):
    return {
        "namespace": namespace,
        "pod": pod_name,
        "ready": ready_status,
        "status": status_reason,
        "logs": logs,
        "events": [
            {
                "type": event.type,
                "reason": event.reason,
                "message": event.message
            }
            for event in events
        ]
    }

#log parsing function

def parse_log_lines(logs):
    if isinstance(logs, bytes):
        logs = logs.decode("utf-8", errors="ignore")

    if isinstance(logs, str) and logs.startswith("b'"):
        try:
            logs = ast.literal_eval(logs).decode("utf-8", errors="ignore")
        except (ValueError, SyntaxError):
            pass

    seen = set()
    lines = []

    for line in logs.splitlines():
        line = line.strip()

        if line and line not in seen:
            seen.add(line)
            lines.append(line)

    return lines


def classify_message(message, reason=""):
    """Classify Kubernetes evidence using specific patterns first."""
    msg = (message or "").lower()
    why = (reason or "").lower()

    # Image-reference and image-pull failures
    image_patterns = [
        "invalid reference format",
        "failed to apply default image tag",
        "manifest unknown",
        "pull access denied",
        "no basic auth credentials",
        "unauthorized: authentication required",
        "failed to pull image",
        "errimagepull",
        "imagepullbackoff",
    ]

    if any(pattern in msg for pattern in image_patterns):
        return "ROOT_CAUSE_SIGNAL", 1, "IMAGE_ERROR"

    if why in {"errimagepull", "imagepullbackoff"}:
        return "ROOT_CAUSE_SIGNAL", 1, "IMAGE_ERROR"

    # Memory exhaustion
    if any(pattern in msg for pattern in [
        "oomkilled",
        "out of memory",
        "memory cgroup out of memory",
    ]):
        return "ROOT_CAUSE_SIGNAL", 1, "RESOURCE_ERROR"

    # Storage and volume failures
    if any(pattern in msg for pattern in [
        "failed to mount",
        "mountvolume",
        "failedmount",
        "volumeattachment",
    ]):
        return "ROOT_CAUSE_SIGNAL", 1, "STORAGE_ERROR"

    # Authorization failures
    if any(pattern in msg for pattern in [
        "permission denied",
        "forbidden",
        "unauthorized",
    ]):
        return "ROOT_CAUSE_SIGNAL", 1, "AUTH_ERROR"

    # Network failures
    if any(pattern in msg for pattern in [
        "i/o timeout",
        "connection timed out",
        "no route to host",
        "network is unreachable",
        "temporary failure in name resolution",
    ]):
        return "ROOT_CAUSE_SIGNAL", 1, "NETWORK_ERROR"

    # Connection refused is a signal, not necessarily the final cause.
    if "connection refused" in msg:
        return "ROOT_CAUSE_SIGNAL", 1, "CONNECTION_ERROR"

    # Probe failures are symptoms, not proven root causes.
    if any(pattern in msg for pattern in [
        "readiness probe failed",
        "liveness probe failed",
    ]):
        return "SYMPTOM", 2, "PROBE_FAILURE"

    if any(pattern in msg for pattern in [
        "not ready",
        "notready",
        "unhealthy",
    ]):
        return "SYMPTOM", 2, "HEALTH_SYMPTOM"

    # Restart loops are consequences.
    if any(pattern in msg for pattern in [
        "back-off",
        "crashloopbackoff",
        "restarting",
    ]):
        return "CONSEQUENCE", 3, "RESTART_CONSEQUENCE"

    # Generic failure: investigate, but don't assert a root cause.
    if any(pattern in msg for pattern in [
        "failed",
        "failure",
        "invalid",
        "unable",
        "error",
        "denied",
        "timeout",
        "refused",
        "couldn't",
        "cannot",
    ]):
        return "UNCLASSIFIED_FAILURE", 3, "GENERIC_FAILURE"

    return "CONTEXT", 4, "GENERAL_CONTEXT"




def extract_evidence(incident):
    evidence = []

    # Analyze container logs
    logs = incident.get("logs", "")

    for line in parse_log_lines(logs):
        text = (line or "").lower()

        # Ignore log collection errors and Kubernetes API diagnostics
        if (
            text.startswith("log_fetch_error:")
            or text.startswith("unable to fetch logs:")
            or "http response body:" in text
            or '"kind":"status"' in text
            or '"reason":"badrequest"' in text
        ):
            continue

        role, priority, evidence_type = classify_message(line)

        if role != "CONTEXT":
            evidence.append({
                "type": evidence_type,
                "message": line,
                "role": role,
                "priority": priority,
            })

    # Analyze Kubernetes Warning and Error events
    for event in incident.get("events", []):
        event_type = event.get("type", "")
        reason = event.get("reason", "")
        message = event.get("message", "")

        if event_type.lower() not in ("warning", "error"):
            continue

        text = (message or "").lower()

        # Ignore diagnostic noise, but preserve actual Kubernetes events
        if (
            "http response body:" in text
            or '"kind":"status"' in text
            or '"reason":"badrequest"' in text
            or text.startswith("unable to fetch logs:")
            or text.startswith("log_fetch_error:")
        ):
            continue

        role, priority, evidence_type = classify_message(
            message,
            reason,
        )

        evidence.append({
            "type": evidence_type,
            "reason": reason,
            "message": message,
            "role": role,
            "priority": priority,
        })

    # Preserve the observed pod status
    status = incident.get("status", "")

    if status:
        evidence.append({
            "type": "POD_STATUS",
            "message": f"Pod status: {status}",
            "role": "SYMPTOM",
            "priority": 2,
        })

    return evidence

#prioritize evidence


def prioritize_evidence(evidence):
    for item in evidence:
        # Preserve existing, specific classifications.
        if (
            item.get("role")
            and item.get("priority") is not None
        ):
            continue

        role, priority, evidence_type = classify_message(
            item.get("message", ""),
            item.get("reason", ""),
        )

        item["role"] = role
        item["priority"] = priority
        item.setdefault("type", evidence_type)

    return sorted(
        evidence,
        key=lambda item: item.get("priority", 4),
    )

#build ai context to provide cleaner context
def build_ai_context(evidence):
    context = []

    for item in evidence:
        context.append({
            "role": item["role"],
            "priority": item["priority"],
            "message": item["message"]
        })

    return context


#Classify event

def classify_event(event):
    reason = event.get("reason", "").lower()
    message = event.get("message", "").lower()

    #---------------HIGH CONFIDENCE RULES----------------

    #Consequences
    if "back-off restarting" in message:
        return "CONSEQUENCE", 3

    if reason == "backoff":
        return "CONSEQUENCE", 3

    if "restarting" in message:
        return "CONSEQUENCE", 3

    if "killing" in message:
        return "CONSEQUENCE", 3

    #Symptoms
    if "readiness probe failed" in message:
        return "SYMPTOM", 2

    if "liveness probe failed" in message:
        return "SYMPTOM", 2

    if "not ready" in message or "notready" in message:
        return "SYMPTOM", 2

    #----------------GENERIC FAILURE SIGNALS------------------------
    failure_indicators = [
            "failed", "failure", "invalid", "unable", "error", "denied", "timeout", "time out", "refused", "cannot", "couldn't"]
    if any(indicator in message for indicator in failure_indicators):
        return "ROOT_CAUSE_SIGNAL", 1

    #-------------DEFAULT-------------------------

    return "CONTEXT", 4



def rule_based_rca(evidence):
    # Only use specific, classified signals as candidate causes.
    signals = [
        item for item in evidence
        if item.get("role") == "ROOT_CAUSE_SIGNAL"
        and item.get("type") in {
            "IMAGE_ERROR",
            "RESOURCE_ERROR",
            "STORAGE_ERROR",
            "AUTH_ERROR",
            "NETWORK_ERROR",
        }
    ]

    signals.sort(
        key=lambda item: item.get("priority", 4)
    )

    if not signals:
        return {
            "root_cause": "Insufficient evidence",
            "evidence": [],
            "recommended_checks": [
                "Inspect pod events and container termination details",
                "Check current and previous container logs",
                "Collect additional evidence before assigning a root cause",
            ],
            "confidence": "low",
        }

    primary = signals[0]
    message = primary["message"]
    kind = primary["type"]

    checks_by_type = {
        "IMAGE_ERROR": [
            "Inspect the Deployment image field and verify placeholder substitution",
            "Verify the image repository and tag exist",
            "Check registry credentials if the image reference is valid",
        ],
        "RESOURCE_ERROR": [
            "Inspect the container termination reason and lastState",
            "Review memory limits and observed memory usage",
            "Check node memory pressure",
        ],
        "STORAGE_ERROR": [
            "Describe the affected pod and PersistentVolumeClaims",
            "Inspect volume mount and storage-related events",
            "Verify the volume configuration and storage driver",
        ],
        "AUTH_ERROR": [
            "Identify which resource or service returned the authorization error",
            "Inspect relevant RBAC rules or registry credentials",
            "Verify the denied operation before changing permissions",
        ],
        "NETWORK_ERROR": [
            "Identify the destination host and port",
            "Check DNS, routing, and NetworkPolicies",
            "Test connectivity from the affected workload",
        ],
    }

    return {
        "root_cause": message,
        "evidence": [message],
        "recommended_checks": checks_by_type[kind],
        "confidence": (
            "high"
            if kind in {
                "IMAGE_ERROR",
                "RESOURCE_ERROR",
                "STORAGE_ERROR",
            }
            else "medium"
        ),
    }



#response validation


def validate_ai_response(response, evidence):
    try:
        response = response.strip()

        # Remove optional Markdown code fences.
        if response.startswith("```"):
            response = response.split("\n", 1)[-1]

        if response.rstrip().endswith("```"):
            response = response.rstrip()[:-3]

        result = json.loads(response.strip())

    except (json.JSONDecodeError, AttributeError):
        print("Invalid AI JSON - using rule-based RCA")
        return rule_based_rca(evidence)

    required_fields = {
        "root_cause",
        "evidence",
        "recommended_checks",
        "confidence",
    }

    if not isinstance(result, dict):
        return rule_based_rca(evidence)

    if not required_fields.issubset(result):
        print("Missing required fields - using rule-based RCA")
        return rule_based_rca(evidence)

    if not isinstance(result["root_cause"], str):
        return rule_based_rca(evidence)

    if not isinstance(result["evidence"], list):
        return rule_based_rca(evidence)

    if not isinstance(result["recommended_checks"], list):
        return rule_based_rca(evidence)

    if not all(
        isinstance(check, str)
        for check in result["recommended_checks"]
    ):
        return rule_based_rca(evidence)

    if result["confidence"] not in {"low", "medium", "high"}:
        result["confidence"] = "low"

    # Allow only evidence messages actually collected by the script.
    allowed_evidence = {
        item["message"]
        for item in evidence
        if isinstance(item.get("message"), str)
    }

    validated_evidence = []

    for item in result["evidence"]:
        message = (
            item if isinstance(item, str)
            else item.get("message") if isinstance(item, dict)
            else None
        )

        if (
            isinstance(message, str)
            and message in allowed_evidence
            and message not in validated_evidence
        ):
            validated_evidence.append(message)

    root_cause = result["root_cause"].strip()

    if root_cause == "Insufficient evidence":
        result["evidence"] = []
        result["confidence"] = "low"
        return result

    # Require at least one valid, explicitly cited evidence item.
    if not validated_evidence:
        print("No valid evidence cited - using rule-based RCA")
        return rule_based_rca(evidence)

    root_cause_lower = root_cause.lower()
    evidence_text = " ".join(validated_evidence).lower()

    # Match explanations to known evidence patterns.
    supporting_patterns = [
        "invalid reference format",
        "must be lowercase",
        "lowercase",
        "capital letter",
        "uppercase",
        "image reference",
        "image name",
        "image tag",
        "repository name",
        "imagepullbackoff",
        "errimagepull",
        "invalidimagename",
    ]

    has_matching_pattern = any(
        pattern in root_cause_lower
        and pattern in evidence_text
        for pattern in supporting_patterns
    )

    # Accept a paraphrase describing uppercase letters in a
    # repository name when evidence confirms a lowercase violation.
    if (
        not has_matching_pattern
        and (
            "capital letter" in root_cause_lower
            or "uppercase" in root_cause_lower
        )
        and (
            "must be lowercase" in evidence_text
            or "invalid reference format" in evidence_text
        )
        and (
            "image" in root_cause_lower
            or "repository" in root_cause_lower
        )
    ):
        has_matching_pattern = True

    if not has_matching_pattern:
        print(
            "Root cause could not be matched to cited evidence "
            "- using rule-based RCA"
        )
        return rule_based_rca(evidence)

    # Return only the evidence that was verified against collected data.
    result["root_cause"] = root_cause
    result["evidence"] = validated_evidence

    return result


#analyse incident function
def analyze_incident(incident, evidence, ai_context):

    root_cause_signals = [
            item
            for item in evidence
            if item.get("role") == "ROOT_CAUSE_SIGNAL"
    ]

    # No deterministic root-cause signal available
    if not root_cause_signals:
        return rule_based_rca(evidence)

    # Select highest-priority root-cause signal
    root_cause_signals = sorted(
        root_cause_signals,
        key=lambda x: x.get("priority", 4)
    )

    primary_signal = root_cause_signals[0]

    baseline_root_cause = primary_signal["message"]

    # AI analysis runs when root-cause signals are available.
    # Rule-based RCA is used when evidence is insufficient.

    prompt = f"""
You are a Kubernetes SRE performing evidence-based Root Cause Analysis.

Use ONLY the evidence provided below.

IMPORTANT RULES:

1. Do not invent facts.
2. Do not introduce evidence that is not provided.
3. Do not use information outside the evidence.
4. CrashLoopBackOff is a symptom.
5. BackOff is a consequence.
6. NotReady is a symptom.
7. Readiness probe failure is a symptom.
8. Liveness probe failure is a symptom.
9. The rule engine has already identified the deterministic
   root-cause signal shown below.

10. Do not replace the deterministic root-cause signal with
    "Insufficient evidence".

11. Use the supplied evidence to explain or correlate the
    deterministic root-cause signal.

12. The "root_cause" must be supported by the deterministic
    root-cause signal and the supplied evidence.

13. Every item in the "evidence" array MUST be a STRING.

14. Each evidence string MUST exactly match the "message"
    field of one of the supplied evidence items.

15. NEVER return an evidence object such as:
    {{"type": "...", "message": "...", "priority": 1, "role": "..."}}

16. NEVER include "type", "reason", "priority", or "role"
    inside the "evidence" array.

17. Do not invent evidence.

18. Every evidence string MUST exactly match a supplied
    evidence message.

19. The evidence provided belongs ONLY to the current incident.

20. Do not use, reference, or infer evidence from any other pod,
    incident, previous analysis, or conversation.

21. Every conclusion must be based only on the evidence shown
    for this current incident.


Known deterministic root-cause signal:

{baseline_root_cause}


Classified Evidence:

{json.dumps(ai_context, indent=2)}

Return exactly this JSON structure:

{{
    "root_cause": "...",
    "evidence": [
        "exact evidence item from supplied evidence"
    ],
    "recommended_checks": [
        "..."
    ],
    "confidence": "low|medium|high"
}}
"""

    try:

        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "qwen2.5:7b",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )

        response.raise_for_status()

        raw_response = response.json()["response"]

        print("\n===== RAW AI RESPONSE =====")
        print(raw_response)
        print("===========================\n")

        return validate_ai_response(
                raw_response,
                evidence
        )


    except requests.exceptions.Timeout:
        return {
            "root_cause": "AI analysis timed out",
            "evidence": [],
            "recommended_checks": [
                "Check Ollama availability and model performance"
            ],
            "confidence": "low"
        }

    except requests.exceptions.RequestException as e:
        return {
            "root_cause": "AI analysis unavailable",
            "evidence": [],
            "recommended_checks": [
                f"Check Ollama service: {str(e)}"
            ],
            "confidence": "low"
        }

#evidence duplication
def deduplicate_evidence(evidence):

    seen = set()
    unique_evidence = []

    for item in evidence:

        key = (
            item.get("type"),
            item.get("reason"),
            item.get("message")
        )

        if key not in seen:
            seen.add(key)
            unique_evidence.append(item)

    return unique_evidence

# Get all pods from all namespaces
pods = v1.list_pod_for_all_namespaces()

healthy_count = 0
unhealthy_count = 0

#store incidents of failed pods
incidents = []

# Store failure reasons
failure_reasons = Counter()

print("\n" + "=" * 120)
print("                 KUBERNETES CLUSTER HEALTH CHECK")
print("=" * 120)

print(
    f"{'NAMESPACE':<20}"
    f"{'POD NAME':<55}"
    f"{'READY':<10}"
    f"{'STATUS':<25}"
    f"{'HEALTH'}"
)

print("-" * 120)

for pod in pods.items:

    namespace = pod.metadata.namespace
    pod_name = pod.metadata.name
    phase = pod.status.phase

    # Count total containers
    total_containers = len(pod.spec.containers)

    ready_containers = 0
    status_reason = phase
    is_healthy = True

    # Check container status
    if pod.status.container_statuses:

        for container in pod.status.container_statuses:

            # Count ready containers
            if container.ready:
                ready_containers += 1

            # Check waiting container
            if container.state.waiting:
                if container.state.waiting.reason:
                    status_reason = container.state.waiting.reason

            # Check terminated container
            if container.state.terminated:
                if container.state.terminated.reason:
                    status_reason = container.state.terminated.reason

    ready_status = f"{ready_containers}/{total_containers}"

    # Check pod health
    if phase != "Running":
        is_healthy = False

    if ready_containers != total_containers:
        is_healthy = False

        # Running pod with unready containers
        if status_reason == "Running":
            status_reason = "NotReady"

    if is_healthy:

        healthy_count += 1

        print(
            f"{namespace:<20}"
            f"{pod_name:<55}"
            f"{ready_status:<10}"
            f"{status_reason:<25}"
            f"✅ Healthy"
        )

    else:

        unhealthy_count += 1

        # Store failure reason
        failure_reasons[status_reason] += 1

        print(
            f"{namespace:<20}"
            f"{pod_name:<55}"
            f"{ready_status:<10}"
            f"{status_reason:<25}"
            f"❌ Unhealthy"
        )

        # Get logs for unhealthy pod
        logs = get_pod_logs(v1, pod_name, namespace)

        #print("\n----- POD LOGS -----")
        #print(logs)

        # Get events for unhealthy pod
        events = get_pod_events(v1, pod_name, namespace)

        print("\n----- POD EVENTS -----")

        for event in events:
            print(
                f"{event.type} | "
                f"{event.reason} | "
                f"{event.message}"
            )
        incident = create_incident(
            namespace,
            pod_name,
            ready_status,
            status_reason,
            logs,
            events
        )
        incidents.append(incident)

#print incident summary
#print("\n----- ALL INCIDENTS -----")

#for incident in incidents:
#    print(incident)

#print("\n--------Printing Incident---------------")
#for incident in incidents:
#    evidence = extract_evidence(incident)
#    evidence = prioritize_evidence(evidence)

#    print("\nPod:", incident["pod"])
#    print(json.dumps(evidence, indent=2))

#print("\n--------------Log Parser--------------")
#for incident in incidents:
#    lines = parse_log_lines(incident["logs"])

#    print("\nPod:", incident["pod"])

#    for line in lines:
#        print(line)


print("\n----- AI ROOT CAUSE ANALYSIS -----")

for incident in incidents:

    # Step 1: Extract logs + Kubernetes event evidence
    evidence = extract_evidence(incident)

    # Step 2: Deduplicate evidence
    evidence = deduplicate_evidence(evidence)

    # Step 3: Prioritize evidence
    evidence = prioritize_evidence(evidence)

    # Step 4: Build AI context
    ai_context = build_ai_context(evidence)

    # Step 5: Perform RCA
    analysis = analyze_incident(
        incident,
        evidence,
        ai_context
    )

    # Step 6: Run YAML investigation using validated RCA
    if isinstance(analysis, dict):
        print("\n----- YAML MANIFEST INVESTIGATION -----")

        investigator_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "yaml-investigator.py"
        )

        try:
            result = subprocess.run(
                [sys.executable, investigator_path],
                input=json.dumps(analysis),
                capture_output=True,
                text=True,
                timeout=240
            )

            if result.returncode == 0:
                print(result.stdout)
            else:
                print("YAML investigator failed.")
                print(f"Exit code: {result.returncode}")
                print("STDOUT:")
                print(result.stdout)
                print("STDERR:")
                print(result.stderr)
                    
        except subprocess.TimeoutExpired:
            print("YAML investigator timed out after 240 seconds.")

        except OSError as exc:
            print(f"Could not start YAML investigator: {exc}")

    # Step 7: Print this incident's details
#    print("\n" + "=" * 100)
#    print("\nPod:", incident["pod"])
#    print("=" * 100)

#    print("\nClassified Evidence:")
#    print(json.dumps(evidence, indent=2))

#    print("\nROOT CAUSE ANALYSIS:")
#
#    if isinstance(analysis, dict):
#        print(json.dumps(analysis, indent=4))
#    else:
#        print(analysis)


# Step 8: Run dependency analysis once after all incidents
print("\n----- KUBERNETES DEPENDENCY ANALYSIS -----")

dependency_script = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "dependency_analyzer.py"
)

try:
    dependency_result = subprocess.run(
        [
            sys.executable,
            dependency_script,
            "--namespace",
            "payments",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )

    if dependency_result.returncode == 0:
        try:
            dependency_report = json.loads(
                dependency_result.stdout
            )
            print(json.dumps(dependency_report, indent=2))

        except json.JSONDecodeError:
            print("Dependency analyzer returned invalid JSON.")
            print(dependency_result.stdout)

    else:
        print("Dependency analysis failed.")
        print(dependency_result.stderr)

except subprocess.TimeoutExpired:
    print("Dependency analysis timed out after 120 seconds.")

except OSError as exc:
    print(f"Could not start dependency analyzer: {exc}")


# Step 9: Print health summary
print("\n" + "=" * 120)
print("                         HEALTH SUMMARY")
print("=" * 120)

print(f"Total Pods      : {len(pods.items)}")
print(f"Healthy Pods    : {healthy_count}")
print(f"Unhealthy Pods  : {unhealthy_count}")

print("\nFailure Reasons:")
print("-" * 40)

for reason, count in failure_reasons.items():
    print(f"{reason:<30}: {count}")

print("=" * 120)

