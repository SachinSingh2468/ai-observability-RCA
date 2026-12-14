from kubernetes import client, config
from collections import Counter
import requests
import json
import ast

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
        return f"Unable to fetch logs: {e}"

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


def extract_evidence(incident):
    evidence = []

    for line in parse_log_lines(incident["logs"]):
        text = line.strip()
        lower = text.lower()

        if "failed to watch" in lower:
            evidence.append({
                "type": "APPLICATION_ERROR",
                "message": text
            })

        elif "i/o timeout" in lower:
            evidence.append({
                "type": "NETWORK_ERROR",
                "message": text
            })

        elif "connection refused" in lower:
            evidence.append({
                "type": "NETWORK_ERROR",
                "message": text
            })

        elif "permission denied" in lower:
            evidence.append({
                "type": "AUTH_ERROR",
                "message": text
            })

        elif "oomkilled" in lower:
            evidence.append({
                "type": "RESOURCE_ERROR",
                "message": text
            })

        elif "imagepullbackoff" in lower:
            evidence.append({
                "type": "IMAGE_ERROR",
                "message": text
            })

        elif "failed to mount" in lower:
            evidence.append({
                "type": "STORAGE_ERROR",
                "message": text
            })

    for event in incident["events"]:
        if event["type"] == "Warning":
            role, priority = classify_event(event)

            evidence.append({
                "type": "KUBERNETES_WARNING",
                "reason": event["reason"],
                "message": event["message"],
                "role": role,
                "priority": priority
            })
    return evidence

#prioritize evidence

def prioritize_evidence(evidence):
    rules = [
        ("too many open files", "ROOT_CAUSE_SIGNAL", 1),
        ("failed to watch", "ROOT_CAUSE_SIGNAL", 1),
        ("i/o timeout", "ROOT_CAUSE_SIGNAL", 1),
        ("connection refused", "ROOT_CAUSE_SIGNAL", 1),
        ("permission denied", "ROOT_CAUSE_SIGNAL", 1),
        ("oomkilled", "ROOT_CAUSE_SIGNAL", 1),
        ("failed to mount", "ROOT_CAUSE_SIGNAL", 1),
        ("invalid empty", "ROOT_CAUSE_SIGNAL", 1),
        ("failed to update lease", "ROOT_CAUSE_SIGNAL", 1),

        ("readiness probe failed", "SYMPTOM", 2),
        ("liveness probe failed", "SYMPTOM", 2),
        ("plugins not ready", "SYMPTOM", 2),

        ("back-off", "CONSEQUENCE", 3),

        ("pulled", "CONTEXT", 4),
        ("created", "CONTEXT", 4),
        ("started", "CONTEXT", 4)
    ]

    for item in evidence:
        message = item["message"].lower()
        
        # Keep classification already assigned by classify_event()
        if "role" in item and "priority" in item:
            continue

        item["priority"] = 4
        item["role"] = "CONTEXT"

        for signal, role, priority in rules:
            if signal in message:
                item["priority"] = priority
                item["role"] = role
                break

    return sorted(evidence, key=lambda x: x["priority"])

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

    root_cause_signals = [
        item
        for item in evidence
        if item.get("role") == "ROOT_CAUSE_SIGNAL"
    ]

    if not root_cause_signals:
        return {
            "root_cause": "Insufficient evidence",
            "evidence": [],
            "recommended_checks": [],
            "confidence": "low"
        }

    # Highest priority signal first
    root_cause_signals = sorted(
        root_cause_signals,
        key=lambda x: x.get("priority", 4)
    )

    primary = root_cause_signals[0]

    return {
        "root_cause": primary["message"],
        "evidence": [
            primary["message"]
        ],
        "recommended_checks": [
            "Inspect the pod description and related Kubernetes events",
            "Check the container logs around the reported failure",
            "Verify the configuration or resource associated with the failure"
        ],
        "confidence": "medium"
    }



#response validation
def validate_ai_response(response, evidence):

    try:
        # Clean AI response
        response = response.strip()

        # Remove Markdown JSON code fence
        if response.startswith("```json"):
            response = response[7:]

        elif response.startswith("```"):
            response = response[3:]

        if response.endswith("```"):
            response = response[:-3]

        response = response.strip()

        # Parse JSON
        result = json.loads(response)

    except json.JSONDecodeError:
        print("Invalid AI JSON - using rule-based RCA")

        return rule_based_rca(evidence)


    # Evidence that actually exists in our collected evidence
    allowed_evidence = {
        item["message"]
        for item in evidence
        if "message" in item
    }

    validated_evidence = []

    for item in result.get("evidence", []):

        # Case 1: AI returned evidence as a string
        if isinstance(item, str):

            if item in allowed_evidence:
                validated_evidence.append(item)


        # Case 2: AI returned evidence as an object
        elif isinstance(item, dict):

            message = item.get("message")

            if message in allowed_evidence:
                validated_evidence.append(message)


    result["evidence"] = validated_evidence

    # ---------------------------------------------------------
    # Validate root cause
    # ---------------------------------------------------------

    root_cause = result.get("root_cause", "")

    if root_cause != "Insufficient evidence":

        # Root cause must be supported by collected evidence
        root_cause_supported = any(
            signal in root_cause
            for signal in allowed_evidence
        )

        if not root_cause_supported:

            print("AI root cause not supported by evidence")
            print("Using rule-based RCA")

            return rule_based_rca(evidence)


    # ---------------------------------------------------------
    # Prevent false evidence
    # ---------------------------------------------------------

    if root_cause == "Insufficient evidence":

        result["evidence"] = []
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
                "model": "qwen2.5:0.5b",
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
print("\n----- ALL INCIDENTS -----")

for incident in incidents:
    print(incident)

print("\n--------Printing Incident---------------")
for incident in incidents:
    evidence = extract_evidence(incident)
    evidence = prioritize_evidence(evidence)

    print("\nPod:", incident["pod"])
    print(json.dumps(evidence, indent=2))

print("\n--------------Log Parser--------------")
for incident in incidents:
    lines = parse_log_lines(incident["logs"])

    print("\nPod:", incident["pod"])

    for line in lines:
        print(line)

print("\n----- AI ROOT CAUSE ANALYSIS -----")


for incident in incidents:

    # Step 1: Extract logs + kubernetes event evidence
    evidence = extract_evidence(incident)

    #Step 2: Duplicate evidence
    evidence = deduplicate_evidence(evidence)

    # Step 3: Prioritize evidence
    evidence = prioritize_evidence(evidence)

    # Step 4: build ai context
    ai_context = build_ai_context(evidence)

    # Step 4: Perform RCA
    analysis = analyze_incident(
        incident,
        evidence,
        ai_context
    )
    

    #print("\nPod:", incident["pod"])
    #print(json.dumps(ai_context, indent=2))

    print("\n" + "=" * 100)
    print("\nPod:", incident["pod"])
    print("=" * 100)

    #print("\nEvent Classification:")
    #print(json.dumps(classifications, indent=2))

    print("\nClassified Evidence:")
    print(json.dumps(evidence, indent=2))

    print("\nROOT CAUSE ANALYSIS:")
    
    if isinstance(analysis, dict):
        print(json.dumps(analysis, indent=4))
    else:
        print(analysis)


# Print health summary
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
