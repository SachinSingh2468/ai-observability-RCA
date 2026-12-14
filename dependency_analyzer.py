
#!/usr/bin/env python3

import json
from kubernetes import client, config
from kubernetes.config.config_exception import ConfigException


def load_kubernetes_config():
    """Load the existing kubeconfig without changing cluster resources."""
    try:
        config.load_kube_config()
    except (ConfigException, FileNotFoundError):
        config.load_incluster_config()


def analyze_dependencies(namespace="payments"):
    """
    Build a read-only dependency report from Kubernetes API objects.
    Relationships are labelled by evidence type and confidence.
    """
    v1 = client.CoreV1Api()
    apps = client.AppsV1Api()
    networking = client.NetworkingV1Api()

    report = {
        "namespace": namespace,
        "workloads": [],
        "services": [],
        "ingresses": [],
        "relationships": [],
        "limitations": [
            "This report describes Kubernetes configuration and ownership.",
            "It does not prove application-level calls or external dependency health.",
            "Secret values are never read or printed.",
        ],
    }

    # Deployments and their declared pod-template dependencies.
    deployments = apps.list_namespaced_deployment(namespace)

    for deployment in deployments.items:
        deployment_name = deployment.metadata.name
        template = deployment.spec.template
        spec = template.spec

        workload = {
            "name": deployment_name,
            "kind": "Deployment",
            "desired_replicas": deployment.spec.replicas or 0,
            "ready_replicas": deployment.status.ready_replicas or 0,
            "containers": [],
            "config_dependencies": [],
            "service_account": spec.service_account_name or "default",
        }

        for container in spec.containers or []:
            workload["containers"].append({
                "name": container.name,
                "image": container.image,
            })

        for container in (spec.containers or []) + (spec.init_containers or []):
            for env_from in container.env_from or []:
                if env_from.config_map_ref:
                    workload["config_dependencies"].append({
                        "kind": "ConfigMap",
                        "name": env_from.config_map_ref.name,
                        "source": "envFrom",
                    })
                if env_from.secret_ref:
                    workload["config_dependencies"].append({
                        "kind": "Secret",
                        "name": env_from.secret_ref.name,
                        "source": "envFrom",
                    })

            for env in container.env or []:
                if env.value_from and env.value_from.config_map_key_ref:
                    ref = env.value_from.config_map_key_ref
                    workload["config_dependencies"].append({
                        "kind": "ConfigMap",
                        "name": ref.name,
                        "key": ref.key,
                        "source": "env.valueFrom",
                    })
                if env.value_from and env.value_from.secret_key_ref:
                    ref = env.value_from.secret_key_ref
                    workload["config_dependencies"].append({
                        "kind": "Secret",
                        "name": ref.name,
                        "key": ref.key,
                        "source": "env.valueFrom",
                    })

        for volume in spec.volumes or []:
            if volume.config_map:
                workload["config_dependencies"].append({
                    "kind": "ConfigMap",
                    "name": volume.config_map.name,
                    "source": "volume",
                })
            if volume.secret:
                workload["config_dependencies"].append({
                    "kind": "Secret",
                    "name": volume.secret.secret_name,
                    "source": "volume",
                })

        report["workloads"].append(workload)

        # Kubernetes owner reference establishes ReplicaSet/Pod ownership.
        report["relationships"].append({
            "from": f"Deployment/{deployment_name}",
            "to": f"PodTemplate/{deployment_name}",
            "relationship": "defines",
            "evidence": "deployment.spec.template",
            "confidence": "confirmed",
        })

        for dependency in workload["config_dependencies"]:
            report["relationships"].append({
                "from": f"Deployment/{deployment_name}",
                "to": f'{dependency["kind"]}/{dependency["name"]}',
                "relationship": "references",
                "evidence": dependency["source"],
                "confidence": "configured",
            })

        report["relationships"].append({
            "from": f"Deployment/{deployment_name}",
            "to": f'ServiceAccount/{workload["service_account"]}',
            "relationship": "uses",
            "evidence": "deployment.spec.template.spec.serviceAccountName",
            "confidence": "configured",
        })

    # Services and actual EndpointSlice-backed endpoints.
    services = v1.list_namespaced_service(namespace)
    endpoint_slices = client.DiscoveryV1Api().list_namespaced_endpoint_slice(
        namespace
    )

    slices_by_service = {}
    for endpoint_slice in endpoint_slices.items:
        service_name = (
            endpoint_slice.metadata.labels or {}
        ).get("kubernetes.io/service-name")

        if service_name:
            slices_by_service.setdefault(service_name, []).extend(
                endpoint_slice.endpoints or []
            )

    for service in services.items:
        service_name = service.metadata.name
        selector = service.spec.selector or {}
        endpoints = slices_by_service.get(service_name, [])

        ready_addresses = [
            address
            for endpoint in endpoints
            if endpoint.conditions is None
            or endpoint.conditions.ready is not False
            for address in (endpoint.addresses or [])
        ]

        report["services"].append({
            "name": service_name,
            "type": service.spec.type,
            "selector": selector,
            "ready_endpoint_addresses": ready_addresses,
        })

        # A selector match is a configured relationship, not proof of
        # application traffic. Verify endpoint membership using pod labels.
        if selector:
            pods = v1.list_namespaced_pod(namespace, label_selector=",".join(
                f"{key}={value}" for key, value in selector.items()
            ))

            for pod in pods.items:
                report["relationships"].append({
                    "from": f"Service/{service_name}",
                    "to": f"Pod/{pod.metadata.name}",
                    "relationship": "selector_matches",
                    "evidence": "service.spec.selector matches pod.metadata.labels",
                    "confidence": "configured",
                    "pod_phase": pod.status.phase,
                })

        if not ready_addresses:
            report["relationships"].append({
                "from": f"Service/{service_name}",
                "to": "ReadyEndpoint",
                "relationship": "has_no_confirmed_ready_endpoint",
                "evidence": "EndpointSlice conditions",
                "confidence": "observed",
            })

    # Ingress routes to Services; it does not prove end-to-end reachability.
    ingresses = networking.list_namespaced_ingress(namespace)

    for ingress in ingresses.items:
        ingress_name = ingress.metadata.name
        rules = []

        for rule in ingress.spec.rules or []:
            http_paths = []

            if rule.http:
                for path in rule.http.paths or []:
                    backend_service = (
                        path.backend.service.name
                        if path.backend and path.backend.service
                        else None
                    )

                    http_paths.append({
                        "path": path.path,
                        "service": backend_service,
                        "port": (
                            path.backend.service.port.number
                            if path.backend
                            and path.backend.service
                            and path.backend.service.port
                            else None
                        ),
                    })

                    if backend_service:
                        report["relationships"].append({
                            "from": f"Ingress/{ingress_name}",
                            "to": f"Service/{backend_service}",
                            "relationship": "routes_to",
                            "evidence": "ingress.spec.rules.http.paths.backend",
                            "confidence": "configured",
                        })

            rules.append({
                "host": rule.host,
                "paths": http_paths,
            })

        report["ingresses"].append({
            "name": ingress_name,
            "rules": rules,
        })

    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Read-only Kubernetes dependency analyzer"
    )
    parser.add_argument(
        "--namespace",
        default="payments",
        help="Namespace to inspect (default: payments)",
    )
    args = parser.parse_args()

    load_kubernetes_config()

    try:
        result = analyze_dependencies(args.namespace)
        print(json.dumps(result, indent=2))
    except Exception as exc:
        raise SystemExit(
            f"Dependency analysis failed: {type(exc).__name__}: {exc}"
        )

