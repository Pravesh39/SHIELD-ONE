#!/usr/bin/env python3
"""SHIELD-ONE: Core module for the all-in-one cybersecurity tool.
Inspired by ARTEX dual-graph architecture.
"""

import asyncio
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("shield-one")

DEFAULT_CONFIG = {
    "db_path": "data/shieldone.db",
    "scan_timeout": 300,
    "max_workers": 4,
    "log_level": "INFO",
    "ui_host": "127.0.0.1",
    "ui_port": 8080,
    "temp_dir": "temp",
    "evidence_dir": "evidence",
}


class ShieldOneConfig:
    """Configuration manager for SHIELD-ONE."""

    def __init__(self, config_path: Optional[str] = None):
        self.config = DEFAULT_CONFIG.copy()
        self.config_path = config_path
        if config_path and Path(config_path).exists():
            with open(config_path) as f:
                user_config = json.load(f)
                self.config.update(user_config)

    def get(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.config[key] = value


class ScannerResult:
    """Result object from a scanner run."""

    def __init__(self, scanner_name: str, target: str, status: str = "completed", 
                 findings: Optional[List[Dict]] = None, 
                 evidence: Optional[List[Dict]] = None,
                 duration: Optional[float] = None, 
                 error: Optional[str] = None):
        self.scanner_name = scanner_name
        self.target = target
        self.status = status
        self.findings = findings or []
        self.evidence = evidence or []
        self.duration = duration
        self.error = error

    def to_dict(self) -> Dict:
        return {
            "scanner": self.scanner_name,
            "target": self.target,
            "status": self.status,
            "findings": self.findings,
            "evidence": self.evidence,
            "duration": self.duration,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "ScannerResult":
        return cls(
            scanner_name=data.get("scanner", ""),
            target=data.get("target", ""),
            status=data.get("status", "completed"),
            findings=data.get("findings", []),
            evidence=data.get("evidence", []),
            duration=data.get("duration"),
            error=data.get("error"),
        )


class AssetGraph:
    """Dual-graph architecture: Asset graph (shared, globally scoped).

    Structure: root_domain -> subdomain -> ip -> service -> endpoint
    """

    def __init__(self):
        self.assets: Dict[str, Dict] = {}
        self.graph_edges: Dict[str, List[str]] = {}

    def add_domain(self, domain: str, metadata: Optional[Dict] = None) -> str:
        if domain not in self.assets:
            self.assets[domain] = {
                "type": "root_domain",
                "value": domain,
                "metadata": metadata or {},
                "subdomains": [],
            }
            self.graph_edges[domain] = []
        return domain

    def add_subdomain(self, domain: str, subdomain: str, metadata: Optional[Dict] = None) -> str:
        if domain not in self.assets:
            self.add_domain(domain)
        if subdomain not in [s["value"] for s in self.assets[domain].get("subdomains", [])]:
            self.assets[domain].setdefault("subdomains", []).append({"value": subdomain, "metadata": metadata or {}})
        full_key = f"{domain}:{subdomain}"
        if full_key not in self.assets:
            self.assets[full_key] = {
                "type": "subdomain",
                "value": subdomain,
                "parent": domain,
                "metadata": metadata or {},
                "services": [],
            }
            self.graph_edges[full_key] = []
        return full_key

    def add_service(self, domain: str, subdomain: str, service: str, port: int, 
                    metadata: Optional[Dict] = None) -> str:
        key = f"{domain}:{subdomain}"
        if key not in self.assets:
            key = self.add_subdomain(domain, subdomain)
        service_key = f"{service}:{port}"
        if service_key not in self.assets[key].get("services", []):
            self.assets[key].setdefault("services", []).append(service_key)
            full_key = f"{key}:{service_key}"
            if full_key not in self.assets:
                self.assets[full_key] = {
                    "type": "service",
                    "value": f"{service}:{port}",
                    "parent": key,
                    "endpoints": [],
                    "metadata": metadata or {},
                }
                self.graph_edges[full_key] = []
        return full_key

    def add_endpoint(self, domain: str, subdomain: str, service: str, port: int, 
                     endpoint: str, metadata: Optional[Dict] = None) -> str:
        key = f"{domain}:{subdomain}"
        service_key = f"{service}:{port}"
        full_key = f"{key}:{service_key}"

        if full_key not in self.assets:
            key = self.add_subdomain(domain, subdomain)
            service_key = f"{service}:{port}"
            full_key = f"{key}:{service_key}"
            if full_key not in self.assets:
                self.assets[full_key] = {
                    "type": "service",
                    "value": f"{service}:{port}",
                    "parent": key,
                    "endpoints": [],
                    "metadata": metadata or {},
                }

        if endpoint not in self.assets[full_key].get("endpoints", []):
            self.assets[full_key].setdefault("endpoints", []).append(endpoint)

        return full_key

    def get_asset(self, key: str) -> Optional[Dict]:
        return self.assets.get(key)

    def list_assets(self) -> List[Dict]:
        return list(self.assets.values())


class ExplorationGraph:
    """Per-task exploration graph (advance chain).

    Structure: goal -> intent -> fact -> finding -> evidence
    """

    def __init__(self, task_id: str):
        self.task_id = task_id
        self.nodes: Dict[str, Dict] = {}
        self.edges: Dict[str, List[str]] = {}
        self._node_counter = 0

    def _new_node_id(self) -> str:
        node_id = f"node_{self._node_counter}"
        self._node_counter += 1
        return node_id

    def add_goal(self, goal: str) -> str:
        node_id = self._new_node_id()
        self.nodes[node_id] = {
            "id": node_id,
            "type": "goal",
            "data": goal,
        }
        self.edges[node_id] = []
        return node_id

    def add_intent(self, from_node: str, intent: str) -> str:
        node_id = self._new_node_id()
        self.nodes[node_id] = {
            "id": node_id,
            "type": "intent",
            "data": intent,
        }
        if from_node in self.edges:
            self.edges[from_node].append(node_id)
        else:
            self.edges[from_node] = [node_id]
        return node_id

    def add_fact(self, from_node: str, fact: str) -> str:
        node_id = self._new_node_id()
        self.nodes[node_id] = {
            "id": node_id,
            "type": "fact",
            "data": fact,
        }
        if from_node in self.edges:
            self.edges[from_node].append(node_id)
        else:
            self.edges[from_node] = [node_id]
        return node_id

    def add_finding(self, from_node: str, finding: Dict) -> str:
        node_id = self._new_node_id()
        self.nodes[node_id] = {
            "id": node_id,
            "type": "finding",
            "data": finding,
        }
        if from_node in self.edges:
            self.edges[from_node].append(node_id)
        else:
            self.edges[from_node] = [node_id]
        return node_id

    def add_evidence(self, from_node: str, evidence: Dict) -> str:
        node_id = self._new_node_id()
        self.nodes[node_id] = {
            "id": node_id,
            "type": "evidence",
            "data": evidence,
        }
        if from_node in self.edges:
            self.edges[from_node].append(node_id)
        else:
            self.edges[from_node] = [node_id]
        return node_id

    def get_traversal_path(self, start: str = None) -> List[str]:
        if start is None:
            for node_id, node in self.nodes.items():
                if node["type"] == "goal":
                    start = node_id
                    break
        if not start or start not in self.nodes:
            return []
        path = []
        current = start
        visited = set()
        while current and current not in visited:
            visited.add(current)
            path.append(current)
            next_nodes = self.edges.get(current, [])
            if next_nodes:
                current = next_nodes[0]
            else:
                break
        return path


class ScannerEngine:
    """Base class for all scanner engines."""

    def __init__(self, name: str, config: ShieldOneConfig):
        self.name = name
        self.config = config

    async def scan(self, target: str, **kwargs) -> ScannerResult:
        raise NotImplementedError("Subclasses must implement scan()")

    def validate_target(self, target: str) -> bool:
        return bool(target and target.strip())

    def get_name(self) -> str:
        return self.name


__all__ = [
    "ShieldOneConfig",
    "ScannerResult",
    "AssetGraph",
    "ExplorationGraph",
    "ScannerEngine",
]
