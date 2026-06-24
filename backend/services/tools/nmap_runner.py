"""
tools/nmap_runner.py — Session 5: Nmap Tool Wrapper

Network scanning tool. Returns typed ScanResult objects.
Runs as a tool call, not an agent.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

from backend.models.agent_outputs import ScanResult

logger = logging.getLogger(__name__)


def run_nmap(
    host: str,
    ports: str = "1-1000",
    scan_type: str = "-sV",
    timeout: int = 120,
    additional_args: Optional[list[str]] = None,
) -> ScanResult:
    """
    Run Nmap scan on a target host.
    
    Args:
        host: Target host/IP
        ports: Port specification (e.g. "80,443" or "1-1000")
        scan_type: Nmap scan type flag (-sV, -sS, -sT, etc.)
        timeout: Max seconds for the scan
        additional_args: Extra nmap arguments
    
    Returns:
        ScanResult with discovered ports and services
    """
    with tempfile.NamedTemporaryFile(
        suffix=".xml", delete=False, prefix="nmap_"
    ) as tmp:
        xml_output = tmp.name
    
    cmd = [
        "nmap",
        scan_type,
        "-p", ports,
        "-oX", xml_output,
        "--host-timeout", f"{timeout}s",
    ]
    
    if additional_args:
        cmd.extend(additional_args)
    
    cmd.append(host)
    
    logger.info("Running Nmap: %s", " ".join(cmd[:6]))
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 30,
        )
    except FileNotFoundError:
        logger.error("Nmap not found. Install with: apt-get install nmap")
        return ScanResult(host=host, ports=[], scan_time_seconds=0)
    except subprocess.TimeoutExpired:
        logger.error("Nmap timed out after %ds", timeout)
        return ScanResult(host=host, ports=[], scan_time_seconds=0)
    
    try:
        return _parse_nmap_xml(xml_output, host)
    except Exception as e:
        logger.error("Failed to parse Nmap output: %s", e)
        return ScanResult(host=host, ports=[], scan_time_seconds=0)
    finally:
        Path(xml_output).unlink(missing_ok=True)


def _parse_nmap_xml(xml_path: str, host: str) -> ScanResult:
    """Parse Nmap XML output into a ScanResult."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    
    ports: list[dict[str, Any]] = []
    services: list[dict[str, str]] = []
    os_detection: Optional[str] = None
    scan_time = 0.0
    
    # Parse scan timing
    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            elapsed = finished.get("elapsed", "0")
            scan_time = float(elapsed)
    
    # Parse host results
    for host_elem in root.findall("host"):
        # OS detection
        os_elem = host_elem.find("os")
        if os_elem is not None:
            osmatch = os_elem.find("osmatch")
            if osmatch is not None:
                os_detection = osmatch.get("name", "")
        
        # Ports
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                port_info: dict[str, Any] = {
                    "port": int(port_elem.get("portid", 0)),
                    "protocol": port_elem.get("protocol", "tcp"),
                }
                
                state = port_elem.find("state")
                if state is not None:
                    port_info["state"] = state.get("state", "unknown")
                    port_info["reason"] = state.get("reason", "")
                
                service = port_elem.find("service")
                if service is not None:
                    port_info["service"] = service.get("name", "")
                    port_info["product"] = service.get("product", "")
                    port_info["version"] = service.get("version", "")
                    port_info["extra_info"] = service.get("extrainfo", "")
                    
                    services.append({
                        "port": str(port_info["port"]),
                        "service": service.get("name", ""),
                        "product": service.get("product", ""),
                        "version": service.get("version", ""),
                    })
                
                ports.append(port_info)
    
    return ScanResult(
        host=host,
        ports=ports,
        os_detection=os_detection,
        services=services,
        scan_time_seconds=scan_time,
    )
