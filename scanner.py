```python
# scanner.py
"""
Modern Port Scanner Module for RECON Toolkit
"""

import socket
import asyncio
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
import concurrent.futures
from contextlib import suppress

@dataclass
class PortResult:
    """Data class to represent port scan results"""
    port: int
    service: str
    state: str
    banner: Optional[str] = None

class ModernPortScanner:
    """
    Modern asynchronous port scanner with advanced features
    """

    def __init__(self, timeout: float = 5.0, max_workers: int = 100):
        self.timeout = timeout
        self.max_workers = max_workers
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

    async def scan_port(self, host: str, port: int) -> PortResult:
        """
        Asynchronously scan a single port
        
        Args:
            host (str): Target host
            port (int): Port to scan
            
        Returns:
            PortResult: Scan result object
        """
        try:
            # Create socket with timeout
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Attempt connection
            result = sock.connect_ex((host, port))
            sock.close()
            
            # Determine state and service
            state = "open" if result == 0 else "closed"
            service = self._get_service_name(port) if state == "open" else "unknown"
            banner = await self._get_banner(host, port) if state == "open" else None
            
            return PortResult(port=port, service=service, state=state, banner=banner)
            
        except Exception as e:
            return PortResult(port=port, service="unknown", state="error", banner=str(e))

    async def scan_host(self, host: str, ports: List[int]) -> Dict[str, any]:
        """
        Scan multiple ports on a single host
        
        Args:
            host (str): Target host
            ports (List[int]): List of ports to scan
            
        Returns:
            Dict[str, any]: Scan results dictionary
        """
        # Create tasks for all ports
        tasks = [self.scan_port(host, port) for port in ports]
        
        # Execute all scans concurrently
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        open_ports = []
        closed_ports = []
        error_ports = []
        
        for result in results:
            if isinstance(result, PortResult):
                if result.state == "open":
                    open_ports.append(result)
                elif result.state == "closed":
                    closed_ports.append(result)
                else:
                    error_ports.append(result)
            else:
                # Handle exceptions
                error_ports.append(PortResult(port=0, service="unknown", state="error", banner=str(result)))
        
        return {
            "host": host,
            "open_ports": [port.__dict__ for port in open_ports],
            "closed_ports": [port.__dict__ for port in closed_ports],
            "error_ports": [port.__dict__ for port in error_ports],
            "timestamp": datetime.now().isoformat()
        }

    def _get_service_name(self, port: int) -> str:
        """Get service name from port number"""
        services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            5432: "PostgreSQL",
            11211: "Memcached"
        }
        return services.get(port, "unknown")

    async def _get_banner(self, host: str, port: int) -> Optional[str]:
        """Get banner information from open port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((host, port))
            
            # Try to read banner
            data = sock.recv(1024)
            sock.close()
            
            return data.decode('utf-8', errors='ignore').strip()
        except:
            return None

    def scan_ports(self, host: str, ports: str = '1-1000') -> Dict[str, any]:
        """
        Scan ports on a host with modern async approach
        
        Args:
            host (str): Host to scan
            ports (str): Port range or comma-separated list
            
        Returns:
            Dict[str, any]: Formatted scan results
        """
        # Parse port ranges and lists
        port_list = self._parse_ports(ports)
        
        # Create event loop for async execution
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
        # Run the async scan
        results = loop.run_until_complete(self.scan_host(host, port_list))
        
        return self._format_results(results)

    def _parse_ports(self, ports: str) -> List[int]:
        """Parse port string into list of integers"""
        result = []
        
        if ',' in ports:
            # Comma-separated list
            for port_str in ports.split(','):
                port_str = port_str.strip()
                if '-' in port_str:
                    start, end = map(int, port_str.split('-'))
                    result.extend(range(start, end + 1))
                else:
                    result.append(int(port_str))
        elif '-' in ports:
            # Range
            start, end = map(int, ports.split('-'))
            result = list(range(start, end + 1))
        else:
            # Single port or single range
            try:
                result.append(int(ports))
            except ValueError:
                result.extend([1, 2, 3, 4, 5])  # Default to first 5 ports
        
        return result

    def _format_results(self, results: Dict[str, any]) -> str:
        """
        Format scan results into readable string output
        
        Args:
            results (Dict[str, any]): Scan results
            
        Returns:
            str: Formatted results
        """
        output = f"Port Scan Results for {results['host']}\n"
        output += "=" * 50 + "\n\n"
        
        open_ports = results.get("open_ports", [])
        closed_ports = results.get("closed_ports", [])
        error_ports = results.get("error_ports", [])
        
        # Format open ports
        if open_ports:
            output += "Open Ports:\n"
            for port_result in open_ports:
                banner_info = f" ({port_result['banner']})" if port_result['banner'] else ""
                output += f"  {port_result['port']} ({port_result['service']}){banner_info}\n"
        else:
            output += "Open Ports: None\n"
            
        # Format closed ports
        if closed_ports:
            output += "\nClosed Ports:\n"
            for port_result in closed_ports:
                output += f"  {port_result['port']} ({port_result['service']})\n"
        else:
            output += "\nClosed Ports: None\n"
            
        # Format error ports
        if error_ports:
            output += "\nError Ports:\n"
            for port_result in error_ports:
                output += f"  {port_result['port']} ({port_result['state']}) - {port_result.get('banner', 'Unknown Error')}\n"
        
        return output

# Convenience function for simple use cases
def port_scan(host: str, ports: str = '1-1000', timeout: float = 5.0) -> str:
    """
    Simple interface to scan ports
    
    Args:
        host (str): Host to scan
        ports (str): Port range or comma-separated list
        timeout (float): Timeout in seconds
        
    Returns:
        str: Formatted scan results
    """
    scanner = ModernPortScanner(timeout=timeout)
    return scanner.scan_ports(host, ports)

# Example usage
if __name__ == "__main__":
    # Simple scan
    result = port_scan("google.com")
    print(result)
    
    # Scan specific ports
    result = port_scan("example.com", "80,443,22")
    print(result)
```
