# RECON Toolkit

A comprehensive Python-based reconnaissance toolkit for network and web application analysis.

## Features

- Whois Lookup: Domain registration information retrieval
- DNS Lookup: DNS record enumeration 
- Port Scanner: Network port scanning capabilities
- Subdomain Finder: Comprehensive subdomain discovery
- HTTP Headers Checker: Security header analysis
- SSL Checker: SSL/TLS certificate evaluation

## Quick Start

### Installation

```bash
git clone https://github.com/alexrobindev/recon-toolkit.git
cd recon-toolkit
pip install -r requirements.txt
```

### Usage Examples

```bash
# Whois Lookup
recon whois example.com

# DNS Lookup  
recon dns example.com

# Port Scan
recon scan example.com

# Subdomain Finder
recon subfinder example.com

# HTTP Headers Check
recon http example.com

# SSL Checker
recon ssl example.com
```

## Installation

### From Source:
```bash
git clone https://github.com/yourusername/recon-toolkit.git
cd recon-toolkit
pip install -e .
```

### Using pip:
```bash
pip install recon-toolkit
```

## Dependencies

- Python 3.7+
- requests>=2.28.1
- python-whois>=0.7.3
- dnspython>=2.3.0
- nmap==0.7.4
- cryptography>=41.0.5
- httpx>=0.24.0

Install requirements with:
```bash
pip install -r requirements.txt
```

## License

MIT License

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/AmazingFeature`
3. Commit changes: `git commit -m 'Add some AmazingFeature'`
4. Push to the branch: `git push origin feature/AmazingFeature`
5. Open a pull request

## Contact

Created by Alex Robin - @alexrobindev
