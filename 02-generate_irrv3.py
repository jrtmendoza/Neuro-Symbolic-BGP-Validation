#!/usr/bin/env python3

"""
Generate synthetic IRR RPSL objects (aut-num, as-set, route-set)
based on an input JSON file containing ASN, IP, and Prefix data.

Example JSON format:
{
    "TRANSPAC": {
        "asn": 22388,
        "peer": "apanjp-7600-edge-04",
        "peer_ip": "203.181.248.1",
        "local_ip": "203.181.248.2",
        "max-prefixes": 100,
        "prefixes": [
            "202.90.128.0/19"
        ]
    }
}
"""

import argparse
import json
import ipaddress
import random
from pathlib import Path

def random_prefix():
    """Generate a random IPv4 prefix for fallback purposes."""
    prefix_len = random.randint(16, 24)
    network = ipaddress.IPv4Network(
        (random.randint(0, 2**32 - 1), prefix_len),
        strict=False
    )
    return str(network)

def generate_as_set(asn, custom_name):
    """Generate an AS-SET using the provided name."""
    as_set_name = f"AS-{custom_name}-{asn}"
    member_count = random.randint(5, 20)
    members = {f"AS{asn}"}

    while len(members) < member_count:
        members.add(f"AS{random.randint(1, 65534)}")

    return as_set_name, sorted(members)

def generate_route_set(asn, custom_name, provided_prefixes):
    """Generate a ROUTE-SET using the specific prefixes from the JSON."""
    route_set_name = f"RS-{custom_name}-{asn}"
    routes = set(provided_prefixes)

    # Fallback to random prefixes if the JSON didn't contain any
    if not routes:
        route_count = random.randint(5, 20)
        while len(routes) < route_count:
            routes.add(random_prefix())

    return route_set_name, sorted(routes)

def format_as_set(name, members):
    member_text = ",\n                ".join(members)
    return f"""as-set:         {name}
descr:          Synthetic AS-SET
members:        {member_text}
admin-c:        TEST-NOC
tech-c:         TEST-NOC
mnt-by:         MAINT-TEST
source:         TEST
"""

def format_route_set(name, routes):
    route_text = ",\n                ".join(routes)
    return f"""route-set:      {name}
descr:          Synthetic ROUTE-SET
members:        {route_text}
admin-c:        TEST-NOC
tech-c:         TEST-NOC
mnt-by:         MAINT-TEST
source:         TEST
"""

def format_autnum(asn, as_set_name, details):
    """Format the aut-num object, utilizing other JSON metadata for context."""
    # Use real JSON details to add descriptive remarks
    peer_name = details.get("peer", "Unknown Peer")
    peer_ip = details.get("peer_ip", "Unknown IP")
    local_ip = details.get("local_ip", "Unknown Local IP")
    max_pfx = details.get("max-prefixes", "N/A")

    remarks = (
        f"remarks:        Peering Node: {peer_name}\n"
        f"remarks:        Peer IP: {peer_ip} | Local IP: {local_ip}\n"
        f"remarks:        Max-Prefixes: {max_pfx}"
    )

    # Keep synthetic imports/exports for RPSL completeness, but attach the real remarks
    peers = random.sample(range(1, 65535), random.randint(3, 8))
    imports = "\n".join(f"import:         from AS{peer} accept ANY" for peer in peers)
    exports = "\n".join(f"export:         to AS{peer} announce {as_set_name}" for peer in peers)

    return f"""aut-num:        AS{asn}
as-name:        AS{asn}
descr:          Autonomous System for {as_set_name}
{remarks}

{imports}

{exports}

admin-c:        TEST-NOC
tech-c:         TEST-NOC
mnt-by:         MAINT-TEST
source:         TEST
"""

def generate_irr_content(asn, custom_name, details):
    as_set_name, members = generate_as_set(asn, custom_name)
    
    # Extract prefixes safely from the details dictionary
    prefixes = details.get("prefixes", [])
    route_set_name, routes = generate_route_set(asn, custom_name, prefixes)

    content = "\n".join([
        format_autnum(asn, as_set_name, details),
        "",
        format_as_set(as_set_name, members),
        "",
        format_route_set(route_set_name, routes)
    ])
    return content

def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic IRR RPSL objects from a JSON file"
    )

    parser.add_argument(
        "input_file",
        help="Path to the JSON file containing network data"
    )

    parser.add_argument(
        "--output-dir",
        default="irr_objects",
        help="Output directory"
    )

    args = parser.parse_args()

    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: File {args.input_file} not found.")
        return

    with open(input_path, "r") as f:
        try:
            network_data = json.load(f)
        except json.JSONDecodeError:
            print(f"Error: Failed to decode JSON from {args.input_file}")
            return

    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)

    for name, details in network_data.items():
        if isinstance(details, dict) and "asn" in details:
            asn = details["asn"]
            clean_name = name.upper().replace(" ", "-")
            
            # Pass the entire details dictionary to extract extra context
            content = generate_irr_content(asn, clean_name, details)
            filename = output_dir / f"AS{asn}.rpsl"

            with open(filename, "w") as f:
                f.write(content)

            print(f"Generated {filename} for {clean_name} (Used {len(details.get('prefixes', []))} provided prefixes)")
        else:
            print(f"Skipping entry '{name}': No 'asn' found.")

if __name__ == "__main__":
    main()