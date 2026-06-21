#!/usr/bin/env python3

import argparse
import json
import random
from pathlib import Path

def create_record(asn, name, max_prefixes):
    """
    Generate a PeeringDB-style network record.
    Uses the max-prefixes value provided from the input JSON.
    """
    network_name = name if name else f"AS{asn}"
    website = f"https://{network_name.lower().replace('-', '')}.example.net"
    irr = f"AS-{network_name}"

    # Use the max-prefixes from the JSON for v4
    v4_max = max_prefixes
    # Calculate v6 max-prefixes based on v4 (25% rule)
    v6_max = int(v4_max * 0.25) 

    return {
        "id": asn,
        "org_id": asn,
        "name": network_name,
        "aka": "",
        "name_long": network_name,
        "asn": asn,
        "website": website,
        "irr_as_set": irr,
        "looking_glass": "",
        "route_server": "",
        "policy_general": "Open",
        "policy_locations": "Global",
        "policy_ratio": "Not Required",
        "policy_contracts": "Not Required",
        "allow_ixp_update": False,
        "info_types": ["NSP"],
        "info_prefixes4": v4_max,
        "info_prefixes6": v6_max,
        "info_traffic": "1-5Gbps",
        "info_ratio": "Balanced",
        "info_scope": "Regional",
        "info_unicast": True,
        "info_multicast": True,
        "info_ipv6": True,
        "status": "ok"
    }

def main():
    parser = argparse.ArgumentParser(
        description="Generate PeeringDB JSON records using max-prefixes from input."
    )

    parser.add_argument(
        "input_file",
        help="Path to the JSON file containing ASN, Name, and max-prefixes data"
    )

    parser.add_argument(
        "--seed",
        type=int,
        required=False, # Made optional since we aren't using random for prefixes anymore
        help="Seed for the random number generator (legacy)"
    )

    parser.add_argument(
        "--output-dir",
        default="peeringdb_records",
        help="Output directory"
    )

    args = parser.parse_args()

    # Seed the RNG for reproducibility (if still needed elsewhere)
    if args.seed is not None:
        random.seed(args.seed)

    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: File {args.input_file} not found.")
        return

    with open(input_path, "r") as f:
        network_data = json.load(f)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Sort keys to ensure consistent order
    for name in sorted(network_data.keys()):
        details = network_data[name]
        if isinstance(details, dict) and "asn" in details:
            asn = details["asn"]
            
            # Extract max-prefixes from the JSON, default to 100 if not present
            max_prefixes = details.get("max-prefixes", 100) 
            
            record = create_record(asn, name, max_prefixes)
            
            filename = output_dir / f"AS{asn}.json"
            with open(filename, "w") as f:
                json.dump(record, f, indent=4)
            
            print(f"Generated {filename} (V4 Max: {record['info_prefixes4']})")

if __name__ == "__main__":
    main()