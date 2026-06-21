#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
from pybatfish.client.session import Session

def validate_bgp(config_dir, local_asn, metadata_file):
    # Initialize Batfish session
    # Note: Change host="localhost" if your Batfish container is running elsewhere
    bf = Session(host="10.158.98.15")
    bf.set_network("bgp_validation_network")
    
    print(f"Initializing Batfish snapshot from {config_dir}...")
    bf.init_snapshot(config_dir, name="bgp_snapshot", overwrite=True)
    
    violations = []

    # 1. Test Configuration Syntax Correctness
    print("Checking configuration syntax...")
    init_issues = bf.q.initIssues().answer().frame()
    if not init_issues.empty:
        # Filter for parse errors or warnings
        errors = init_issues[init_issues['Type'].isin(['Parse Error', 'Parse Warning'])]
        for _, row in errors.iterrows():
            node = row.get('Nodes', 'Unknown')
            details = row.get('Details', 'No details provided')
            violations.append(f"Syntax/Parse Issue on node(s) {node}: {details}")

    # 2. Test BGP Peering Configuration for Local AS
    print(f"Checking BGP Peering Configuration for Local ASN {local_asn}...")
    bgp_peers = bf.q.bgpPeerConfiguration().answer().frame()
    if bgp_peers.empty:
        violations.append("No BGP peering configurations found in the snapshot.")
    else:
        local_bgp_peers = bgp_peers[bgp_peers['Local_AS'] == local_asn]
        if local_bgp_peers.empty:
            violations.append(f"No BGP peering configurations found specifically for local ASN {local_asn}.")
        else:
            for _, row in local_bgp_peers.iterrows():
                node = row.get('Node')
                remote_as = row.get('Remote_AS')
                if not row.get('Remote_IP'):
                    violations.append(f"Misconfiguration: Missing Remote IP for peer on node {node}.")
                if not remote_as:
                    violations.append(f"Misconfiguration: Missing Remote AS for peer on node {node}.")

    # 3. Test BGP Session Compatibility
    print("Checking BGP Session Compatibility...")
    compat = bf.q.bgpSessionCompatibility().answer().frame()
    if not compat.empty:
        # A compatible session should have a Configured_Status of 'UNIQUE_MATCH'
        incompatible = compat[compat['Configured_Status'] != 'UNIQUE_MATCH']
        for _, row in incompatible.iterrows():
            node = row.get('Node')
            remote_ip = row.get('Remote_IP')
            status = row.get('Configured_Status')
            violations.append(f"Compatibility Issue: Node {node} session to {remote_ip} has status '{status}'.")

    # 4. Test BGP Session Status
    print("Checking BGP Session Status...")
    status_df = bf.q.bgpSessionStatus().answer().frame()
    if not status_df.empty:
        # Check if the session was successfully ESTABLISHED
        not_established = status_df[status_df['Established_Status'] != 'ESTABLISHED']
        for _, row in not_established.iterrows():
            node = row.get('Node')
            remote_ip = row.get('Remote_IP')
            est_status = row.get('Established_Status')
            violations.append(f"Status Issue: Node {node} session to {remote_ip} failed to establish (Status: {est_status}).")
    else:
        violations.append("No BGP session status data could be computed (likely due to severe topology/config issues).")

    # Compile the final evaluation
    evaluation = {
        "status": "PASS" if len(violations) == 0 else "FAIL",
        "num_violations": len(violations),
        "violations": violations
    }

    # Determine output path (same directory as metadata_file)
    meta_path = Path(metadata_file)
    out_dir = meta_path.parent
    out_dir.mkdir(parents=True, exist_ok=True) # Ensure the directory exists
    out_file = out_dir / "01_batfish_validation_result.json"
    
    # Write to JSON
    with open(out_file, 'w') as f:
        json.dump(evaluation, f, indent=4)
        
    print(f"\nValidation Complete. Result: {evaluation['status']}")
    print(f"Output written to: {out_file.absolute()}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate BGP configs using PyBatfish.")
    parser.add_argument("--config-dir", required=True, help="Directory containing router configuration files")
    parser.add_argument("--local-asn", required=True, type=int, help="Local ASN to validate")
    parser.add_argument("--metadata-file", required=True, help="Path to the metadata file")
    
    args = parser.parse_args()
    
    validate_bgp(args.config_dir, args.local_asn, args.metadata_file)