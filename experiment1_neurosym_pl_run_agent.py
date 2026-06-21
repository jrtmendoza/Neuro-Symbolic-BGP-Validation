#!/usr/bin/env python3
import argparse
import json
import os
import re
from pathlib import Path
import pandas as pd
from pybatfish.client.session import Session

# Haystack 2.3 Agent Imports
from haystack.components.agents import Agent
from haystack.tools import tool
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.utils import Secret
from haystack.components.generators.utils import print_streaming_chunk


# ---------------------------------------------------------
# Helper: RPSL & Regex Parsers
# ---------------------------------------------------------
def _parse_rpsl_to_dict(rpsl_text: str) -> dict:
    """
    Parses raw RPSL text into a structured dictionary of route/route-set prefixes.
    This replaces regex-only searching with a structured data model.
    """
    parsed_data = {"prefixes": set()}
    # Split by lines and identify potential prefix lines
    for line in rpsl_text.splitlines():
        line = line.strip()
        # Look for RPSL route object patterns
        if line.startswith("route:") or line.startswith("route6:"):
            prefix = line.split(":")[1].strip()
            parsed_data["prefixes"].add(prefix)
        # Handle members in a route-set
        elif line.startswith("members:"):
            # Clean up comma-separated members
            members = line.split(":", 1)[1].replace(",", " ").split()
            parsed_data["prefixes"].update(members)
    return parsed_data

def _extract_max_prefixes_from_raw(config_dir: str) -> dict:
    """
    Scans raw config files to find max-prefix limits associated with IPs.
    Returns a mapping of: { "filename": { "peer_ip": max_prefix_value } }
    """
    max_pref_map = {}
    # Matches common syntax like: neighbor 192.168.1.1 maximum-prefix 100
    pattern = re.compile(r"neighbor\s+([0-9.]+).*(?:maximum-prefix|prefix-limit maximum)\s+(\d+)")
    config_path = Path(config_dir) / 'configs'
    
    if not config_path.exists():
        return max_pref_map
        
    for file_path in config_path.glob("*"):
        if not file_path.is_file():
            continue
            
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                node_map = {}
                for line in f:
                    match = pattern.search(line)
                    if match:
                        ip, max_pref = match.groups()
                        node_map[ip] = int(max_pref)
                if node_map:
                    max_pref_map[file_path.name] = node_map
        except Exception:
            pass
            
    return max_pref_map

def rpsl_to_json(file_path: Path) -> list:
    """Parses an RPSL file and turns it into a list of dictionaries."""
    objects = []
    current_obj = {}
    last_key = None
    
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip("\n")
            if not line.strip():
                if current_obj:
                    objects.append(current_obj)
                    current_obj = {}
                    last_key = None
                continue
            
            if line.startswith(" ") or line.startswith("\t"):
                if last_key and current_obj:
                    if isinstance(current_obj[last_key], list):
                        current_obj[last_key][-1] += f" {line.strip()}"
                    else:
                        current_obj[last_key] += f" {line.strip()}"
                continue
            
            parts = line.split(":", 1)
            if len(parts) == 2:
                key = parts[0].strip()
                value = parts[1].strip()
                if key in current_obj:
                    if isinstance(current_obj[key], list):
                        current_obj[key].append(value)
                    else:
                        current_obj[key] = [current_obj[key], value]
                else:
                    current_obj[key] = value
                last_key = key
                
    if current_obj:
        objects.append(current_obj)
    return objects

# ---------------------------------------------------------
# Agent Tools 
# ---------------------------------------------------------
    
@tool
def extract_netjson_bgp_configs(config_dir: str, local_asn: int) -> str:
    """
    Extracts BGP peer configurations and routing policies from raw router configurations 
    using Batfish, and serializes the data into a vendor-agnostic NetJSON format.

    :param config_dir: The exact path to the directory containing the router configuration files to be analyzed.
    :param local_asn: The integer value of the local Autonomous System Number (ASN) to filter the peers.
    :returns: A JSON-formatted string representing the NetJSON configuration of all local BGP routers.
    """
    try:
        # 1. Run the raw regex extractor to capture hardware limits Batfish might miss
        raw_max_prefixes = _extract_max_prefixes_from_raw(config_dir)

        # 2. Initialize Batfish Session
        bf = Session(host="10.158.98.15")
        bf.set_network("bgp_netjson_network")
        bf.init_snapshot(config_dir, name="bgp_snapshot", overwrite=True)

        # Query Batfish Models
        bgp_peers = bf.q.bgpPeerConfiguration(nodes='/edge/').answer().frame()
        named_structs = bf.q.namedStructures().answer().frame()

        netjson_inventory = {}

        # Filter the DataFrame for the Local ASN
        local_routers = bgp_peers[bgp_peers['Local_AS'] == local_asn]
        unique_nodes = local_routers['Node'].unique()

        for node in unique_nodes:
            node_name = str(node)
            node_peers = local_routers[local_routers['Node'] == node]
            
            # Map the batfish node name to the raw configuration filename dictionary
            node_file_key = next((k for k in raw_max_prefixes.keys() if node_name in k), None)
            node_max_prefixes = raw_max_prefixes.get(node_file_key, {}) if node_file_key else {}
            
            # Initialize the NetJSON structure
            device_config = {
                "type": "DeviceConfiguration",
                "general": {
                    "hostname": node_name,
                },
                "protocols": {
                    "bgp": {
                        "local_asn": local_asn,
                        "neighbors": [],
                        "policies": {
                            "route_maps": [],
                            "prefix_lists": []
                        }
                    }
                }
            }
            
            used_policies = set()

            # Populate Neighbors
            for _, row in node_peers.iterrows():
                import_policies = row.get("Import_Policy", [])
                export_policies = row.get("Export_Policy", [])
                
                in_policy = import_policies[0] if len(import_policies) > 0 else None
                out_policy = export_policies[0] if len(export_policies) > 0 else None
                
                if in_policy: used_policies.add(in_policy)
                if out_policy: used_policies.add(out_policy)

                remote_ip = str(row.get("Remote_IP", "")).split('/')[0]
                
                # Fetch explicit max-prefix mapping extracted from regex
                max_prefix_limit = node_max_prefixes.get(remote_ip)

                neighbor = {
                    "address": remote_ip,
                    "remote_asn": int(row.get("Remote_AS", 0)),
                    "description": str(row.get("Description", "")),
                    "address_families": {
                        "ipv4_unicast": {
                            "enabled": True,
                            "max_prefixes": max_prefix_limit,
                            "inbound_policy": in_policy,
                            "outbound_policy": out_policy
                        }
                    }
                }
                device_config["protocols"]["bgp"]["neighbors"].append(neighbor)

            # Populate Routing Policies
            node_structs = named_structs[named_structs['Node'] == node]
            for _, struct_row in node_structs.iterrows():
                struct_type = struct_row.get("Structure_Type")
                struct_name = struct_row.get("Structure_Name")
                
                if struct_name in used_policies and struct_type == "Route_Map":
                    device_config["protocols"]["bgp"]["policies"]["route_maps"].append({
                        "name": struct_name,
                        "batfish_definition": str(struct_row.get("Structure_Definition", {}))
                    })
                
                elif struct_type == "Route_Filter_List":
                    device_config["protocols"]["bgp"]["policies"]["prefix_lists"].append({
                        "name": struct_name,
                        "batfish_definition": str(struct_row.get("Structure_Definition", {}))
                    })

            netjson_inventory[node_name] = device_config

        return json.dumps({"netjson_configs": netjson_inventory}, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Extraction failed: {str(e)}"})


@tool
def extract_bgp_config(config_dir: str, batfish_host: str = "10.158.98.15") -> str:
    """
    Extracts the current BGP state and configurations from the router files. Call this tool first.
    """
    extracted_data = []
    try:
        raw_max_prefixes = _extract_max_prefixes_from_raw(config_dir)
        
        print(f"[*] Tool Executing: Initializing Batfish snapshot from {config_dir}...")
        bf = Session(host=batfish_host)
        bf.set_network("agentic_extraction_network")
        bf.init_snapshot(config_dir, name="agentic_snapshot", overwrite=True)
        
        bgp_peers = bf.q.bgpSessionCompatibility(nodes='/edge/').answer().frame()
        bgp_peers = bgp_peers[bgp_peers['Remote_AS'] != '7660'] 

        if not bgp_peers.empty:
            for _, row in bgp_peers.iterrows():
                node = str(row.get("Node"))
                peer_ip = str(row.get("Remote_IP"))
                remote_as = row.get("Remote_AS")
                remote_as_val = int(remote_as) if pd.notnull(remote_as) else None
                remote_node = row.get("Remote_Node")
                
                max_prefixes = -1
                for filename, ip_map in raw_max_prefixes.items():
                    if node.lower() in filename.lower():
                        if peer_ip in ip_map:
                            max_prefixes = ip_map[peer_ip]
                            break

                extracted_data.append({
                    "router_node": node,
                    "peer_ip": peer_ip,
                    "remote_node": remote_node,
                    "remote_as": remote_as_val,
                    "max_prefixes": max_prefixes
                })
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps(extracted_data, indent=2)


@tool
def load_asn_intent_data(asn_file: str) -> str:
    """Loads ASN intent data mapping ASNs to roles (customer, peer, transit)."""
    print(f"[*] Tool Executing: Loading ASN dataset from {asn_file}...")
    try:
        with open(asn_file, "r") as f:
            data = json.load(f)
            return json.dumps(data)
    except Exception as e:
        return json.dumps({"error": str(e)})


@tool
def load_peeringdb_data(peeringdb_dir: str) -> str:
    """Loads PeeringDB records containing registered max-prefix limits."""
    print(f"[*] Tool Executing: Loading PeeringDB records from {peeringdb_dir}...")
    peeringdb_data = []
    pdb_path = Path(peeringdb_dir)
    if pdb_path.exists():
        for fpath in pdb_path.glob("*.json"):
            try:
                with open(fpath, "r") as f:
                    peeringdb_data.append(json.load(f))
            except Exception:
                pass
    return json.dumps(peeringdb_data)


@tool
def load_rpsl_data(rpsl_dir: str) -> str:
    """Loads IRR RPSL objects (aut-num, as-set, route-set) for route filtering validation."""
    print(f"[*] Tool Executing: Loading RPSL records from {rpsl_dir}...")
    rpsl_data = []
    rpsl_path = Path(rpsl_dir)
    if rpsl_path.exists():
        for fpath in rpsl_path.glob("*.rpsl"):
            try:
                rpsl_data.append({
                    "filename": fpath.name,
                    "objects": rpsl_to_json(fpath)
                })
            except Exception:
                pass
    return json.dumps(rpsl_data)


@tool
def compare_bgp_data(extracted_config_json: str, asn_data_json: str, peeringdb_data_json: str, rpsl_data_json: str) -> str:
    """
    Compares extracted BGP configs against external intent data to find violations. 
    Call this ONLY after extracting configs and loading all three external datasets.
    """
    print("[*] Tool Executing: Comparing BGP configurations against External Intent...")
    try:
        #config_data = json.loads(extracted_config_json)
        #asn_intent = json.loads(asn_data_json)
        pdb_data = json.loads(peeringdb_data_json)
        #rpsl_data = json.loads(rpsl_data_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Failed to parse input JSON: {e}"})
        
    if "error" in asn_intent: asn_intent = {}
    if isinstance(pdb_data, dict) and "error" in pdb_data: pdb_data = []
    
    peeringdb = {
        record.get("asn"): record 
        for record in pdb_data 
        if "asn" in record
    }

    violations = []
    
    for session in config_data:
        if isinstance(session, dict) and "error" in session:
            continue
            
        remote_as = session.get("remote_as")
        max_prefixes = session.get("max_prefixes", -1)
        router = session.get("router_node")
        peer_ip = session.get("peer_ip")
        
        role = "unknown"
        peer_name = "unknown"
        for name, details in asn_intent.items():
            if isinstance(details, dict) and details.get("asn") == remote_as:
                role = details.get("type", details.get("role", "peer")).lower()
                peer_name = name
                break
                
        if role == "transit":
            if max_prefixes != -1:
                violations.append({
                    "router": router,
                    "peer_name": peer_name,
                    "peer_AS": remote_as,
                    "asn_type": role,
                    "ip_address": peer_ip,
                    "description": f"Transit provider should not have a max-prefixes limit, but found limit of {max_prefixes}."
                })
        elif role in ["customer", "peer"]:
            if max_prefixes == -1:
                violations.append({
                    "router": router,
                    "peer_name": peer_name,
                    "peer_AS": remote_as,
                    "asn_type": role,
                    "ip_address": peer_ip,
                    "description": f"{role.capitalize()} connections MUST have a max-prefixes limit, but it is missing."
                })
            else:
                pdb_record = peeringdb.get(remote_as)
                if pdb_record and "info_prefixes4" in pdb_record:
                    pdb_max = pdb_record["info_prefixes4"]
                    if max_prefixes > (pdb_max * 1.5): 
                        violations.append({
                            "router": router,
                            "peer_name": peer_name,
                            "peer_AS": remote_as,
                            "asn_type": role,
                            "ip_address": peer_ip,
                            "description": f"Configured max-prefixes ({max_prefixes}) is suspiciously high compared to PeeringDB registered limit ({pdb_max})."
                        })

    result = {
        "status": "FAIL" if violations else "PASS",
        "num_violations": len(violations),
        "violations": violations
    }
    
    return json.dumps(result, indent=2)

# ---------------------------------------------------------
# Helper: Extract JSON from Agent Response
# ---------------------------------------------------------
def extract_json_from_llm(response_text: str) -> dict:
    """
    Robustly extracts JSON from an LLM response using regex.
    """
    json_pattern = re.compile(r'(\{.*\}|\[.*\])', re.DOTALL)
    match = json_pattern.search(response_text)
    
    if not match:
        return {
            "status": "FAIL",
            "violations": ["No JSON structure found in LLM response.", f"Raw response: {response_text}"]
        }
    
    json_str = match.group(0)
    
    try:
        return json.loads(json_str)
    except json.JSONDecodeError as e:
        return {
            "status": "FAIL",
            "violations": [f"JSON decoding error: {e}", f"Extracted string: {json_str}"]
        }
    
def write_json_file(file_path: str, content: dict, output_filename: str = "output.json") -> str:
    """
    Writes content as a JSON file in the same directory as the given file.

    Args:
        file_path: Path to the reference file (used to determine output directory)
        content: Dictionary to serialize as JSON
        output_filename: Name for the new JSON file (default: "output.json")

    Returns:
        The full path to the newly created JSON file
    """
    directory = os.path.dirname(os.path.abspath(file_path))
    output_path = os.path.join(directory, output_filename)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(content, f, indent=2, ensure_ascii=False)

    return output_path


# ---------------------------------------------------------
# Main Execution Logic: The Agent Pipeline
# ---------------------------------------------------------
def validate_bgp_with_agent(config_dir, local_asn, metadata_file, asn_file, peeringdb_dir, rpsl_dir):
    
    system_prompt = f"""
    You are an autonomous network validation agent. Your task is to validate the BGP configurations for Local ASN {local_asn}.
    
    You have tools at your disposal:
    1. 'extract_bgp_config' - Retrieves the actual router configuration state.
    2. 'load_asn_intent_data' - Retrieves local ASN role classifications.
    3. 'load_peeringdb_data' - Retrieves PeeringDB records.
    4. 'load_rpsl_data' - Retrieves IRR routing policies.
    
    INSTRUCTIONS:
    1. Invoke the tools to gather the necessary data. You must gather the device config, intent data, and IRR/RPSL data for all peers.
    2. Parse and normalize the retrieved data before analysis.
    3. For each BGP neighbor in the device config, extract the configured inbound prefix list and its permitted prefixes. 
    4. Retrieve the corresponding IRR/RPSL route objects for the peer's ASN (via as-set expansion if applicable) and extract all originated prefixes.
    5. Compare the configured prefix list against the IRR data:
        a. Flag any prefix permitted in the config that is NOT present in the IRR data (over-permissive).
        b. Flag any prefix present in the IRR data that is NOT permitted in the config (under-permissive / missing coverage).
    6. For peers with an as-set (e.g. AS-THAISARN), expand the as-set to its full member ASN list before extracting originated prefixes.
    7. IXP and Transit peers do not need prefix list for their IRR network prefixes configured. 
    8. Report all violations with the peer name, ASN, role, and the specific prefix(es) causing the mismatch.
    
    Once you have analyzed the data from both tools, formulate your final answer.
    You MUST output your final answer STRICTLY as a JSON object matching this schema, with no additional markdown or text:
    {{
        "status": "PASS" | "FAIL",
        "num_violations": integer,
        "violations": [
            {{
                "router": "hostname",
                "peer_name": "name of peer",
                "peer_AS": "remote AS",
                "asn_type": "customer/peer/transit",
                "ip_address": "IP",
                "description": "Violation detail"
            }}
        ]
    }}
    """

    # 1. Initialize Chat Generator
    llm = OpenAIChatGenerator(
        model="Qwen/Qwen3.6-27B",
        api_base_url="http://10.153.60.44:9000/v1",
        api_key=Secret.from_token("VLLM-PLACEHOLDER-API-KEY"),
        timeout=600,
        generation_kwargs={"temperature": 0.8} 
    )

    # 2. Initialize Haystack 2.3 Agent
    agent = Agent(
        chat_generator=llm,
        tools=[
            extract_netjson_bgp_configs, 
            load_asn_intent_data, 
            load_peeringdb_data, 
            load_rpsl_data,
        ],
        system_prompt=system_prompt,
        raise_on_tool_invocation_failure=False,
        max_agent_steps=5,
        streaming_callback=print_streaming_chunk
    )

    print(f"\n🚀 Running Haystack Autonomous Validation Agent for ASN {local_asn}...")
    
    user_query = f"Please validate the BGP configs located in '{config_dir}' using ASN file '{asn_file}', PeeringDB dir '{peeringdb_dir}', and RPSL dir '{rpsl_dir}'."
    
    # 3. Run the Agent natively
    result = agent.run(messages=[ChatMessage.from_user(user_query)])
    
    # Extract text from final reply
    final_text = result["last_message"].text
    
    # 4. Parse and output results
    evaluation = extract_json_from_llm(final_text)

    meta_path = Path(metadata_file)
    out_dir = meta_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "validation_result.json"
    
    with open(out_file, 'w') as f:
        json.dump(evaluation, f, indent=4)
        
    print(f"\n✅ Validation Complete. Result: {evaluation.get('status', 'ERROR')}")
    print(f"📄 Output written to: {out_file.absolute()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Agentic BGP Validator using Haystack Agent Tool-Calling.")
    parser.add_argument("--config-dir", required=True, help="Directory containing router configs")
    parser.add_argument("--local-asn", required=True, type=int, help="Local ASN to validate")
    parser.add_argument("--metadata-file", required=True, help="Path to the metadata file")
    
    parser.add_argument("--asn-file", required=True, help="Path to asn.json")
    parser.add_argument("--peeringdb-dir", required=True, help="Directory containing PeeringDB JSON files")
    parser.add_argument("--rpsl-dir", required=True, help="Directory containing IRR RPSL files")
    
    args = parser.parse_args()
    
    import time
    start_time = time.perf_counter()
    validate_bgp_with_agent(
        config_dir=args.config_dir,
        local_asn=args.local_asn,
        metadata_file=args.metadata_file,
        asn_file=args.asn_file,
        peeringdb_dir=args.peeringdb_dir,
        rpsl_dir=args.rpsl_dir
    )
    end_time = time.perf_counter()
    execution_time = end_time - start_time
    time_completed = write_json_file(metadata_file, {"time_completed": execution_time}, "time_completed.json" )
    print(f"Execution time: {execution_time:.6f} seconds")