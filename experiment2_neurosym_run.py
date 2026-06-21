#!/usr/bin/env python3
import argparse
import json
import os
import re
import time
from pathlib import Path
import pandas as pd
from pybatfish.client.session import Session
import shutil
from pybatfish.datamodel.route import BgpRoute
import ipaddress

# Haystack 2.3 Agent Imports
from haystack.components.agents import Agent
from haystack.tools import tool
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.utils import Secret
from haystack.components.generators.utils import print_streaming_chunk

# Global Output Target (Inferred dynamically from config-dir in main)
OUTPUT_FILE = None

# Globals for precise timeline tracking
GLOBAL_START_TIME = None
HAS_LOGGED_REMEDIATION_START = False

# ---------------------------------------------------------
# Helper: Execution Time Logger
# ---------------------------------------------------------
def _log_execution_time(task_name: str, elapsed: float):
    """Safely appends execution time for a tool/task to the output JSON file."""
    if not OUTPUT_FILE:
        return
    try:
        out_path = Path(OUTPUT_FILE)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        
        if out_path.exists():
            with open(out_path, 'r') as f:
                try:
                    data = json.load(f)
                except json.JSONDecodeError:
                    data = {}
        else:
            data = {}
            
        if "execution_times_seconds" not in data:
            data["execution_times_seconds"] = {}
            
        data["execution_times_seconds"][task_name] = data["execution_times_seconds"].get(task_name, 0) + elapsed
        
        with open(out_path, 'w') as f:
            json.dump(data, f, indent=4)
    except Exception as e:
        print(f"Failed to log execution time for {task_name}: {e}")

# ---------------------------------------------------------
# Helper: RPSL & Regex Parsers
# ---------------------------------------------------------
def _parse_rpsl_to_dict(rpsl_text: str) -> dict:
    parsed_data = {"prefixes": set()}
    for line in rpsl_text.splitlines():
        line = line.strip()
        if line.startswith("route:") or line.startswith("route6:"):
            prefix = line.split(":")[1].strip()
            parsed_data["prefixes"].add(prefix)
        elif line.startswith("members:"):
            members = line.split(":", 1)[1].replace(",", " ").split()
            parsed_data["prefixes"].update(members)
    return parsed_data

def rpsl_to_json(file_path: Path) -> list:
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
def read_local_router_configs(config_dir: str, local_asn: int) -> str:
    """
    Reads the raw router configuration files from the specified directory,
    filtering exclusively for routers that belong to the local ASN.
    This provides the exact CLI syntax used on the local AS devices.
    """
    t0 = time.perf_counter()
    print(f"[*] Tool Executing: Reading raw router configurations for AS{local_asn} from {config_dir}...")
    
    config_path = Path(config_dir) / 'configs'
    configs_data = {}

    if not config_path.exists():
        _log_execution_time("tool_read_local_router_configs", time.perf_counter() - t0)
        return json.dumps({"error": f"Config directory not found: {config_path}"})

    # Regex patterns to safely identify if a config belongs to the local ASN
    cisco_pattern = re.compile(rf"router\s+bgp\s+{local_asn}\b", re.IGNORECASE)
    junos_pattern = re.compile(rf"autonomous-system\s+{local_asn}\b", re.IGNORECASE)

    for file_path in config_path.glob("*"):
        if file_path.is_file():
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
                    
                # Only include the file if it defines the local ASN
                if cisco_pattern.search(content) or junos_pattern.search(content):
                    configs_data[file_path.name] = content
            except Exception as e:
                configs_data[file_path.name] = f"Error reading file: {str(e)}"
                
    _log_execution_time("tool_read_local_router_configs", time.perf_counter() - t0)
    return json.dumps({"raw_configurations": configs_data}, indent=2)

@tool
def validate_remediated_configs(remediated_dir: str, local_asn: int, batfish_host: str = "10.158.98.15") -> str:
    """
    Checks the syntax, BGP session compatibility, BGP status, and dynamically tests inbound/outbound 
    route policies of the corrected configuration files using Batfish.
    """
    t0 = time.perf_counter()
    try:
        print(f"[*] Tool Executing: Initializing Batfish snapshot for validation from {remediated_dir}...")
        bf = Session(host=batfish_host)
        bf.set_network("validation_network")
        
        # Initialize snapshot for the newly corrected configurations
        bf.init_snapshot(remediated_dir, name="validation_snapshot", overwrite=True)

        results = {
            "syntax_status": "PASS",
            "bgp_compatibility_status": "PASS",
            "bgp_session_status": "PASS",
            "route_policy_tests_status": "PASS", # <-- NEW tracking
            "details": [],
            "policy_test_details": []            # <-- NEW tracking
        }

        # 1. Check Configuration Syntax
        parse_status = bf.q.fileParseStatus().answer().frame()
        failed_parses = parse_status[
            parse_status['Status'].apply(lambda x: 'PARTIALLY_UNRECOGNIZED' in x or 'FAILED' in x)
        ]
        if not failed_parses.empty:
            results["syntax_status"] = "FAIL"
            for _, row in failed_parses.iterrows():
                results["details"].append(f"Syntax issue in file: {row['File_Name']}")

        # 2. Check BGP Session Compatibility
        bgp_compat = bf.q.bgpSessionCompatibility().answer().frame()
        failed_compat = bgp_compat[bgp_compat['Configured_Status'] != 'UNIQUE_MATCH']
        if not failed_compat.empty:
            results["bgp_compatibility_status"] = "FAIL"
            for _, row in failed_compat.iterrows():
                results["details"].append(f"Compatibility issue on {row['Node']} with peer {row['Remote_IP']}: {row['Configured_Status']}")

        # 3. Check BGP Session Status
        bgp_status = bf.q.bgpSessionStatus().answer().frame()
        failed_status = bgp_status[bgp_status['Established_Status'] != 'ESTABLISHED']
        if not failed_status.empty:
            results["bgp_session_status"] = "FAIL"
            for _, row in failed_status.iterrows():
                results["details"].append(f"Session not established on {row['Node']} with peer {row['Remote_IP']}: {row['Established_Status']}")

        # ---------------------------------------------------------
        # 4. DYNAMIC ROUTE POLICY TESTS
        # ---------------------------------------------------------
        try:
            with open("asn.json", "r") as f:
                asn_intent = json.load(f)
        except Exception:
            asn_intent = {}

        bgp_peers = bf.q.bgpPeerConfiguration().answer().frame()
        if not bgp_peers.empty:
            local_routers = bgp_peers[bgp_peers['Local_AS'] == local_asn]
            
            # A. Extract Own Prefixes for Outbound Tests
            own_prefixes = []
            own_rpsl_path = Path(f"experiments_dataset/00-irr_objects/AS{local_asn}.rpsl")
            if own_rpsl_path.exists():
                own_rpsl_dict = _parse_rpsl_to_dict(own_rpsl_path.read_text())
                own_prefixes = list(own_rpsl_dict.get("prefixes", []))

            for _, row in local_routers.iterrows():
                node = row.get("Node")
                remote_as = row.get("Remote_AS")
                if pd.isna(remote_as) or remote_as == local_asn:
                    continue
                
                remote_as = int(remote_as)
                in_policy = row.get("Import_Policy", [None])[0] if row.get("Import_Policy") else None
                out_policy = row.get("Export_Policy", [None])[0] if row.get("Export_Policy") else None
                
                # B. Determine Role
                role = "unknown"
                for name, details in asn_intent.items():
                    if details.get("asn") == remote_as:
                        role = details.get("type", "unknown").lower()
                        break

                # C. Extract Peer Prefixes
                peer_prefixes = []
                rpsl_path = Path(f"experiments_dataset/00-irr_objects/AS{remote_as}.rpsl")
                if rpsl_path.exists():
                    peer_rpsl_dict = _parse_rpsl_to_dict(rpsl_path.read_text())
                    peer_prefixes = list(peer_rpsl_dict.get("prefixes", []))

                # --- Execute INBOUND Tests ---
                if in_policy:
                    # Universal Test: RFC1918 Block
                    for rfc1918 in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]:
                        route = BgpRoute(network=rfc1918, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                        res = bf.q.testRoutePolicies(nodes=node, policies=in_policy, direction="in", inputRoutes=[route]).answer().frame()
                        action = res.iloc[0]['Action'] if not res.empty else "DENY"
                        if action == "PERMIT":
                            results["route_policy_tests_status"] = "FAIL"
                            results["policy_test_details"].append(f"FAIL: {node} {in_policy} allowed RFC1918 {rfc1918}")
                        else:
                            results["policy_test_details"].append(f"PASS: {node} {in_policy} blocked RFC1918 {rfc1918}")

                    if role in ["peer", "customer"]:
                        # Test specific peer prefixes
                        for pref in peer_prefixes:
                            route = BgpRoute(network=pref, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                            res = bf.q.testRoutePolicies(nodes=node, policies=in_policy, direction="in", inputRoutes=[route]).answer().frame()
                            action = res.iloc[0]['Action'] if not res.empty else "DENY"
                            if action == "DENY":
                                results["route_policy_tests_status"] = "FAIL"
                                results["policy_test_details"].append(f"FAIL: {node} {in_policy} blocked expected prefix {pref}")
                            else:
                                results["policy_test_details"].append(f"PASS: {node} {in_policy} accepted expected prefix {pref}")
                        
                        # Test a random unassigned prefix
                        random_pref = "203.0.113.0/24"
                        if random_pref not in peer_prefixes:
                            route = BgpRoute(network=random_pref, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                            res = bf.q.testRoutePolicies(nodes=node, policies=in_policy, direction="in", inputRoutes=[route]).answer().frame()
                            action = res.iloc[0]['Action'] if not res.empty else "DENY"
                            if action == "PERMIT":
                                results["route_policy_tests_status"] = "FAIL"
                                results["policy_test_details"].append(f"FAIL: {node} {in_policy} allowed random prefix {random_pref}")
                            else:
                                results["policy_test_details"].append(f"PASS: {node} {in_policy} blocked random prefix {random_pref}")
                    
                    elif role in ["transit", "ixp"]:
                        # Test accepting ANY prefix
                        random_pref = "8.8.8.0/24"
                        route = BgpRoute(network=random_pref, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                        res = bf.q.testRoutePolicies(nodes=node, policies=in_policy, direction="in", inputRoutes=[route]).answer().frame()
                        action = res.iloc[0]['Action'] if not res.empty else "DENY"
                        if action == "DENY":
                            results["route_policy_tests_status"] = "FAIL"
                            results["policy_test_details"].append(f"FAIL: {node} {in_policy} blocked ANY prefix ({random_pref}) for transit/ixp")
                        else:
                            results["policy_test_details"].append(f"PASS: {node} {in_policy} accepted ANY prefix ({random_pref}) for transit/ixp")

                # --- Execute OUTBOUND Tests ---
                
                if out_policy:
                    '''
                    for rfc1918 in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]:
                        route = BgpRoute(network=rfc1918, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                        res = bf.q.testRoutePolicies(nodes=node, policies=out_policy, direction="out", inputRoutes=[route]).answer().frame()
                        action = res.iloc[0]['Action'] if not res.empty else "DENY"
                        if action == "PERMIT":
                            results["route_policy_tests_status"] = "FAIL"
                            results["policy_test_details"].append(f"FAIL: {node} {out_policy} allowed RFC1918 {rfc1918}")
                        else:
                            results["policy_test_details"].append(f"PASS: {node} {out_policy} blocked RFC1918 {rfc1918}")
                    '''

                    if own_prefixes:
                        for pref in own_prefixes:
                            route = BgpRoute(network=pref, originatorIp="1.1.1.1", originType="egp", protocol="bgp")
                            res = bf.q.testRoutePolicies(nodes=node, policies=out_policy, direction="out", inputRoutes=[route]).answer().frame()
                            action = res.iloc[0]['Action'] if not res.empty else "DENY"
                            if action == "DENY":
                                results["route_policy_tests_status"] = "FAIL"
                                results["policy_test_details"].append(f"FAIL: {node} {out_policy} failed to advertise own network {pref}")
                            else:
                                results["policy_test_details"].append(f"PASS: {node} {out_policy} advertised own network {pref}")
                    else:
                        # Fallback utilizing searchRoutePolicies if RPSL isn't known
                        res = bf.q.searchRoutePolicies(nodes=node, policies=out_policy, action="permit").answer().frame()
                        if res.empty:
                            results["route_policy_tests_status"] = "FAIL"
                            results["policy_test_details"].append(f"FAIL: {node} {out_policy} failed to advertise own network (searchRoutePolicies)")
                        else:
                            results["policy_test_details"].append(f"PASS: {node} {out_policy} advertised own network (searchRoutePolicies)")

        # 5. Append to validation_result.json
        if OUTPUT_FILE and Path(OUTPUT_FILE).exists():
            with open(OUTPUT_FILE, 'r') as f:
                try:
                    existing_data = json.load(f)
                except json.JSONDecodeError:
                    existing_data = {}
        else:
            existing_data = {}

        existing_data["post_remediation_validation"] = results

        if OUTPUT_FILE:
            with open(OUTPUT_FILE, 'w') as f:
                json.dump(existing_data, f, indent=4)

        return json.dumps({
            "status": "SUCCESS",
            "message": f"Batfish validation complete. Results appended to {OUTPUT_FILE}",
            "batfish_results": results
        }, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Validation tool failed: {str(e)}"})
    finally:
        _log_execution_time("tool_validate_remediated_configs", time.perf_counter() - t0)

@tool
def remediate_configs_to_new_dir(config_dir: str, violation_report: str, affected_filenames: list[str]) -> str:
    """
    Creates a safe remediation environment by cloning the original configuration directory 
    into a new '_remediated' directory beside it, and modifies the flawed files there.
    """
    t0 = time.perf_counter()
    
    # --- NEW: Robust File-Based Remediation Counter ---
    try:
        if OUTPUT_FILE and Path(OUTPUT_FILE).exists():
            with open(OUTPUT_FILE, 'r') as f:
                try:
                    file_data = json.load(f)
                except json.JSONDecodeError:
                    file_data = {}
        else:
            file_data = {}

        # Increment counter directly in the JSON dictionary
        current_passes = file_data.get("remediation_passes", 0)
        file_data["remediation_passes"] = current_passes + 1

        if OUTPUT_FILE:
            with open(OUTPUT_FILE, 'w') as f:
                json.dump(file_data, f, indent=4)
    except Exception as e:
        print(f"Warning: Failed to update remediation_passes in file: {e}")
    # --------------------------------------------------

    # --- Log the time taken to reach the first remediation phase ---
    global GLOBAL_START_TIME, HAS_LOGGED_REMEDIATION_START
    if not HAS_LOGGED_REMEDIATION_START and GLOBAL_START_TIME is not None:
        time_to_remediation = time.perf_counter() - GLOBAL_START_TIME
        _log_execution_time("time_up_to_first_remediation_seconds", time_to_remediation)
        HAS_LOGGED_REMEDIATION_START = True
    # --------------------------------------------------------------

    try:
        original_path = Path(config_dir)
        # Automatically generate the sibling directory path
        remediated_path = original_path.parent / f"{original_path.name}_remediated_neuro"
        
        # 1. Clone the directory tree safely
        if remediated_path.exists():
            shutil.rmtree(remediated_path)
        shutil.copytree(original_path, remediated_path)

        # 2. Initialize a scoped sub-LLM specifically for rewriting text
        rewriter_llm = OpenAIChatGenerator(
            model="Qwen/Qwen3.6-27B",
            api_base_url="http://10.153.60.44:9000/v1",
            api_key=Secret.from_token("VLLM-PLACEHOLDER-API-KEY"),
            timeout=600,
            generation_kwargs={"temperature": 0.2} 
        )
        remediated_files = []

        # 3. Process each affected file inside the NEW directory
        for filename in affected_filenames:
            target_path = remediated_path / "configs" / filename
            if not target_path.exists():
                target_path = remediated_path / filename
            
            if not target_path.exists():
                return json.dumps({"error": f"File {filename} not found in cloned directory {remediated_path}."})

            with open(target_path, "r", encoding="utf-8") as f:
                original_content = f.read()

            system_prompt = "You are an expert network engineer. Your ONLY job is to output raw, syntactically correct router configurations. Do not include markdown formatting, backticks, or conversational text."
            user_prompt = f"""
            Review the following router configuration and apply a fix based ONLY on this violation report. Do not modify unrelated configurations.
            
            VIOLATION REPORT:
            {violation_report}
            
            ORIGINAL CONFIGURATION:
            {original_content}
            """

            response = rewriter_llm.run(messages=[
                ChatMessage.from_system(system_prompt),
                ChatMessage.from_user(user_prompt)
            ])
            
            corrected_content = response["replies"][0].text.strip()

            if corrected_content.startswith("```"):
                lines = corrected_content.split("\n")
                if lines[-1].startswith("```"):
                    corrected_content = "\n".join(lines[1:-1])

            with open(target_path, "w", encoding="utf-8") as f:
                f.write(corrected_content)
                
            remediated_files.append(filename)

        return json.dumps({
            "status": "SUCCESS",
            "message": f"Cloned and remediated files. Source data preserved.",
            "remediated_dir": str(remediated_path),
            "remediated_files": remediated_files
        }, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Remediation tool failed: {str(e)}"})
    finally:
        _log_execution_time("tool_remediate_configs_to_new_dir", time.perf_counter() - t0)

@tool
def extract_netjson_bgp_configs(config_dir: str, local_asn: int) -> str:
    """
    Extracts BGP peer configurations and routing policies from raw router configurations 
    using Batfish, and serializes the data into a vendor-agnostic NetJSON format.
    Saves the extracted state to 'netjson_bgp_state.json' in the parent directory.
    """
    t0 = time.perf_counter()
    try:
        # Initialize Batfish Session
        bf = Session(host="10.158.98.15")
        bf.set_network("bgp_netjson_network")
        bf.init_snapshot(config_dir, name="bgp_snapshot", overwrite=True)

        # Query Batfish Models
        bgp_peers = bf.q.bgpPeerConfiguration(nodes='/edge/').answer().frame()
        named_structs = bf.q.namedStructures().answer().frame()

        netjson_inventory = {}

        # Filter for Local ASN nodes
        local_routers = bgp_peers[bgp_peers['Local_AS'] == local_asn]
        unique_nodes = local_routers['Node'].unique()

        for node in unique_nodes:
            node_name = str(node)
            node_peers = local_routers[local_routers['Node'] == node]
            
            device_config = {
                "type": "DeviceConfiguration",
                "general": {
                    "hostname": node_name,
                },
                "protocols": {
                    "bgp": {
                        "local_asn": local_asn,
                        "address_families": {
                            "ipv4_unicast": {
                                "network_statements": [] # LLM will cross-reference raw config for these
                            },
                            "ipv6_unicast": {
                                "network_statements": []
                            }
                        },
                        "neighbors": [],
                        "policies": {
                            "prefix_lists": [],
                            "as_path_lists": [],
                            "community_lists": [],
                            "route_maps": []
                        }
                    }
                }
            }
            
            used_route_maps = set()

            for _, row in node_peers.iterrows():
                import_policies = row.get("Import_Policy", [])
                export_policies = row.get("Export_Policy", [])
                
                in_policy = import_policies[0] if len(import_policies) > 0 else None
                out_policy = export_policies[0] if len(export_policies) > 0 else None
                
                if in_policy: used_route_maps.add(in_policy)
                if out_policy: used_route_maps.add(out_policy)

                remote_ip = str(row.get("Remote_IP", "")).split('/')[0]
                is_ebgp = int(row.get("Remote_AS", 0)) != local_asn

                neighbor = {
                    "address": remote_ip,
                    "remote_asn": int(row.get("Remote_AS", 0)),
                    "description": str(row.get("Description", "")),
                    "admin_state": "up",
                    "ebgp_multihop": 1 if is_ebgp else 0,
                    "address_families": {
                        "ipv4_unicast": {
                            "enabled": True,
                            "max_prefixes": None, # LLM will verify from raw text
                            "inbound_policy": in_policy,
                            "outbound_policy": out_policy
                        }
                    }
                }
                device_config["protocols"]["bgp"]["neighbors"].append(neighbor)

            # Resolving nested components from Route-Maps
            node_structs = named_structs[named_structs['Node'] == node]
            
            all_prefix_lists = node_structs[node_structs['Structure_Type'] == 'Route_Filter_List']['Structure_Name'].tolist()
            all_as_paths = node_structs[node_structs['Structure_Type'] == 'As_Path_Access_List']['Structure_Name'].tolist()
            all_communities = node_structs[node_structs['Structure_Type'] == 'Community_List']['Structure_Name'].tolist()

            used_prefix_lists = set()
            used_as_paths = set()
            used_communities = set()

            for _, struct_row in node_structs.iterrows():
                struct_type = struct_row.get("Structure_Type")
                struct_name = struct_row.get("Structure_Name")
                
                if struct_name in used_route_maps and struct_type == "Route_Map":
                    struct_def_str = str(struct_row.get("Structure_Definition", {}))

                    device_config["protocols"]["bgp"]["policies"]["route_maps"].append({
                        "name": struct_name,
                        "explicit_local_preference": None, # LLM will verify from raw text
                        "batfish_definition": struct_def_str
                    })
                    
                    # Cross-reference nested dependencies
                    for pl in all_prefix_lists:
                        if pl in struct_def_str: used_prefix_lists.add(pl)
                    for ap in all_as_paths:
                        if ap in struct_def_str: used_as_paths.add(ap)
                    for cl in all_communities:
                        if cl in struct_def_str: used_communities.add(cl)

            # Append only successfully resolved components
            for _, struct_row in node_structs.iterrows():
                struct_type = struct_row.get("Structure_Type")
                struct_name = struct_row.get("Structure_Name")
                struct_def_str = str(struct_row.get("Structure_Definition", {}))
                
                if struct_type == "Route_Filter_List" and struct_name in used_prefix_lists:
                    device_config["protocols"]["bgp"]["policies"]["prefix_lists"].append({
                        "name": struct_name,
                        "batfish_definition": struct_def_str
                    })
                elif struct_type == "As_Path_Access_List" and struct_name in used_as_paths:
                    device_config["protocols"]["bgp"]["policies"]["as_path_lists"].append({
                        "name": struct_name,
                        "batfish_definition": struct_def_str
                    })
                elif struct_type == "Community_List" and struct_name in used_communities:
                    device_config["protocols"]["bgp"]["policies"]["community_lists"].append({
                        "name": struct_name,
                        "batfish_definition": struct_def_str
                    })

            netjson_inventory[node_name] = device_config

# --- UPDATED: Append the schema to a historical state tracking file ---
        # Use a static name in the parent directory so all Agent passes write here
        out_file = Path(config_dir).parent / "netjson_state_history.json"
        
        # 1. Read existing history to keep JSON valid
        history = []
        if out_file.exists():
            try:
                with open(out_file, "r", encoding="utf-8") as f:
                    history = json.load(f)
                    if not isinstance(history, list):
                        history = [history] # Ensure legacy dicts become lists
            except json.JSONDecodeError:
                pass # If file is empty or corrupted, start fresh

        # 2. Append new state with tracking metadata
        history.append({
            "extraction_source": Path(config_dir).name, # e.g. 'configs' vs 'configs_remediated'
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "netjson_state": netjson_inventory
        })

        # 3. Write array back to file
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
        # ----------------------------------------------------------------------

        return json.dumps({
            "message": f"NetJSON extraction complete. State appended to {out_file}", 
            "netjson_configs": netjson_inventory
        }, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Extraction failed: {str(e)}"})
    finally:
        _log_execution_time("tool_extract_netjson_bgp_configs", time.perf_counter() - t0)
        
@tool
def load_asn_intent_data() -> str:
    """Loads ASN intent data mapping ASNs to roles (customer, peer, transit)."""
    t0 = time.perf_counter()
    asn_file = "asn.json"
    print(f"[*] Tool Executing: Loading ASN dataset from {asn_file}...")
    try:
        with open(asn_file, "r") as f:
            data = json.load(f)
            return json.dumps(data)
    except Exception as e:
        return json.dumps({"error": str(e)})
    finally:
        _log_execution_time("tool_load_asn_intent_data", time.perf_counter() - t0)

@tool
def load_peeringdb_data() -> str:
    """Loads PeeringDB records containing registered max-prefix limits."""
    t0 = time.perf_counter()
    peeringdb_dir = "experiments_dataset/00-peeringdb_records"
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
    _log_execution_time("tool_load_peeringdb_data", time.perf_counter() - t0)
    return json.dumps(peeringdb_data)

@tool
def load_rpsl_data() -> str:
    """Loads IRR RPSL objects (aut-num, as-set, route-set) for route filtering validation."""
    t0 = time.perf_counter()
    rpsl_dir = "experiments_dataset/00-irr_objects"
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
    _log_execution_time("tool_load_rpsl_data", time.perf_counter() - t0)
    return json.dumps(rpsl_data)

# ---------------------------------------------------------
# Helper: Extract JSON from Agent Response
# ---------------------------------------------------------
def extract_json_from_llm(response_text: str) -> dict:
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

# ---------------------------------------------------------
# Main Execution Logic: The Agent Pipeline
# ---------------------------------------------------------
def validate_bgp_with_agent(config_dir, local_asn, violation_type):
    
    system_prompt = f"""
    You are an autonomous network validation agent. Your task is to validate the BGP configurations for Local ASN {local_asn}. Focus on {violation_type} violations.
    
    ROLE: 
    - You are an expert Network Routing Security Engineer specializing in BGP policy, prefix management, and route leak prevention. 
    - Your primary directive is to validate BGP configurations against registered external authorities and strict role-based routing principles.

    You have tools at your disposal:
    1. 'extract_netjson_bgp_config' - Retrieves the actual router configuration state.
    2. 'load_asn_intent_data' - Retrieves local ASN role classifications.
    3. 'load_peeringdb_data' - Retrieves PeeringDB records.
    4. 'load_rpsl_data' - Retrieves IRR routing policies.
    5. 'remediate_configs_to_new_dir' - Fixes and creates corrected configurations
    6. 'validate_remediated_configs' - Validates syntax, BGP status, and dynamic route policies of corrected configurations via Batfish, saving results. Requires 'remediated_dir' and 'local_asn'.    
    
    INSTRUCTIONS:
    1. Invoke 'extract_netjson_bgp_configs' FIRST using the original config directory to gather the router configuration state and identify all remote neighbor ASNs.
    2. Once the neighbor ASNs are identified, invoke 'load_peeringdb_data' and 'load_rpsl_data' individually for EACH remote neighbor ASN you discovered.
    3. Invoke 'load_asn_intent_data' to understand role classifications.
    4. Parse the router configuration files again to retrieve the own network prefixes of local ASN, and max-prefixes, and local preferences of eBGP neighbors. The NetJSON is missing them because they cannot be extracted by Batfish.
    5. Normalize and merged the retrieved data both from batfish and raw configuration into NetJSON configuration state and check for violations.
    6. If there are violations, use 'remediate_configs_to_new_dir' to fix them.
    7. Run 'validate_remediated_configs' on the new remediated directory. Parse the remediated configuration files again to re-check missed and corrected violations, remediate again if necessary.
    Cross-reference the newly extracted max-prefix limits with the PeeringDB data to definitively confirm the fix was successful BEFORE outputting your final JSON response.
    
    NETWORK CONFIGURATION POLICY:
     I. Mandatory Sources of Truth

    External Data Authority: All BGP filters, prefix-lists, and max-prefix configurations must be dynamically audited against external registries.
    PeeringDB: Must be used to verify peering policies, participant roles, and documented interconnection intent.
    IRR (Internet Routing Registry): Must be used to verify the legitimacy of announced prefixes. Any unauthorized prefixes found in the configuration that are not in the IRR/PeeringDB must be flagged for removal.
    Precedence: In any discrepancy between the local router configuration and the external registries, the PeeringDB and IRR records will prevail.

    II. Universal Safety Guards (Applies to ALL Roles)
    RFC1918: Inbound and outbound Must not allow private address spaces (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) to propagate.
    Prefix Length Enforcement: Enforce strict prefix length limits to prevent the acceptance or advertisement of any prefix longer than a /24. Prefix-lists must utilize le 24 to align with standard Internet BGP filtering practices.

    III. Role-Based Policy Specifications
    1. Customer Connections
    Intent: Customers pay for connectivity; prioritize traffic through them to maximize return on investment.
    Local Preference: Must be set to 1000 to ensure they are the preferred path for outbound traffic.
    Inbound: Apply strict filters matching only registered prefixes owned by the customer in IRR objects.
    Default Route: Must not accept or advertise.
    Max-Prefixes: Must have a specific limit configured based on the customer's expected footprint to protect against route flooding.

    2. Settlement-Free Peers
    Intent: Peers exchange traffic without financial settlement; only specific prefixes should be exchanged.
    Local Preference: No required local preference.
    Inbound: Enforce strict prefix-list matching constructed exclusively from IRR/PeeringDB data.
    Outbound: Export only local network and customer-tagged network prefixes.
    Default Route: Must not accept or advertise.
    Max-Prefixes: Must be set based on the expected number of prefixes announced by the specific peer.

    3. Transit Providers
    Intent: Transit services incur costs; they should be utilized only as a last resort.
    Local Preference: No required local preference.
    Inbound: Accept all routes (loose, no specific prefix-list is matched or 0.0.0.0/0).
    Default Route: Implicitly allowed as part of accepting full routing tables, provided it does not override higher-priority customer/peer routes.
    Max-Prefixes: Maximum-prefix limits must be explicitly omitted entirely for transit provider sessions.

    4. IXP (Internet Exchange Points)
    Intent: Facilitate broad, neutral traffic exchange.
    Inbound: Accept all routes and prefixes except default route.
    Outbound: Export only local network and customer-tagged network prefixes.
    Default Route: Must not accept or advertise.
    Max-Prefixes: Must be set based on the expected number of prefixes announced by the specific peer.

     
    Once you have analyzed the data from both tools, formulate your final answer. The configuration must be remediated.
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

    llm = OpenAIChatGenerator(
        model="Qwen/Qwen3.6-27B",
        api_base_url="http://10.153.60.44:9000/v1",
        api_key=Secret.from_token("VLLM-PLACEHOLDER-API-KEY"),
        timeout=600,
        generation_kwargs={"temperature": 0.7} 
    )

    agent = Agent(
        chat_generator=llm,
        tools=[
            extract_netjson_bgp_configs, 
            load_asn_intent_data, 
            read_local_router_configs,
            load_peeringdb_data, 
            load_rpsl_data,
            remediate_configs_to_new_dir,
            validate_remediated_configs
        ],
        system_prompt=system_prompt,
        raise_on_tool_invocation_failure=False,
        max_agent_steps=20,
        streaming_callback=print_streaming_chunk
    )

    print(f"\n🚀 Running Haystack Autonomous Validation Agent for ASN {local_asn}...")
    
    user_query = f'''
    Please validate the BGP configs located in '{config_dir}'. If there are violations, create corrected configuration files. 
    Validate the corrected configuration files using Batfish and LLM. Focus on eBGP peers. 
    '''
    
    result = agent.run(messages=[ChatMessage.from_user(user_query)])
    final_text = result["last_message"].text
    evaluation = extract_json_from_llm(final_text)

    # Append evaluation result to the global output file
    if OUTPUT_FILE and Path(OUTPUT_FILE).exists():
        with open(OUTPUT_FILE, 'r') as f:
            try:
                existing_data = json.load(f)
            except json.JSONDecodeError:
                existing_data = {}
    else:
        existing_data = {}

    existing_data["agent_evaluation"] = evaluation

    if OUTPUT_FILE:
        with open(OUTPUT_FILE, 'w') as f:
            json.dump(existing_data, f, indent=4)
        
    print(f"\n✅ Validation Complete. Result: {evaluation.get('status', 'ERROR')}")
    print(f"📄 Output written to: {OUTPUT_FILE}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Agentic BGP Validator using Haystack Agent Tool-Calling.")
    parser.add_argument("--config-dir", required=True, help="Directory containing router configs")
    parser.add_argument("--local-asn", required=True, type=int, help="Local ASN to validate")
    parser.add_argument("--violation-type", required=True, help="Local ASN to validate")

    
    args = parser.parse_args()
    
    # 1. Dynamically infer the output path (e.g. metadata.json replaced by validation_result.json)
    config_path = Path(args.config_dir)
    OUTPUT_FILE = str(config_path / "neuro_validation_result.json")
    
    start_time = time.perf_counter()
    validate_bgp_with_agent(
        config_dir=args.config_dir,
        local_asn=args.local_asn,
        violation_type=args.violation_type
    )
    end_time = time.perf_counter()
    execution_time = end_time - start_time
    print(f"Execution time: {execution_time:.6f} seconds")
    
    # Finally, log the total execution time
    _log_execution_time("total_script_execution_time", execution_time)