import json
import random
import argparse
import sys
import ipaddress
from collections import defaultdict
from pathlib import Path

def generate_randomized_configs(input_data, num_configs):
    # Group all available neighbor data by the 'peer' (the local router device name)
    nodes_map = defaultdict(list)
    for name, details in input_data.items():
        peer_node = details.get("peer", "default-router")
        nodes_map[peer_node].append({
            "name": name,
            "asn": details["asn"],
            "local_ip": details["peer_ip"],
            "peer_ip": details["local_ip"],
            "base_prefixes": details.get("prefixes", [])
        })

    node_names = list(nodes_map.keys())
    if not node_names:
        print("Error: No valid peer data found in JSON.")
        return

    # Create directory structure (Junos and Cisco only)
    base_dir = Path("generated_configs")
    for vendor in ["junos", "cisco"]:
        (base_dir / vendor).mkdir(parents=True, exist_ok=True)

    # Track how many variations we have generated per specific router
    variant_counters = defaultdict(int)

    for _ in range(num_configs):
        # Pick a random router device to generate a config for
        node_name = random.choice(node_names)
        
        # ALL peers are included in this configuration
        neighbors = nodes_map[node_name]
        
        # Increment variation counter for this specific device name
        variant_counters[node_name] += 1
        var_id = variant_counters[node_name]

        # RANDOMIZATION 1: Misconfigured peers
        num_misconfigured = random.randint(1, len(neighbors))
        misconfigured_peer_names = [p['name'] for p in random.sample(neighbors, num_misconfigured)]
        
        # RANDOMIZATION 2: Randomize the number of Prefix-Lists per peer
        for n in neighbors:
            n['dynamic_prefixes'] = list(n['base_prefixes'])
            num_extra_prefixes = random.randint(1, 15) # Generate between 1 and 15 random prefixes
            for _ in range(num_extra_prefixes):
                p_len = random.randint(19, 24)
                # Generate a random public-looking IPv4 network
                network = ipaddress.IPv4Network((random.randint(0x01000000, 0xDFFFFFFF), p_len), strict=False)
                n['dynamic_prefixes'].append(str(network))
        
        local_asn = 7660
        
        # --- Point-to-Point Internal OSPF Network Calculation (203.181.194.0/24) ---
        subnet_index = (var_id - 1) % 64
        base_octet = subnet_index * 4
        router_ip_octet = base_octet + 1  
        
        internal_ip_cidr = f"203.181.194.{router_ip_octet}/30"
        internal_cisco_ip = f"203.181.194.{router_ip_octet}"
        internal_cisco_mask = "255.255.255.252"
        internal_network = f"203.181.194.{base_octet}"
        internal_wildcard = "0.0.0.3"

        # ==========================================
        # --- JUNOS CONFIGURATION ---
        # ==========================================
        junos_file_name = f"{node_name}_junos_var{var_id}.conf"
        
        junos = [
            f"### {node_name} - Junos Config Var {var_id} ({num_misconfigured} misconfigured peers) ###",
            "interfaces {"
        ]
        for idx, n in enumerate(neighbors):
            junos.append(f"    ge-0/0/{idx} {{\n        unit 0 {{\n            family inet {{\n                address {n['local_ip']}/30;\n            }}\n        }}\n    }}")
        
        # OSPF P2P Core Interface
        junos.append(f"    ge-0/0/100 {{\n        unit 0 {{\n            description \"Internal Core Link (P2P)\";\n            family inet {{\n                address {internal_ip_cidr};\n            }}\n        }}\n    }}")
        junos.append("}\npolicy-options {")
        for n in neighbors:
            junos.append(f"    policy-statement PL-IN-{n['name']} {{\n        term ALLOW {{\n            from {{")
            # Apply dynamically generated random prefix lengths
            for pfx in n['dynamic_prefixes']: 
                junos.append(f"                route-filter {pfx} exact;")
            junos.append(f"            }}\n            then accept;\n        }}\n        then reject;\n    }}")
        
        # Protocols: OSPF & BGP
        junos.append("}\nprotocols {\n    ospf {\n        area 0.0.0.0 {\n            interface ge-0/0/100.0 {\n                interface-type p2p;\n            }\n        }\n    }\n    bgp {\n        group EXTERNAL {\n            type external;")
        
        for n in neighbors:
            is_misconfigured = n['name'] in misconfigured_peer_names
            max_pfx = random.randint(1, 5) if is_misconfigured else random.randint(100, 500)
            desc = f"{n['name']} (MISCONFIGURED MAX-PFX)" if is_misconfigured else n['name']
            
            junos.append(
                f"            neighbor {n['peer_ip']} {{\n"
                f"                description \"{desc}\";\n"
                f"                import PL-IN-{n['name']};\n"
                f"                peer-as {n['asn']};\n"
                f"                family inet unicast {{\n"
                f"                    prefix-limit {{\n"
                f"                        maximum {max_pfx};\n"
                f"                        teardown 80;\n"
                f"                    }}\n"
                f"                }}\n"
                f"            }}"
            )
        junos.append("        }\n    }\n}")
        
        with open(base_dir / "junos" / junos_file_name, "w") as f:
            f.write("\n".join(junos))

        # ==========================================
        # --- CISCO IOS CONFIGURATION ---
        # ==========================================
        cisco_file_name = f"{node_name}_cisco_var{var_id}.conf"
        
        cisco = [f"! {node_name} - Cisco IOS Var {var_id} ({num_misconfigured} misconfigured peers)"]
        for idx, n in enumerate(neighbors):
            cisco.append(f"interface GigabitEthernet{idx}\n description {n['name']}\n ip address {n['local_ip']} 255.255.255.252\n!")
        
        # OSPF P2P Core Interface
        cisco.append(f"interface GigabitEthernet100\n description Internal Core Link (P2P)\n ip address {internal_cisco_ip} {internal_cisco_mask}\n ip ospf network point-to-point\n!")
        
        for idx, n in enumerate(neighbors):
            # Apply dynamically generated random prefix lengths
            for p_idx, pfx in enumerate(n['dynamic_prefixes']):
                cisco.append(f"ip prefix-list PFX-{n['name']} seq {(p_idx+1)*10} permit {pfx}")
            cisco.append(f"route-map RM-IN-{n['name']} permit 10\n match ip address prefix-list PFX-{n['name']}\n!")
        
        # OSPF Process
        cisco.append(f"router ospf 1\n network {internal_network} {internal_wildcard} area 0\n!")
        
        # BGP Process
        cisco.append(f"router bgp {local_asn}")
        for n in neighbors:
            is_misconfigured = n['name'] in misconfigured_peer_names
            max_pfx = random.randint(1, 5) if is_misconfigured else random.randint(100, 500)
            desc = f"{n['name']} (MISCONFIGURED MAX-PFX)" if is_misconfigured else n['name']
            
            cisco.append(
                f" neighbor {n['peer_ip']} remote-as {n['asn']}\n"
                f" neighbor {n['peer_ip']} description {desc}\n"
                f" neighbor {n['peer_ip']} route-map RM-IN-{n['name']} in\n"
                f" neighbor {n['peer_ip']} maximum-prefix {max_pfx}\n"
                f" !"
            )

        with open(base_dir / "cisco" / cisco_file_name, "w") as f:
            f.write("\n".join(cisco))

    print(f"Successfully generated {num_configs} variation files in './generated_configs/' (Junos and Cisco only)")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate Randomized BGP/OSPF Configs from a JSON neighbor file (Junos and Cisco).")
    parser.add_argument("file", help="Path to the input JSON file")
    parser.add_argument("count", type=int, help="Number of configuration files to generate")
    args = parser.parse_args()

    try:
        with open(args.file, 'r') as jf:
            input_data = json.load(jf)
    except Exception as e:
        print(f"Error reading JSON file: {e}")
        sys.exit(1)

    generate_randomized_configs(input_data, args.count)