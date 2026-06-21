#!/usr/bin/env python3
import os
import json
import random
import ipaddress

def load_data(filepath="asn.json"):
    with open(filepath) as f:
        return json.load(f)

# === FULL TOPOLOGY DEFINITION ===

EDGE_ROUTERS = {
    1: {
        "loopback": "203.181.194.1",
        "internal_ints": [
            ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 4", "203.181.194.129", "255.255.255.252", 30),
            ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 2", "203.181.194.133", "255.255.255.252", 30),
        ],
        "ibgp_peers": [("203.181.194.2", "Edge Router 2"), ("203.181.194.3", "Edge Router 3"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [
            ("GigabitEthernet1/1", "ge-0/1/1", "KOREN"), ("GigabitEthernet1/2", "ge-0/1/2", "KREONET"),
            ("GigabitEthernet1/3", "ge-0/1/3", "HKIX"), ("GigabitEthernet1/4", "ge-0/1/4", "CSTNET"),
            ("GigabitEthernet1/5", "ge-0/1/5", "CNGI-6IX"), ("GigabitEthernet1/6", "ge-0/1/6", "TEIN-HK")
        ]
    },
    2: {
        "loopback": "203.181.194.2",
        "internal_ints": [
            ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.134", "255.255.255.252", 30),
            ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 3", "203.181.194.137", "255.255.255.252", 30),
            ("GigabitEthernet0/2", "ge-0/0/2", "Link to Edge Router 4", "203.181.194.141", "255.255.255.252", 30),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.3", "Edge Router 3"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [
            ("GigabitEthernet1/1", "ge-0/1/1", "SINGAREN"), ("GigabitEthernet1/2", "ge-0/1/2", "TEIN-SG"),
            ("GigabitEthernet1/3", "ge-0/1/3", "ASGC-SG")
        ]
    },
    3: {
        "loopback": "203.181.194.3",
        "internal_ints": [
            ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.142", "255.255.255.252", 30),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.2", "Edge Router 2"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [
            ("GigabitEthernet1/1", "ge-0/1/1", "THAIREN"), ("GigabitEthernet1/2", "ge-0/1/2", "THAISARN")
        ]
    },
    4: {
        "loopback": "203.181.194.4",
        "internal_ints": [
            ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.130", "255.255.255.252", 30),
            ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 2", "203.181.194.138", "255.255.255.252", 30),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.2", "Edge Router 2"), ("203.181.194.3", "Edge Router 3")],
        "ext_peers": [
            ("GigabitEthernet1/1", "ge-0/1/1", "TRANSPAC"), ("GigabitEthernet1/2", "ge-0/1/2", "INTERNET2"),
            ("GigabitEthernet1/3", "ge-0/1/3", "ASTI"), ("GigabitEthernet1/4", "ge-0/1/4", "ASGC-TW"),
            ("GigabitEthernet1/5", "ge-0/1/5", "TEIN-JP")
        ]
    }
}

# === EDGE ROUTER GENERATOR (WITH INTENT MISALIGNMENT INJECTION) ===

def generate_edge_router(hostname, loopback, internal_ints, ibgp_peers, ext_peers, peer_data_dict, targeted_errors):
    cfg = [
        f"!", f"hostname {hostname}", f"!", f"ip bgp-community new-format", f"!",
        f"interface Loopback0", f" ip address {loopback} 255.255.255.255", f" ip ospf 1 area 0", f"!"
    ]
    
    for c_int, j_int, desc, ip, mask, cidr in internal_ints:
        cfg.append(f"interface {c_int}")
        cfg.append(f" description {desc}")
        cfg.append(f" ip address {ip} {mask}")
        cfg.append(f" ip ospf 1 area 0")
        cfg.append(f"!")
        
    for c_int, j_int, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        cfg.append(f"interface {c_int}")
        cfg.append(f" description Link to {peer_name} Peer")
        cfg.append(f" ip address {p_data['peer_ip']} 255.255.255.252")
        cfg.append(f"!")
        
    cfg.append(f"router ospf 1")
    cfg.append(f" router-id {loopback}")
    cfg.append(f"!")
    
    cfg.append(f"router bgp 7660")
    cfg.append(f" bgp router-id {loopback}")
    cfg.append(f" network 203.181.194.0 mask 255.255.254.0 route-map TAG_OWN")
    cfg.append(f" network 203.181.248.0 mask 255.255.254.0 route-map TAG_OWN")
    
    cfg.append(f" ! ibgp neighbors")
    for ip, desc in ibgp_peers:
        cfg.append(f" neighbor {ip} remote-as 7660")
        cfg.append(f" neighbor {ip} description {desc}")
        cfg.append(f" neighbor {ip} update-source loopback 0")
        cfg.append(f" neighbor {ip} send-community")
        
    cfg.append(f" ! ebgp neighbors")
    for _, _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        ip = p_data['local_ip']
        asn = p_data['asn']
        role = p_data.get('role', 'peer').upper()
        
        cfg.append(f" neighbor {ip} remote-as {asn}")
        cfg.append(f" neighbor {ip} description {peer_name} Peer Router")
        cfg.append(f" neighbor {ip} route-map {peer_name}_{role}_IN_FILTER in")
        cfg.append(f" neighbor {ip} route-map {peer_name}_{role}_OUT_FILTER out")
        
    cfg.append(f" !")
    
    # --- STANDARD BGP PEER SETTINGS (Max-Prefix Baseline) ---
    for _, _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        ip = p_data['local_ip']
        
        apply_max_prefix = (role != 'transit')
        max_pfx_val = p_data.get('max-prefixes', 100)
        
        if apply_max_prefix:
            cfg.append(f" neighbor {ip} maximum-prefix {max_pfx_val} 80")
            
    cfg.append(f"!")
    
    # Policies & Prefix Lists
    cfg.append(f"ip prefix-list RFC1918_DENY permit 10.0.0.0/8 le 32")
    cfg.append(f"ip prefix-list RFC1918_DENY permit 172.16.0.0/12 le 32")
    cfg.append(f"ip prefix-list RFC1918_DENY permit 192.168.0.0/16 le 32")
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.194.0/23 le 24")
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.248.0/23 le 24")
    cfg.append(f"!")
    
    cfg.append(f"ip community-list standard COMM_CUSTOMER permit 7660:300")
    cfg.append(f"ip community-list standard COMM_OWN_CUST permit 7660:100")
    cfg.append(f"ip community-list standard COMM_OWN_CUST permit 7660:300")
    cfg.append(f"!")
    
    # --- PREFIX LISTS (WITH DEFAULT ROUTE LEAK INJECTION) ---
    for _, _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        p_errors = targeted_errors.get(peer_name, {})
        
        # If treated as transit erroneously, we drop strict prefix filtering
        generate_prefix_list = role not in ['transit', 'ixp']
        if p_errors.get("treated_as_transit"):
            generate_prefix_list = False
            
        if generate_prefix_list:
            for pfx in p_data.get('prefixes', []):
                cfg.append(f"ip prefix-list {peer_name}_PERMIT_NET permit {pfx} le 24")
                
        # Error Injection 3: Peer allowed default routes
        if p_errors.get("peer_allowed_default_route"):
            cfg.append(f"ip prefix-list {peer_name}_PERMIT_NET permit 0.0.0.0/0")
                
    cfg.append(f"!")
    cfg.append(f"route-map TAG_OWN permit 10")
    cfg.append(f" match ip address prefix-list OWN_NET")
    cfg.append(f" set community 7660:100")
    cfg.append(f"!")

    # --- ROUTE-MAPS (WITH ROLE MISALIGNMENT INJECTION) ---
    for _, _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        role_upper = role.upper()
        p_errors = targeted_errors.get(peer_name, {})
        
        # Error Injection 1: Customer treated as Transit
        effective_role = 'transit' if p_errors.get("treated_as_transit") else role

        # INBOUND
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER deny 5")
        cfg.append(f" match ip address prefix-list RFC1918_DENY")
        
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER permit 10")
        
        enforce_prefix_match = effective_role not in ['transit', 'ixp']
        # If we injected a default route allowance, we still need to match the prefix list we generated
        if enforce_prefix_match or p_errors.get("peer_allowed_default_route"):
            cfg.append(f" match ip address prefix-list {peer_name}_PERMIT_NET")
            
        if effective_role == 'peer':
            cfg.append(f" set community 7660:200")
        elif effective_role == 'customer':
            cfg.append(f" set local-preference 1000")
            cfg.append(f" set community 7660:300")
            
        # Error Injection 2: Transit assigned customer local preference
        if p_errors.get("transit_assigned_customer_lp"):
            cfg.append(f" set local-preference 1000")
        cfg.append(f"!")
        
        # OUTBOUND
        cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER deny 5")
        cfg.append(f" match ip address prefix-list RFC1918_DENY")
        cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER permit 10")
        
        if effective_role == 'transit':
            # Transit normally only gets advertised customer routes. 
            # If a customer is treated as transit (Error #1), this wrongly restricts what they receive!
            cfg.append(f" match community COMM_CUSTOMER")
        elif effective_role in ['peer', 'ixp']:
            cfg.append(f" match community COMM_OWN_CUST")
        cfg.append(f"!")
        
    cfg.append(f"end")
    return "\n".join(cfg)

# === EXTERNAL PEER GENERATOR ===

def generate_external_cisco(hostname, ixp_ip, peer_asn, local_edge_ip, prefixes):
    cfg = [
        f"!", f"hostname {hostname}", f"!", f"interface GigabitEthernet0/1",
        f" ip address {ixp_ip} 255.255.255.252", f"!", f"router bgp {peer_asn}",
        f" bgp router-id {ixp_ip}", f" neighbor {local_edge_ip} remote-as 7660",
        f" neighbor {local_edge_ip} description Peering link to AS7660"
    ]
    for pfx in prefixes:
        try:
            net = ipaddress.IPv4Network(pfx, strict=False)
            cfg.append(f" network {net.network_address} mask {net.netmask}")
        except ValueError:
            pass
    cfg.append(f"!")
    cfg.append(f"end")
    return "\n".join(cfg)

# === MAIN DATASET GENERATION LOOP ===

def main():
    try:
        PEER_DATA = load_data('asn.json')
    except Exception as e:
        print(f"Failed to load asn.json: {e}")
        return

    all_active_peers = []
    for router_id, r_data in EDGE_ROUTERS.items():
        for _, _, p_name in r_data['ext_peers']:
            if p_name in PEER_DATA:
                all_active_peers.append(p_name)

    BASE_DIR = "data_experiment_intent/heavy_anomaly"
    os.makedirs(BASE_DIR, exist_ok=True)

    # =====================================================================
    # EXPERIMENT CONFIGURATION
    # The 'error_types' list controls exactly which errors are permitted 
    # to be generated during that batch.
    # =====================================================================
    EXPERIMENT_PROFILES = [
        {
            "prefix": "baseline", 
            "count": 0, 
            "error_count": 0, 
            "error_types": []
        },
        {
            "prefix": "transit_misconfigs_only", 
            "count": 100, 
            "error_count": 6, 
            "error_types": ["transit_assigned_customer_lp"]
        },
        {
            "prefix": "peer_leaks_only", 
            "count": 100, 
            "error_count": 6, 
            "error_types": ["peer_allowed_default_route"]
        },
        {
            "prefix": "treated_as_transit", 
            "count": 100, 
            "error_count": 6, 
            "error_types": [
                "treated_as_transit", 
            ]
        }
    ]

    total_generated = 0

    for profile in EXPERIMENT_PROFILES:
        for i in range(profile["count"]):
            exp_id = f"{profile['prefix']}_{i+1:02d}"
            exp_dir = os.path.join(BASE_DIR, exp_id)
            cisco_dir = os.path.join(exp_dir, "configs")
            os.makedirs(cisco_dir, exist_ok=True)
            
            allowed_errors = profile.get("error_types", [])
            targeted_errors = {}
            
            # Step 1: Filter peers that are actually eligible for the requested error types
            eligible_peers = []
            for peer in all_active_peers:
                role = PEER_DATA[peer].get('role', 'peer').lower()
                applicable_errors = []
                
                if role == 'transit' and "transit_assigned_customer_lp" in allowed_errors:
                    applicable_errors.append("transit_assigned_customer_lp")
                
                if role == 'customer' and "treated_as_transit" in allowed_errors:
                    applicable_errors.append("treated_as_transit")
                    
                if role in ['peer', 'ixp']:
                    if "treated_as_transit" in allowed_errors:
                        applicable_errors.append("treated_as_transit")
                    if "peer_allowed_default_route" in allowed_errors:
                        applicable_errors.append("peer_allowed_default_route")
                
                # If this peer's role supports at least one allowed error, they are a candidate
                if applicable_errors:
                    eligible_peers.append((peer, applicable_errors))
            
            # Step 2: Randomly sample from only the eligible peers
            target_count = min(profile["error_count"], len(eligible_peers))
            selected_peer_tuples = random.sample(eligible_peers, target_count)
            
            # Step 3: Assign a valid error type to the selected peers
            for peer, applicable_errors in selected_peer_tuples:
                chosen_error = random.choice(applicable_errors)
                targeted_errors[peer] = {chosen_error: True}
            
            print(f"Generating {exp_id} | Misaligned Intents: {targeted_errors}")
            
            # Generate All 4 Edge Routers
            for router_id, data in EDGE_ROUTERS.items():
                hostname = f"apanjp-7660-edge-{router_id:02d}"
                edge_cfg = generate_edge_router(
                    hostname, data['loopback'], data['internal_ints'], 
                    data['ibgp_peers'], data['ext_peers'], PEER_DATA, targeted_errors
                )
                with open(os.path.join(cisco_dir, f"{hostname}.cfg"), "w") as f:
                    f.write(edge_cfg)

            # Generate All External Peers
            for peer_name in all_active_peers:
                p_data = PEER_DATA[peer_name]
                ext_hostname = f"{peer_name}-{p_data['asn']}"
                ext_cfg = generate_external_cisco(
                    ext_hostname, p_data['local_ip'], p_data['asn'], 
                    p_data['peer_ip'], p_data.get('prefixes', [])
                )
                with open(os.path.join(cisco_dir, f"{ext_hostname}.cfg"), "w") as f:
                    f.write(ext_cfg)
                    
            # Save Metadata Ground Truth
            metadata = {
                "experiment_id": exp_id,
                "profile": profile["prefix"],
                "total_edge_routers": 4,
                "total_external_peers": len(all_active_peers),
                "intent_misalignment_count": len(targeted_errors),
                "injected_misalignments": targeted_errors
            }
            with open(os.path.join(exp_dir, "metadata.json"), "w") as f:
                json.dump(metadata, f, indent=4)
                
            total_generated += 1

    print(f"\nSuccessfully generated {total_generated} full-topology datasets in './{BASE_DIR}/'")

if __name__ == "__main__":
    main()