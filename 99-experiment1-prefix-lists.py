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
            ("GigabitEthernet0/0", "Link to Edge Router 4", "203.181.194.129", "255.255.255.252"),
            ("GigabitEthernet0/1", "Link to Edge Router 2", "203.181.194.133", "255.255.255.252"),
        ],
        "ibgp_peers": [("203.181.194.2", "Edge Router 2"), ("203.181.194.3", "Edge Router 3"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [("GigabitEthernet1/1", "KOREN"), ("GigabitEthernet1/2", "KREONET"), ("GigabitEthernet1/3", "HKIX"), ("GigabitEthernet1/4", "CSTNET"), ("GigabitEthernet1/5", "CNGI-6IX"), ("GigabitEthernet1/6", "TEIN-HK")]
    },
    2: {
        "loopback": "203.181.194.2",
        "internal_ints": [
            ("GigabitEthernet0/0", "Link to Edge Router 1", "203.181.194.134", "255.255.255.252"),
            ("GigabitEthernet0/1", "Link to Edge Router 3", "203.181.194.137", "255.255.255.252"),
            ("GigabitEthernet0/2", "Link to Edge Router 4", "203.181.194.141", "255.255.255.252"),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.3", "Edge Router 3"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [("GigabitEthernet1/1", "SINGAREN"), ("GigabitEthernet1/2", "TEIN-SG"), ("GigabitEthernet1/3", "ASGC-SG")]
    },
    3: {
        "loopback": "203.181.194.3",
        "internal_ints": [
            ("GigabitEthernet0/0", "Link to Edge Router 1", "203.181.194.142", "255.255.255.252"),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.2", "Edge Router 2"), ("203.181.194.4", "Edge Router 4")],
        "ext_peers": [("GigabitEthernet1/1", "THAIREN"), ("GigabitEthernet1/2", "THAISARN")]
    },
    4: {
        "loopback": "203.181.194.4",
        "internal_ints": [
            ("GigabitEthernet0/0", "Link to Edge Router 1", "203.181.194.130", "255.255.255.252"),
            ("GigabitEthernet0/1", "Link to Edge Router 2", "203.181.194.138", "255.255.255.252"),
        ],
        "ibgp_peers": [("203.181.194.1", "Edge Router 1"), ("203.181.194.2", "Edge Router 2"), ("203.181.194.3", "Edge Router 3")],
        "ext_peers": [("GigabitEthernet1/1", "TRANSPAC"), ("GigabitEthernet1/2", "INTERNET2"), ("GigabitEthernet1/3", "ASTI"), ("GigabitEthernet1/4", "ASGC-TW"), ("GigabitEthernet1/5", "TEIN-JP")]
    }
}

# === EDGE ROUTER GENERATOR ===

def generate_edge_router(hostname, loopback, internal_ints, ibgp_peers, ext_peers, peer_data_dict, targeted_errors):
    cfg = [
        f"!", f"hostname {hostname}", f"!", f"ip bgp-community new-format", f"!",
        f"interface Loopback0", f" ip address {loopback} 255.255.255.255", f" ip ospf 1 area 0", f"!"
    ]
    
    for c_int, desc, ip, mask in internal_ints:
        cfg.append(f"interface {c_int}\n description {desc}\n ip address {ip} {mask}\n ip ospf 1 area 0\n!")
        
    for c_int, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        cfg.append(f"interface {c_int}\n description Link to {peer_name}\n ip address {peer_data_dict[peer_name]['peer_ip']} 255.255.255.252\n!")
        
    cfg.extend([f"router ospf 1", f" router-id {loopback}", f"!"])
    cfg.extend([f"router bgp 7660", 
                f" bgp router-id {loopback}", 
                f" network 203.181.194.0 mask 255.255.254.0 route-map TAG_OWN",
                f" network 203.181.248.0 mask 255.255.254.0 route-map TAG_OWN"])
    
    cfg.append(f" ! ibgp neighbors")
    for ip, desc in ibgp_peers:
        cfg.extend([f" neighbor {ip} remote-as 7660", f" neighbor {ip} update-source loopback 0"])
        
    cfg.append(f" ! ebgp neighbors")
    for _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        ip, asn, role = p_data['local_ip'], p_data['asn'], p_data.get('role', 'peer').upper()
        
        cfg.extend([
            f" neighbor {ip} remote-as {asn}",
            f" neighbor {ip} description {peer_name} Peer",
            f" neighbor {ip} route-map {peer_name}_{role}_IN_FILTER in",
            f" neighbor {ip} route-map {peer_name}_{role}_OUT_FILTER out"
        ])
        
        # Do not set max-prefixes for Transit or IXP neighbors
        if role.lower() not in ['transit']:
            cfg.append(f" neighbor {ip} maximum-prefix {p_data.get('max-prefixes', 100)} 80")
            
    cfg.append(f"!")
    
    # Standard Prefix Lists
    cfg.append(f'''ip prefix-list RFC1918_DENY permit 10.0.0.0/8 le 32\nip prefix-list RFC1918_DENY permit 192.168.0.0/16 le 32\nip prefix-list RFC1918_DENY permit 172.16.0.0/12 le 32\n''')
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.194.0/23 le 24\n!")
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.248.0/23 le 24\n!")
    
    # --- GLUE RECORD ---
    # Adding a static route to Null0 for the advertised network to prevent routing loops
    cfg.append(f"ip route 203.181.194.0 255.255.254.0 Null0")
    cfg.append(f"ip route 203.181.248.0 255.255.254.0 Null0")
    cfg.append(f"!")
    
    # --- PREFIX-LIST ERROR INJECTION ---
    for _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        p_errors = targeted_errors.get(peer_name, {})
        
        # Base logic: Peer/Customer gets a prefix list, Transit does not.
        generate_prefix_list = role not in ['transit', 'ixp']
        
        # Error 1: Force transit to have a strict prefix list
        if p_errors.get("transit_filtering_error") and role == 'transit':
            generate_prefix_list = True
            
        # Error 2: Completely miss the prefix-list generation
        if p_errors.get("missing_prefix_list"):
            generate_prefix_list = False
            
        if generate_prefix_list:
            prefixes = p_data.get('prefixes', [])
            
            # Error 3: Apply the wrong/erroneous prefixes entirely
            if p_errors.get("erroneous_prefix_list"):
                prefixes = [f"203.0.113.{random.randint(0, 200)}/24"]
                
            # Error 5 (NEW): Loose filtering - accept everything
            if p_errors.get("loose_inbound_filtering"):
                # Replaces strict network constraints with a massive catch-all
                prefixes = ["0.0.0.0/0"]
                
            for pfx in prefixes:
                cfg.append(f"ip prefix-list {peer_name}_PERMIT_NET permit {pfx} le 24")
                
            # Error 4: Add an extra, unauthorized prefix
            if p_errors.get("extra_prefix_list") and not p_errors.get("loose_inbound_filtering"):
                cfg.append(f"ip prefix-list {peer_name}_PERMIT_NET permit 198.51.100.0/24 le 24")
                
    cfg.append(f"!")

    # --- ROUTE-MAP GENERATION ---
    for _, peer_name in ext_peers:
        if peer_name not in peer_data_dict: continue
        role = peer_data_dict[peer_name].get('role', 'peer').lower()
        role_upper = role.upper()
        p_errors = targeted_errors.get(peer_name, {})
        
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER deny 5")
        cfg.append(f" match ip address prefix-list RFC1918_DENY")
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER permit 10")
        
        # Apply strict Local Preference constraint for Customer roles
        if role == 'customer':
            cfg.append(f" set local-preference 1000")
        
        # Enforce prefix-list match in route-map
        enforce_prefix_match = role not in ['transit', 'ixp']
        if p_errors.get("transit_filtering_error") and role == 'transit':
             enforce_prefix_match = True
             
        if enforce_prefix_match:
            # Even if 'missing_prefix_list' is triggered, we STILL write this match statement.
            # This is what creates the dangling reference config error.
            cfg.append(f" match ip address prefix-list {peer_name}_PERMIT_NET")
            
        cfg.append(f"!")
        
        cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER permit 10\n!")
        
    cfg.append(f"end")
    return "\n".join(cfg)

# === EXTERNAL PEER GENERATOR ===
def generate_external_cisco(hostname, ixp_ip, peer_asn, local_edge_ip, prefixes):
    cfg = [
        f"!", f"hostname {hostname}", f"!", f"interface GigabitEthernet0/1",
        f" ip address {ixp_ip} 255.255.255.252", f"!", f"router bgp {peer_asn}",
        f" bgp router-id {ixp_ip}", f" neighbor {local_edge_ip} remote-as 7660",
    ]
    for pfx in prefixes:
        try:
            net = ipaddress.IPv4Network(pfx, strict=False)
            cfg.append(f" network {net.network_address} mask {net.netmask}")
        except ValueError:
            pass
    cfg.append(f"!\nend")
    return "\n".join(cfg)

# === MAIN EXPERIMENT ENGINE ===

def main():
    try:
        PEER_DATA = load_data('asn.json')
    except Exception as e:
        print(f"Error loading asn.json: {e}")
        return

    all_active_peers = [p_name for r_data in EDGE_ROUTERS.values() for _, p_name in r_data['ext_peers'] if p_name in PEER_DATA]

    BASE_DIR = "data_experiment_prefix-list/heavy_anomaly"
    os.makedirs(BASE_DIR, exist_ok=True)

    # =====================================================================
    # PREFIX-LIST EXPERIMENT PROFILES
    # =====================================================================
    EXPERIMENT_PROFILES = [
        {"prefix": "baseline_no_errors", "count": 1, "error_count": 0, "error_types": []},
        {"prefix": "err_missing_pl", "count": 100, "error_count": 6, "error_types": ["missing_prefix_list"]},
        {"prefix": "err_extra_pl", "count": 100, "error_count": 6, "error_types": ["extra_prefix_list"]},
        {"prefix": "err_wrong_pl", "count": 100, "error_count": 6, "error_types": ["erroneous_prefix_list"]},
        {"prefix": "err_loose_pl", "count": 100, "error_count": 6, "error_types": ["loose_inbound_filtering"]},
        {"prefix": "err_transit_filter", "count": 1, "error_count": 3, "error_types": ["transit_filtering_error"]},
        {"prefix": "err_chaos_combined", "count": 1, "error_count": 3, "error_types": ["missing_prefix_list", "extra_prefix_list", "erroneous_prefix_list", "loose_inbound_filtering", "transit_filtering_error"]}
    ]

    total_generated = 0

    for profile in EXPERIMENT_PROFILES:
        for i in range(profile["count"]):
            exp_id = f"{profile['prefix']}_{i+1:02d}"
            exp_dir = os.path.join(BASE_DIR, exp_id)
            cisco_dir = os.path.join(exp_dir, "configs")
            os.makedirs(cisco_dir, exist_ok=True)
            
            erroneous_peers = random.sample(all_active_peers, min(profile["error_count"], len(all_active_peers)))
            targeted_errors = {}
            
            # Map specific prefix-list errors to the randomly chosen peers
            for peer in erroneous_peers:
                role = PEER_DATA[peer].get('role', 'peer').lower()
                applicable_errors = profile["error_types"].copy()
                
                # Transit specific logic
                if "transit_filtering_error" in applicable_errors and role != 'transit':
                    applicable_errors.remove("transit_filtering_error")
                if role == 'transit' and not applicable_errors:
                     applicable_errors.append("transit_filtering_error")
                
                if applicable_errors:
                    chosen_error = random.choice(applicable_errors)
                    targeted_errors[peer] = {chosen_error: True}
            
            print(f"Generating {exp_id} | Injected Anomalies: {targeted_errors}")
            
            # Generate Edge Routers
            for router_id, data in EDGE_ROUTERS.items():
                hostname = f"apanjp-7660-edge-{router_id:02d}"
                edge_cfg = generate_edge_router(
                    hostname, data['loopback'], data['internal_ints'], 
                    data['ibgp_peers'], data['ext_peers'], PEER_DATA, targeted_errors
                )
                with open(os.path.join(cisco_dir, f"{hostname}.cfg"), "w") as f:
                    f.write(edge_cfg)

            # Generate External Peers
            for peer_name in all_active_peers:
                p_data = PEER_DATA[peer_name]
                ext_cfg = generate_external_cisco(
                    f"{peer_name}-{p_data['asn']}", p_data['local_ip'], p_data['asn'], 
                    p_data['peer_ip'], p_data.get('prefixes', [])
                )
                with open(os.path.join(cisco_dir, f"{peer_name}-{p_data['asn']}.cfg"), "w") as f:
                    f.write(ext_cfg)
                    
            # Ground Truth Metadata
            metadata = {
                "experiment_id": exp_id,
                "profile": profile["prefix"],
                "total_edge_routers": 4,
                "total_external_peers": len(all_active_peers),
                "injected_errors": targeted_errors
            }
            with open(os.path.join(exp_dir, "metadata.json"), "w") as f:
                json.dump(metadata, f, indent=4)
                
            total_generated += 1

    print(f"\nSuccessfully generated {total_generated} prefix-list experiment datasets in './{BASE_DIR}/'")

if __name__ == "__main__":
    main()