#!/usr/bin/env python3
import os
import json
import ipaddress

def load_data(filepath="asn.json"):
    with open(filepath) as f:
        return json.load(f)

# === EDGE ROUTER GENERATORS ===

def generate_cisco(hostname, loopback, internal_ints, ibgp_peers, ext_peers, peer_data_dict):
    cfg = [
        f"!",
        f"hostname {hostname}",
        f"!",
        f"ip bgp-community new-format",
        f"!",
        f"interface Loopback0",
        f" ip address {loopback} 255.255.255.255",
        f" ip ospf 1 area 0",
        f"!"
    ]
    
    for c_int, j_int, desc, ip, mask, cidr in internal_ints:
        cfg.append(f"interface {c_int}")
        cfg.append(f" description {desc}")
        cfg.append(f" ip address {ip} {mask}")
        cfg.append(f" ip ospf 1 area 0")
        cfg.append(f"!")
        
    for c_int, j_int, peer_name in ext_peers:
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
    
    # Tag own networks when originated
    cfg.append(f" network 203.181.194.0 mask 255.255.254.0 route-map TAG_OWN")
    cfg.append(f" network 203.181.248.0 mask 255.255.254.0 route-map TAG_OWN")
    
    cfg.append(f" ! ibgp neighbors")
    for ip, desc in ibgp_peers:
        cfg.append(f" neighbor {ip} remote-as 7660")
        cfg.append(f" neighbor {ip} description {desc}")
        cfg.append(f" neighbor {ip} update-source loopback 0")
        cfg.append(f" neighbor {ip} send-community") # Only send community to iBGP peers
        cfg.append(f" neighbor {ip} route-map IBGP_FILTER in")
        cfg.append(f" neighbor {ip} route-map IBGP_FILTER out")

    cfg.append(f" ! ebgp neighbors")
    for _, _, peer_name in ext_peers:
        p_data = peer_data_dict[peer_name]
        ip = p_data['local_ip']
        asn = p_data['asn']
        role = p_data.get('role', 'peer').upper() # Get role for the filter name
        
        cfg.append(f" neighbor {ip} remote-as {asn}")
        cfg.append(f" neighbor {ip} description {peer_name} Peer Router")
        cfg.append(f" neighbor {ip} route-map {peer_name}_{role}_IN_FILTER in")
        cfg.append(f" neighbor {ip} route-map {peer_name}_{role}_OUT_FILTER out")
        
    cfg.append(f" !")
    for _, _, peer_name in ext_peers:
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        ip = p_data['local_ip']
        
        # TRANSIT Rule: remove max-prefixes
        if role != 'transit':
            cfg.append(f" neighbor {ip} maximum-prefix {p_data.get('max-prefixes', 100)} 80")
        
    cfg.append(f"!")
    
    # Policies & Prefix Lists
    cfg.append(f"ip prefix-list RFC1918_DENY permit 10.0.0.0/8 le 32")
    cfg.append(f"ip prefix-list RFC1918_DENY permit 172.16.0.0/12 le 32")
    cfg.append(f"ip prefix-list RFC1918_DENY permit 192.168.0.0/16 le 32")
    
    # Modified from 'le 32' to 'le 24' to drop smaller subnets
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.194.0/23 le 24")
    cfg.append(f"ip prefix-list OWN_NET permit 203.181.248.0/23 le 24")
    cfg.append(f"!")
    
    # Community Lists
    cfg.append(f"ip community-list standard COMM_CUSTOMER permit 7660:300")
    cfg.append(f"ip community-list standard COMM_PEER permit 7660:200")
    cfg.append(f"ip community-list standard COMM_OWN permit 7660:100")
    cfg.append(f"!")
    
    for _, _, peer_name in ext_peers:
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        
        # Do not create prefix-list if role is transit or ixp
        if role not in ['transit', 'ixp']:
            for pfx in p_data.get('prefixes', []):
                cfg.append(f"ip prefix-list {peer_name}_PERMIT_NET permit {pfx} le 24")
                
    cfg.append(f"!")
    
    # Route-map for tagging local OWN_NET routes
    cfg.append(f"route-map TAG_OWN permit 10")  
    cfg.append(f" match ip address prefix-list OWN_NET")
    cfg.append(f" set community 7660:100")
    cfg.append(f"!")

    cfg.append(f"route-map IBGP_FILTER permit 10")

    # Inbound and Outbound Route-Maps dynamically generated based on Role
    for _, _, peer_name in ext_peers:
        p_data = peer_data_dict[peer_name]
        role = p_data.get('role', 'peer').lower()
        role_upper = role.upper()
        
        # INBOUND FILTER
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER deny 5")
        cfg.append(f" match ip address prefix-list RFC1918_DENY")
        
        cfg.append(f"route-map {peer_name}_{role_upper}_IN_FILTER permit 10")
        if role not in ['transit', 'ixp']:
            cfg.append(f" match ip address prefix-list {peer_name}_PERMIT_NET")
            
        if role == 'peer':
            cfg.append(f" set community 7660:200")
        elif role == 'customer':
            cfg.append(f" set local-preference 1000")
            cfg.append(f" set community 7660:300")
        cfg.append(f"!")
        
        
        # OUTBOUND FILTER
        cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER deny 5")
        cfg.append(f" match ip address prefix-list RFC1918_DENY")
        
        cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER permit 10")
        if role in ['transit','peer', 'ixp']:
            cfg.append(f" match community COMM_OWN")

        if role in ['peer', 'ixp']:
            cfg.append(f"route-map {peer_name}_{role_upper}_OUT_FILTER permit 15")
            cfg.append(f" match community COMM_CUSTOMER")
        elif role == 'customer':
            # Export all except RFC1918 (which is denied in seq 5)
            pass
        cfg.append(f"!")
        
    cfg.append(f"end")
    
    return "\n".join(cfg)

# === EXTERNAL PEER GENERATORS ===

def generate_external_cisco(hostname, ixp_ip, peer_asn, local_edge_ip, prefixes):
    cfg = [
        f"!",
        f"hostname {hostname}",
        f"!",
        f"interface GigabitEthernet0/1",
        f" ip address {ixp_ip} 255.255.255.252",
        f"!",
        f"router bgp {peer_asn}",
        f" bgp router-id {ixp_ip}",
        f" neighbor {local_edge_ip} remote-as 7660",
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

# === MAIN LOOP ===

def main():
    try:
        PEER = load_data('asn.json')
    except Exception as e:
        print(f"Failed to load asn.json: {e}")
        return

    CONFIG_DIR = "datasets"
    os.makedirs(f"{CONFIG_DIR}", exist_ok=True)

    EDGE_ROUTERS = {
        1: {
            "loopback": "203.181.194.1",
            "internal_ints": [
                ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 4", "203.181.194.129", "255.255.255.252", 30),
                ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 2", "203.181.194.133", "255.255.255.252", 30),
            ],
            "ibgp_peers": [
                ("203.181.194.2", "Edge Router 2"),
                ("203.181.194.3", "Edge Router 3"),
                ("203.181.194.4", "Edge Router 4")
            ],
            "ext_peers": [
                ("GigabitEthernet1/1", "ge-0/1/1", "KOREN"),
                ("GigabitEthernet1/2", "ge-0/1/2", "KREONET"),
                ("GigabitEthernet1/3", "ge-0/1/3", "HKIX"),
                ("GigabitEthernet1/4", "ge-0/1/4", "CSTNET"),
                ("GigabitEthernet1/5", "ge-0/1/5", "CNGI-6IX"),
                ("GigabitEthernet1/6", "ge-0/1/6", "TEIN-HK")
            ]
        },
        2: {
            "loopback": "203.181.194.2",
            "internal_ints": [
                ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.134", "255.255.255.252", 30),
                ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 3", "203.181.194.137", "255.255.255.252", 30),
                ("GigabitEthernet0/2", "ge-0/0/2", "Link to Edge Router 4", "203.181.194.141", "255.255.255.252", 30),
            ],
            "ibgp_peers": [
                ("203.181.194.1", "Edge Router 1"),
                ("203.181.194.3", "Edge Router 3"),
                ("203.181.194.4", "Edge Router 4")
            ],
            "ext_peers": [
                ("GigabitEthernet1/1", "ge-0/1/1", "SINGAREN"),
                ("GigabitEthernet1/2", "ge-0/1/2", "TEIN-SG"),
                ("GigabitEthernet1/3", "ge-0/1/3", "ASGC-SG")
            ]
        },
        3: {
            "loopback": "203.181.194.3",
            "internal_ints": [
                ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.142", "255.255.255.252", 30),
            ],
            "ibgp_peers": [
                ("203.181.194.1", "Edge Router 1"),
                ("203.181.194.2", "Edge Router 2"),
                ("203.181.194.4", "Edge Router 4")
            ],
            "ext_peers": [
                ("GigabitEthernet1/1", "ge-0/1/1", "THAIREN"),
                ("GigabitEthernet1/2", "ge-0/1/2", "THAISARN")
            ]
        },
        4: {
            "loopback": "203.181.194.4",
            "internal_ints": [
                ("GigabitEthernet0/0", "ge-0/0/0", "Link to Edge Router 1", "203.181.194.130", "255.255.255.252", 30),
                ("GigabitEthernet0/1", "ge-0/0/1", "Link to Edge Router 2", "203.181.194.138", "255.255.255.252", 30),
            ],
            "ibgp_peers": [
                ("203.181.194.1", "Edge Router 1"),
                ("203.181.194.2", "Edge Router 2"),
                ("203.181.194.3", "Edge Router 3")
            ],
            "ext_peers": [
                ("GigabitEthernet1/1", "ge-0/1/1", "TRANSPAC"),
                ("GigabitEthernet1/2", "ge-0/1/2", "INTERNET2"),
                ("GigabitEthernet1/3", "ge-0/1/3", "ASTI"),
                ("GigabitEthernet1/4", "ge-0/1/4", "ASGC-TW"),
                ("GigabitEthernet1/5", "ge-0/1/5", "TEIN-JP")
            ]
        }
    }

    # 1. GENERATE EDGE ROUTERS
    for i, data in EDGE_ROUTERS.items():
        hostname = f"apanjp-7600-edge-{i:02d}"
        c_cfg = generate_cisco(hostname, data['loopback'], data['internal_ints'], data['ibgp_peers'], data['ext_peers'], PEER)
        
        with open(f"{CONFIG_DIR}/{hostname}.cfg", "w") as f: 
            f.write(c_cfg)

    # 2. GENERATE EXTERNAL PEERS
    for peer_key, peer_data in PEER.items():
        hostname = f"{peer_key}-{peer_data['asn']}"
        prefixes = peer_data.get('prefixes', [])
        
        c_cfg = generate_external_cisco(
            hostname, 
            peer_data['local_ip'], 
            peer_data['asn'], 
            peer_data['peer_ip'], 
            prefixes
        )
        
        with open(f"{CONFIG_DIR}/{hostname}.cfg", "w") as f: 
            f.write(c_cfg)
            
    print(f"Successfully synthesized {len(os.listdir(f'{CONFIG_DIR}'))} Cisco config files.")

if __name__ == "__main__":
    main()
