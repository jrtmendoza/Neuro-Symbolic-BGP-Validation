import pandas as pd
from pybatfish.client.session import Session
from pybatfish.datamodel import *
from pybatfish.datamodel.answer import *
from pybatfish.datamodel.flow import *

#pd.set_option('display.max_rows', None)
#pd.set_option('display.max_columns', None)
#pd.set_option('display.max_colwidth', None)
#pd.set_option('display.width', None)
              
bf = Session(host="10.158.98.15")

#bf.set_network("large_scale_experiment")
bf.set_network("network_snapshots")
# Batfish ingests the folder, parses the AST, and builds the 100-node model instantly
#bf.init_snapshot("network_snapshots/large_scale_topology", name="lcn", overwrite=True)
bf.init_snapshot("network_snapshots", name="lcn", overwrite=True)

# Run a quick sanity query across all 100 routers to confirm topology initialization
bgp_sessions = bf.q.bgpSessionStatus().answer().frame()
parse_status = bf.q.fileParseStatus().answer().frame()
bgp_compat = bf.q.bgpSessionCompatibility().answer().frame()
bgp_peers = bf.q.bgpPeerConfiguration(nodes='/apanjp/').answer().frame()
#rib_df = bf.q.routes(nodes="apanjp-7600-edge-01",protocols="bgp").answer().frame()
rib_df = bf.q.bgpRib(nodes='/apanjp/').answer().frame()
ref_df = bf.q.referencedStructures().answer().frame()
named_df = bf.q.namedStructures(nodes='/apanjp/').answer().frame()
init_issues = bf.q.initIssues().answer()

print(parse_status)
print(bgp_sessions)
print(bgp_compat)
#print(init_issues)
#print(rib_df)
print(bgp_peers)
#print(named_df)
#print(ref_df)
#print(f"Total simulated BGP sessions compiled: {len(bgp_sessions)}")