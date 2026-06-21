#!/bin/bash
# Configuration
LOCAL_ASN=7660
ASN_FILE="asn.json"
PEERINGDB_DIR="experiments_dataset/00-peeringdb_records"
RPSL_DIR="experiments_dataset/00-irr_objects"
EXP_ANOM=( "multi_anomaly")
EXPERIMENT_TYPES=("err_loose_pl" "err_missing_pl" "err_wrong_pl" )

echo "Starting BGP Validation Experiment Batch..."

# Iterate from 1 to 9, using printf to ensure leading zero padding (01, 02, etc.)
for EXP_TYPES in "${EXPERIMENT_TYPES[@]}"; do 
    for ANOM in "${EXP_ANOM[@]}"; do 
        for i in {1..5}; do
            SUFFIX=$(printf "%02d" $i)
            CONFIG_DIR="data_experiment_prefix-list/${ANOM}/${EXP_TYPES}_${SUFFIX}"

            echo "--------------------------------------------------------"
            echo "Running Experiment: ${SUFFIX}"
            echo "Config Dir: ${CONFIG_DIR}"

            python3 experiment2_neurosym_run.py \
                --config-dir "$CONFIG_DIR" \
                --local-asn "$LOCAL_ASN" \
                --violation-type "route-map, prefix-list"

            if [ $? -eq 0 ]; then
                echo "Experiment ${SUFFIX} completed successfully."
            else
                echo "Experiment ${SUFFIX} failed."
            fi
        done
    done
done
echo "All experiments finished."
