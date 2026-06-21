#!/bin/bash
# Configuration
LOCAL_ASN=7660
ASN_FILE="asn.json"
PEERINGDB_DIR="experiments_dataset/00-peeringdb_records"
RPSL_DIR="experiments_dataset/00-irr_objects"
EXP_ANOM=("heavy_anomaly" "multi_anomaly" "single_anomaly")
EXPERIMENT_TYPES=("err_extra_pl" "err_loose_pl" "err_missing_pl" "err_wrong_pl")

echo "Starting BGP Validation Experiment Batch..."
for EXP_ANOM in "${EXP_ANOM[@]}"; do 
    for EXPERIMENT_TYPE in "${EXPERIMENT_TYPES[@]}"; do
        echo "========================================================"
        echo "Experiment Type: ${EXPERIMENT_TYPE}"

        for i in $(seq 1 50); do
            SUFFIX=$(printf "%02d" $i)
            CONFIG_DIR="prefix_list_experiments/${EXP_ANOM}/${EXPERIMENT_TYPE}_${SUFFIX}"

            echo "--------------------------------------------------------"
            echo "Running Experiment: ${EXPERIMENT_TYPE}_${SUFFIX}"
            echo "Config Dir: ${CONFIG_DIR}"

            python3 experiment1_llm_run.py \
                --config-dir "$CONFIG_DIR" \
                --local-asn "$LOCAL_ASN" \
                --violation-type "prefix-lists"

            if [ $? -eq 0 ]; then
                echo "Experiment ${EXPERIMENT_TYPE}_${SUFFIX} completed successfully."
            else
                echo "Experiment ${EXPERIMENT_TYPE}_${SUFFIX} failed."
            fi
        done
    done
done

echo "All experiments finished."