pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/poseidon.circom";

/*
 * QuantumRiskGate — Multi-signal ZK proof for SOC session validation.
 * Proves that a session exceeds the risk threshold WITHOUT revealing raw telemetry.
 *
 * Private signals (never on-chain):
 *   - privateRiskScore       : composite ML score * 1000 (0..1000)
 *   - privateMaliciousIPs    : count of flagged IPs in session
 *   - privateAuthFailures    : SSH fail count before transaction
 *   - privateGeoHops         : distinct country count in session
 *   - privateQuantumFlag     : 1 if HNDL pattern detected, else 0
 *
 * Public signals:
 *   - publicRiskThreshold    : minimum risk score to flag (e.g. 650 = 0.65)
 *   - publicSessionHash      : Poseidon(session_id) commitment
 *
 * Outputs:
 *   - allowed                : 1 if riskScore >= threshold
 *   - quantumRisk            : mirrors privateQuantumFlag (public output for on-chain logging)
 */
template QuantumRiskGate() {
    // Private
    signal input privateRiskScore;
    signal input privateMaliciousIPs;
    signal input privateAuthFailures;
    signal input privateGeoHops;
    signal input privateQuantumFlag;

    // Public
    signal input publicRiskThreshold;
    signal input publicSessionHash;

    // Outputs
    signal output allowed;
    signal output quantumRisk;

    // 1. Verify risk >= threshold
    component geq = GreaterEqThan(64);
    geq.in[0] <== privateRiskScore;
    geq.in[1] <== publicRiskThreshold;
    allowed <== geq.out;

    // 2. Commit to the combined signal vector via Poseidon hash
    //    (proves the private signals are consistent with publicSessionHash)
    component hasher = Poseidon(5);
    hasher.inputs[0] <== privateRiskScore;
    hasher.inputs[1] <== privateMaliciousIPs;
    hasher.inputs[2] <== privateAuthFailures;
    hasher.inputs[3] <== privateGeoHops;
    hasher.inputs[4] <== privateQuantumFlag;

    // Constrain: hash must equal the declared publicSessionHash
    publicSessionHash === hasher.out;

    // 3. Pass quantum flag to public output
    quantumRisk <== privateQuantumFlag;
}

component main {public [publicRiskThreshold, publicSessionHash]} = QuantumRiskGate();
