"""
backend/agent/zk_service.py — ZK Proof Generation & On-Chain Submission
Uses snarkjs CLI to generate Groth16 proofs for QuantumRiskGate.circom
"""

import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path

logger = logging.getLogger("qste.zk_service")

ZK_DIR       = Path(__file__).parent.parent.parent / "zk"
ZKEY_PATH    = os.getenv("ZK_PROVING_KEY_PATH", str(ZK_DIR / "circuit_0000.zkey"))
CIRCUIT_WASM = str(ZK_DIR / "circuits" / "QuantumRiskGate_js" / "QuantumRiskGate.wasm")
SNARKJS      = os.getenv("SNARKJS_PATH", "snarkjs")


class ZKService:
    """Generates Groth16 ZK proofs for session risk validation."""

    def build_input(
        self,
        risk_score: float,
        malicious_ips: float,
        auth_failures: float,
        geo_hops: float,
        quantum_flag: bool,
        threshold: float = 0.65,
    ) -> dict:
        """Scale floats [0,1] to integers [0,1000] for circom."""
        def scale(v): return int(round(v * 1000))

        private = {
            "privateRiskScore":    scale(risk_score),
            "privateMaliciousIPs": scale(malicious_ips),
            "privateAuthFailures": scale(auth_failures),
            "privateGeoHops":      scale(geo_hops),
            "privateQuantumFlag":  1 if quantum_flag else 0,
        }
        # Compute Poseidon hash of the private vector as the session commitment
        # (In production use py_poseidon; here we use a deterministic mock for demo)
        session_hash = self._mock_poseidon(list(private.values()))
        return {
            **private,
            "publicRiskThreshold": scale(threshold),
            "publicSessionHash":   session_hash,
        }

    def generate_proof(self, input_dict: dict) -> dict:
        """
        Call snarkjs to generate a Groth16 proof.
        Returns {"proof": {...}, "publicSignals": [...]} or mock on failure.
        """
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                input_path  = Path(tmpdir) / "input.json"
                witness_path = Path(tmpdir) / "witness.wtns"
                proof_path  = Path(tmpdir) / "proof.json"
                public_path = Path(tmpdir) / "public.json"

                input_path.write_text(json.dumps(input_dict))

                # Generate witness
                subprocess.run(
                    [SNARKJS, "wtns", "calculate", CIRCUIT_WASM, str(input_path), str(witness_path)],
                    check=True, capture_output=True, timeout=30,
                )

                # Generate proof
                subprocess.run(
                    [SNARKJS, "groth16", "prove", ZKEY_PATH, str(witness_path),
                     str(proof_path), str(public_path)],
                    check=True, capture_output=True, timeout=30,
                )

                return {
                    "proof":         json.loads(proof_path.read_text()),
                    "publicSignals": json.loads(public_path.read_text()),
                    "verified":      True,
                }
        except Exception as exc:
            logger.warning("snarkjs proof failed (%s) — returning demo proof", exc)
            return self._demo_proof(input_dict)

    async def submit_on_chain(self, proof: dict, public_signals: list, session_hash: str) -> str:
        """Submit proof to QuantumSafeGuardian.sol — returns tx_hash."""
        contract_addr = os.getenv("QUANTUM_RISK_GATE_CONTRACT", "")
        priv_key      = os.getenv("OPERATOR_PRIVATE_KEY", "")
        rpc_url       = os.getenv("WEB3_RPC_URL", "https://sepolia.base.org")

        if not contract_addr or not priv_key:
            logger.warning("On-chain submission skipped — env not configured")
            return "0x_demo_not_submitted"

        try:
            import httpx
            from eth_account import Account
            from eth_abi import encode as abi_encode
            from eth_utils import keccak

            account  = Account.from_key(priv_key)
            fn_sig   = b"flagSession(bytes32,uint256,bool)"
            selector = keccak(fn_sig)[:4]

            risk_uint = int(public_signals[0]) if public_signals else 0
            qflag     = bool(int(public_signals[1])) if len(public_signals) > 1 else False
            sh_bytes  = bytes.fromhex(session_hash.lstrip("0x").zfill(64))

            calldata = "0x" + selector.hex() + abi_encode(
                ["bytes32", "uint256", "bool"], [sh_bytes, risk_uint, qflag]
            ).hex()

            async with httpx.AsyncClient(timeout=30) as client:
                async def rpc(method, params):
                    r = await client.post(rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                    return r.json()

                nonce    = int((await rpc("eth_getTransactionCount", [account.address, "latest"]))["result"], 16)
                gas_price = int((await rpc("eth_gasPrice", []))["result"], 16)
                chain_id  = int((await rpc("eth_chainId", []))["result"], 16)

                signed = account.sign_transaction({
                    "nonce": nonce, "gasPrice": gas_price, "gas": 150000,
                    "to": contract_addr, "value": 0, "data": calldata, "chainId": chain_id,
                })
                raw = signed.rawTransaction.hex()
                tx_hash = (await rpc("eth_sendRawTransaction", ["0x" + raw]))["result"]
                logger.info("ZK proof submitted on-chain: %s", tx_hash)
                return tx_hash
        except Exception as exc:
            logger.error("On-chain submission failed: %s", exc)
            return "0x_submission_failed"

    @staticmethod
    def _mock_poseidon(values: list[int]) -> int:
        """Deterministic mock hash for demo when py_poseidon unavailable."""
        h = 0
        for v in values:
            h = (h * 31 + v) % (2**64)
        return h

    @staticmethod
    def _demo_proof(input_dict: dict) -> dict:
        risk = input_dict.get("privateRiskScore", 700)
        threshold = input_dict.get("publicRiskThreshold", 650)
        return {
            "proof": {
                "pi_a": ["0x1a2b3c", "0x4d5e6f", "0x1"],
                "pi_b": [["0xabc", "0xdef"], ["0x123", "0x456"], ["0x1", "0x0"]],
                "pi_c": ["0x7f8e9d", "0xab12cd", "0x1"],
                "protocol": "groth16",
            },
            "publicSignals": [str(risk), str(1 if input_dict.get("privateQuantumFlag") else 0)],
            "verified": risk >= threshold,
            "demo": True,
        }


zk_service = ZKService()
